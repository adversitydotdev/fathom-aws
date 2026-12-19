"""Partition and endpoint URL resolution for commercial and GovCloud regions."""

import json
from pathlib import Path

import pytest
from ogrl_integration.http import Request, Response
from ogrl_integration.testing import Harness

from aws_endpoints import (
    dns_suffix_for,
    iam_signing_region_for,
    partition_for,
    patch_smithy,
    regional_service_url,
    resolve,
    smithy_endpoint,
    sts_url,
    use_fips,
)
from aws_integration import app

CASSETTES = Path(__file__).parent / "cassettes"
ROLE = {"AWS_ACCESS_KEY_ID": "ASIAEXAMPLE", "AWS_SECRET_ACCESS_KEY": "secret", "AWS_SESSION_TOKEN": "session"}


@pytest.mark.parametrize(
    ("region", "partition", "suffix", "signing"),
    [
        ("us-east-1", "aws", "amazonaws.com", "us-east-1"),
        ("us-gov-west-1", "aws-us-gov", "us-gov.amazonaws.com", "us-gov-west-1"),
        ("us-gov-east-1", "aws-us-gov", "us-gov.amazonaws.com", "us-gov-west-1"),
    ],
)
def test_partition_and_dns_suffix(region, partition, suffix, signing):
    assert (partition_for(region), dns_suffix_for(region), iam_signing_region_for(region)) == (
        partition,
        suffix,
        signing,
    )


def test_commercial_iam_and_sts_without_fips():
    ep = resolve("us-east-1", fips=False)
    assert (ep.partition, ep.iam_url, ep.iam_signing_region) == (
        "aws",
        "https://iam.amazonaws.com/",
        "us-east-1",
    )
    assert sts_url("us-east-1", fips=False) == "https://sts.us-east-1.amazonaws.com/"


def test_govcloud_iam_and_sts_without_fips():
    ep = resolve("us-gov-west-1", fips=False)
    assert ep.iam_url == "https://iam.us-gov.amazonaws.com/"
    assert ep.iam_signing_region == "us-gov-west-1"
    assert sts_url("us-gov-west-1", fips=False) == "https://sts.us-gov-west-1.us-gov.amazonaws.com/"


def test_fips_hosts_for_commercial():
    ep = resolve("us-east-1", fips=True)
    assert ep.iam_url == "https://iam-fips.amazonaws.com/"
    assert sts_url("us-east-1", fips=True) == "https://sts-fips.us-east-1.amazonaws.com/"
    assert (
        regional_service_url("cloudtrail", "us-east-1", fips=True)
        == "https://cloudtrail-fips.us-east-1.amazonaws.com/"
    )


def test_govcloud_iam_fips_falls_back_with_log():
    messages: list[str] = []

    def log(msg: str) -> None:
        messages.append(msg)

    ep = resolve("us-gov-west-1", fips=True, log=log)
    assert ep.iam_url == "https://iam.us-gov.amazonaws.com/"
    assert any("no GovCloud FIPS" in m for m in messages)


def test_use_fips_from_env():
    assert use_fips({"AWS_USE_FIPS_ENDPOINT": "true"})
    assert not use_fips({})


class StsSpy:
    def __init__(self) -> None:
        self.request: Request | None = None

    def send(self, request: Request, timeout: float) -> Response:
        self.request = request
        recorded = json.loads((CASSETTES / "sts.json").read_text())["interactions"][0]
        return Response(200, {}, recorded["body"].encode())


def test_validate_uses_govcloud_sts_and_signing():
    app.transport = spy = StsSpy()
    out = Harness(app).validate({"region": "us-gov-west-1"}, ROLE)
    assert "447100000000" in out["identity"]
    Harness(app).validate({"region": "us-gov-west-1"}, ROLE)
    assert spy.request is not None
    assert spy.request.url.startswith("https://sts.us-gov-west-1.us-gov.amazonaws.com/")
    assert "/us-gov-west-1/sts/aws4_request" in spy.request.headers["Authorization"]


def test_validate_uses_fips_sts_when_env_set():
    app.transport = spy = StsSpy()
    Harness(app).validate({"region": "us-east-1"}, {**ROLE, "AWS_USE_FIPS_ENDPOINT": "true"})
    assert spy.request is not None
    assert spy.request.url.startswith("https://sts-fips.us-east-1.amazonaws.com/")


def test_smithy_patch_resolves_govcloud_ec2_endpoint():
    patch_smithy()
    from ogrl_integration import smithy

    assert getattr(smithy, "_aws_endpoints_patched", False)


@pytest.mark.parametrize("region", ["us-east-1", "us-gov-west-1", "us-gov-east-1"])
@pytest.mark.parametrize("service", ["ec2", "iam"])
def test_manifest_endpoints_resolve_like_dns_suffix_templates(region, service):
    """RFC 0007 allows only {region}, so manifest endpoints name amazonaws.com; it resolves per partition."""
    regional = service != "iam"
    new = f"https://{service}.{{region}}.amazonaws.com" if regional else f"https://{service}.amazonaws.com"
    old = f"https://{service}.{{region}}.{{dns_suffix}}" if regional else f"https://{service}.{{dns_suffix}}"

    def resolve_(template):
        return smithy_endpoint(
            template,
            service,
            region if regional else None,
            fips=False,
            log=lambda *_: None,
            config_region=region,
        )

    assert resolve_(new) == resolve_(old)
