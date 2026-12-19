"""Partition, DNS suffix, and endpoint URLs for commercial and AWS GovCloud regions."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ogrl_integration import smithy

GOV_REGIONS = frozenset({"us-gov-west-1", "us-gov-east-1"})
FIPS_REGIONAL_SERVICES = frozenset({"sts", "ec2", "rds", "kms", "cloudtrail", "guardduty", "s3"})

LogFn = Callable[[str], None] | None


@dataclass(frozen=True)
class AwsEndpoints:
    partition: str
    dns_suffix: str
    iam_url: str
    iam_signing_region: str


def use_fips(env: Mapping[str, str]) -> bool:
    return env.get("AWS_USE_FIPS_ENDPOINT", "").lower() in ("1", "true", "yes")


def partition_for(region: str) -> str:
    return "aws-us-gov" if region.startswith("us-gov-") else "aws"


def dns_suffix_for(region: str) -> str:
    return "us-gov.amazonaws.com" if region.startswith("us-gov-") else "amazonaws.com"


def iam_signing_region_for(region: str) -> str:
    return "us-gov-west-1" if region.startswith("us-gov-") else "us-east-1"


def resolve(region: str, *, fips: bool = False, log: LogFn = None) -> AwsEndpoints:
    """IAM endpoint and signing region from the connection's primary region."""
    suffix = dns_suffix_for(region)
    part = partition_for(region)
    signing = iam_signing_region_for(region)
    if fips:
        if region.startswith("us-gov-"):
            if log:
                log("IAM has no GovCloud FIPS host; using https://iam.us-gov.amazonaws.com/")
            iam_url = f"https://iam.{suffix}/"
        else:
            iam_url = "https://iam-fips.amazonaws.com/"
    elif suffix == "us-gov.amazonaws.com":
        iam_url = f"https://iam.{suffix}/"
    else:
        iam_url = "https://iam.amazonaws.com/"
    return AwsEndpoints(part, suffix, iam_url, signing)


def sts_url(region: str, *, fips: bool = False, log: LogFn = None) -> str:
    suffix = dns_suffix_for(region)
    if fips:
        return f"https://sts-fips.{region}.{suffix}/"
    return f"https://sts.{region}.{suffix}/"


def regional_service_url(service: str, region: str, *, fips: bool = False, log: LogFn = None) -> str:
    suffix = dns_suffix_for(region)
    standard = f"https://{service}.{region}.{suffix}/"
    if not fips:
        return standard
    if service not in FIPS_REGIONAL_SERVICES:
        if log:
            log(f"{service} has no FIPS host in this integration; using the standard regional host")
        return standard
    return f"https://{service}-fips.{region}.{suffix}/"


def _config_region(ctx: Any) -> str:
    region = (ctx.config or {}).get("region")
    if region:
        return region
    listed = (ctx.config or {}).get("regions") or ""
    for part in listed.split(","):
        part = part.strip()
        if part:
            return part
    return "us-east-1"


def smithy_endpoint(
    template: str,
    service: str,
    region: str | None,
    *,
    fips: bool,
    log: LogFn,
    config_region: str,
) -> tuple[str, str]:
    """Return endpoint URL and SigV4 signing region for a manifest service entry.

    Manifest endpoints name the commercial suffix (RFC 0007 allows only `{region}`);
    `amazonaws.com` stands for the region's partition DNS suffix here.
    """
    template = template.replace("amazonaws.com", "{dns_suffix}")
    if region:
        suffix = dns_suffix_for(region)
        base = template.replace("{region}", region).replace("{dns_suffix}", suffix).rstrip("/")
        url = regional_service_url(service, region, fips=True, log=log).rstrip("/") if fips else base
        return url, region
    endpoints = resolve(config_region, fips=fips, log=log)
    suffix = endpoints.dns_suffix
    url = template.replace("{dns_suffix}", suffix).rstrip("/")
    if fips or config_region.startswith("us-gov-"):
        url = endpoints.iam_url.rstrip("/")
    return url, endpoints.iam_signing_region


def patch_smithy() -> None:
    """Resolve partition DNS suffixes and FIPS hosts when the integration runs Smithy query sources."""
    from ogrl_integration import smithy

    if getattr(smithy, "_aws_endpoints_patched", False):
        return

    original_pages = smithy._pages

    def _pages(
        ctx: Any,
        api: smithy.Api,
        op: smithy.Operation,
        params: Mapping[str, str],
        items: str,
        region: str | None,
    ) -> Iterator[Any]:
        service_name = op.service
        service = api.settings.services[service_name]
        fips = use_fips(ctx.env)
        config_region = _config_region(ctx)
        url, signing = smithy_endpoint(
            service.endpoint,
            service_name,
            region,
            fips=fips,
            log=ctx.log,
            config_region=config_region,
        )
        patched = smithy.Service(
            model=service.model,
            endpoint=url,
            signing_region=signing,
            target_prefix=service.target_prefix,
        )
        saved = api.settings.services[service_name]
        api.settings.services[service_name] = patched
        try:
            yield from original_pages(ctx, api, op, params, items, region)
        finally:
            api.settings.services[service_name] = saved

    smithy._pages = _pages
    smithy._aws_endpoints_patched = True
