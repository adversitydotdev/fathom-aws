"""AWS for OGRL (RFC 0005): IAM users, CloudTrail trails, and Config compliance.

Credentials come from the `aws_role` connection: the OGRL host assumes the
organization's read-only role and passes short-lived keys. Requests are signed
with the SDK's SigV4, so the package needs nothing beyond the SDK.
The role needs `SecurityAudit` plus `iam:GenerateCredentialReport`.

Config resources use read-only `config:Describe*` and `config:Get*` actions
already granted by SecurityAudit.

Query sources (OGRL RFC 0007) run over the Smithy models in models/ without
code here: the manifest's `smithy` block declares the services.
"""

import base64
import csv
import io
import json
import time
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from urllib.parse import urlencode

from ogrl_integration import Incomplete, Integration, InvalidConfig, VendorError
from ogrl_integration.sigv4 import sign

from aws_endpoints import patch_smithy, regional_service_url, resolve, sts_url, use_fips

patch_smithy()

app = Integration("dev.adversity.aws", "0.3.0")

IAM_VERSION = "2010-05-08"
REPORT_POLLS = 15
REPORT_WAIT = 2.0
ROOT = "<root_account>"


def _signed(ctx, method: str, url: str, service: str, region: str, headers=None, body: bytes = b""):
    creds = ctx.aws_credentials
    signed = sign(
        method,
        url,
        dict(headers or {}),
        body,
        access_key=creds["AWS_ACCESS_KEY_ID"],
        secret_key=creds["AWS_SECRET_ACCESS_KEY"],
        session_token=creds.get("AWS_SESSION_TOKEN"),
        region=region,
        service=service,
    )
    return ctx.http.request(method, url, headers=signed, content=body or None)


def _region(ctx) -> str:
    region = ctx.config.get("region")
    if not region:
        raise InvalidConfig("set the region")
    return region


def _iam(ctx, action: str) -> ET.Element:
    region = _region(ctx)
    endpoints = resolve(region, fips=use_fips(ctx.env), log=ctx.log)
    url = f"{endpoints.iam_url}?{urlencode({'Action': action, 'Version': IAM_VERSION})}"
    # Query APIs answer in JSON when asked for it, and the SDK asks by default.
    response = _signed(ctx, "GET", url, "iam", endpoints.iam_signing_region, {"Accept": "text/xml"})
    return ET.fromstring(response.body)


def _text(root: ET.Element, tag: str) -> str | None:
    found = root.find(f".//{{*}}{tag}")
    return found.text if found is not None else None


@app.validate
def validate(ctx):
    region = _region(ctx)
    fips = use_fips(ctx.env)
    body = urlencode({"Action": "GetCallerIdentity", "Version": "2011-06-15"}).encode()
    response = _signed(
        ctx,
        "POST",
        sts_url(region, fips=fips, log=ctx.log),
        "sts",
        region,
        {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Accept": "text/xml"},
        body,
    )
    root = ET.fromstring(response.body)
    return ctx.identity(f"{_text(root, 'Account')} as {_text(root, 'Arn')}")


def _when(value: str | None) -> str | None:
    """Credential report cells: an ISO time, or N/A, no_information, not_supported."""
    if not value or value in ("N/A", "no_information", "not_supported"):
        return None
    return value.replace("+00:00", "Z")


def _report(ctx) -> str:
    for _ in range(REPORT_POLLS):
        if _text(_iam(ctx, "GenerateCredentialReport"), "State") == "COMPLETE":
            break
        time.sleep(REPORT_WAIT)
    else:
        raise Incomplete("the IAM credential report did not finish generating")
    content = _text(_iam(ctx, "GetCredentialReport"), "Content")
    if content is None:
        raise VendorError("GetCredentialReport returned no content")
    return base64.b64decode(content).decode()


@app.resource("iam-users", version=1)
def iam_users(ctx):
    for row in csv.DictReader(io.StringIO(_report(ctx))):
        root = row["user"] == ROOT
        keys = [
            _when(row.get(f"access_key_{n}_last_rotated"))
            for n in (1, 2)
            if row.get(f"access_key_{n}_active") == "true"
        ]
        rotated = sorted(k for k in keys if k)
        used = sorted(u for n in (1, 2) if (u := _when(row.get(f"access_key_{n}_last_used_date"))))
        yield {
            "id": row["arn"],
            "name": row["user"],
            "root": root,
            "created": _when(row.get("user_creation_time")),
            # Root reports `not_supported` when it has a password; `false` when Organizations'
            # centralized root access removed its credentials, so it cannot sign in at all.
            "console_access": row.get("password_enabled")
            in (("true", "not_supported") if root else ("true",)),
            "password_last_used": _when(row.get("password_last_used")),
            "mfa_active": row.get("mfa_active") == "true",
            "active_access_keys": len(keys),
            "oldest_active_key_rotated": rotated[0] if rotated else None,
            "access_key_last_used": used[-1] if used else None,
        }


def _cloudtrail(ctx, region: str, operation: str, payload: dict):
    fips = use_fips(ctx.env)
    base = regional_service_url("cloudtrail", region, fips=fips, log=ctx.log)
    response = _signed(
        ctx,
        "POST",
        base,
        "cloudtrail",
        region,
        {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": f"com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101.{operation}",
        },
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(),
    )
    return response.json()


def _epoch(value) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(float(value), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@app.resource("trails", version=1)
def trails(ctx):
    region = _region(ctx)
    listed = _cloudtrail(ctx, region, "DescribeTrails", {"includeShadowTrails": True})
    for trail in listed.get("trailList", []):
        home = trail.get("HomeRegion") or region
        status = _cloudtrail(ctx, home, "GetTrailStatus", {"Name": trail["TrailARN"]})
        yield {
            "id": trail["TrailARN"],
            "name": trail["Name"],
            "home_region": home,
            "multi_region": trail.get("IsMultiRegionTrail", False),
            "organization_trail": trail.get("IsOrganizationTrail", False),
            "global_service_events": trail.get("IncludeGlobalServiceEvents", False),
            "logging": status.get("IsLogging", False),
            "log_file_validation": trail.get("LogFileValidationEnabled", False),
            "s3_bucket": trail.get("S3BucketName"),
            "kms_encrypted": bool(trail.get("KmsKeyId")),
            "latest_delivery": _epoch(status.get("LatestDeliveryTime")),
            "latest_delivery_error": status.get("LatestDeliveryError"),
        }


CONFIG_TARGET = "com.amazonaws.config.v20140820.ConfigService.{operation}"


def _account(ctx, region: str) -> str:
    body = urlencode({"Action": "GetCallerIdentity", "Version": "2011-06-15"}).encode()
    response = _signed(
        ctx,
        "POST",
        f"https://sts.{region}.amazonaws.com/",
        "sts",
        region,
        {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Accept": "text/xml"},
        body,
    )
    account = _text(ET.fromstring(response.body), "Account")
    if account is None:
        raise VendorError("GetCallerIdentity returned no account")
    return account


def _config(ctx, region: str, operation: str, payload: dict) -> dict:
    response = _signed(
        ctx,
        "POST",
        f"https://config.{region}.amazonaws.com/",
        "config",
        region,
        {
            "Content-Type": "application/x-amz-json-1.1",
            "X-Amz-Target": CONFIG_TARGET.format(operation=operation),
        },
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(),
    )
    return response.json()


def _config_pages(ctx, region: str, operation: str, payload: dict) -> Iterator[dict]:
    request = dict(payload)
    while True:
        page = _config(ctx, region, operation, request)
        yield page
        token = page.get("NextToken")
        if not token:
            break
        request = {**payload, "NextToken": token}


def _rule_conformance_packs(ctx, region: str) -> dict[str, str]:
    """Map each Config rule name to the first conformance pack that evaluates it."""
    rule_to_pack: dict[str, str] = {}
    for page in _config_pages(ctx, region, "DescribeConformancePackCompliance", {}):
        for pack in page.get("ConformancePackComplianceList", []):
            pack_name = pack["ConformancePackName"]
            details_payload = {"ConformancePackName": pack_name}
            for details in _config_pages(ctx, region, "GetConformancePackComplianceDetails", details_payload):
                for result in details.get("ConformancePackRuleEvaluationResults", []):
                    rule_name = result.get("ConfigRuleName")
                    if rule_name and rule_name not in rule_to_pack:
                        rule_to_pack[rule_name] = pack_name
    return rule_to_pack


def _compliance_contributor_count(compliance: dict) -> int:
    count = (compliance.get("ComplianceContributorCount") or {}).get("CappedCount")
    return int(count or 0)


@app.resource("config/rule-compliance", version=1)
def config_rule_compliance(ctx):
    region = _region(ctx)
    account = _account(ctx, region)
    rule_to_pack = _rule_conformance_packs(ctx, region)
    for page in _config_pages(ctx, region, "DescribeComplianceByConfigRule", {}):
        for row in page.get("ComplianceByConfigRules", []):
            rule_name = row["ConfigRuleName"]
            compliance = row.get("Compliance") or {}
            yield {
                "id": rule_name,
                "name": rule_name,
                "rule_name": rule_name,
                "compliance_type": compliance.get("ComplianceType", "INSUFFICIENT_DATA"),
                "conformance_pack": rule_to_pack.get(rule_name),
                "non_compliant_resource_count": _compliance_contributor_count(compliance),
                "region": region,
                "account": account,
            }


@app.resource("config/conformance-pack-compliance", version=1)
def config_conformance_pack_compliance(ctx):
    region = _region(ctx)
    account = _account(ctx, region)
    for page in _config_pages(ctx, region, "DescribeConformancePackCompliance", {}):
        for pack in page.get("ConformancePackComplianceList", []):
            pack_name = pack["ConformancePackName"]
            summary = pack.get("ConformancePackComplianceSummary") or {}
            yield {
                "id": pack_name,
                "name": pack_name,
                "conformance_pack": pack_name,
                "compliance_status": summary.get("ComplianceStatus", "NON_COMPLIANT"),
                "compliant_rule_count": int(summary.get("CompliantRuleCount", 0) or 0),
                "non_compliant_rule_count": int(summary.get("NonCompliantRuleCount", 0) or 0),
                "region": region,
                "account": account,
            }
