# AWS integration for OGRL

Package id `dev.adversity.aws`. Fathom assumes a read-only IAM role in your AWS account and runs this integration with short-lived credentials ([RFC 0005: Integrations](https://tools.adversity.dev/rfcs/0005-integrations/), `aws_role` connections).

## What this integration reads

**Built-in resources** (Python collectors in `aws_integration.py`):

| Resource | Source | Purpose |
|----------|--------|---------|
| `iam-users@1` | IAM credential report (`GenerateCredentialReport`, `GetCredentialReport`) | Console access, MFA, access key age and usage (no secret values) |
| `trails@1` | CloudTrail `DescribeTrails`, `GetTrailStatus` in the configured region | Multi-region trails, logging, log file validation, delivery status |

**Query sources** ([RFC 0007](https://tools.adversity.dev/rfcs/0007-smithy-query-sources/)) over bundled Smithy models in `manifest.yaml` (`smithy.services`): IAM, EC2, RDS, KMS, CloudTrail, GuardDuty, and S3. They return configuration and metadata only. Operations that would return object content, user data, passwords, or similar are listed under `smithy.deny_operations` in the manifest and are blocked.

**Connection configuration**

- `region` (required): Used for STS `GetCallerIdentity`, CloudTrail for the `trails` resource, and as the default region for query sources.
- `regions` (optional): Comma-separated list for query sources that set `regions: "*"`. Defaults to `region` when omitted.
- `aws_role_arn` (required): ARN of the read role Fathom assumes (RFC 0005).

**Egress** (from `manifest.yaml`): `iam.amazonaws.com`, `sts.*.amazonaws.com`, and regional endpoints for CloudTrail, EC2, RDS, KMS, GuardDuty, and S3 in the commercial partition.

## IAM role setup

Create a dedicated IAM role in the account you want Fathom to read. RFC 0005 requires:

1. Tag the role `ogrl-integration=true`. Fathom's ECS task role may call `sts:AssumeRole` only on roles with that tag (`deploy/aws/template.yaml` in the Fathom repo).
2. Trust only the Fathom task role in the account where Fathom runs, and require the per-connection `ExternalId` Fathom generates (below).
3. Attach read-only permissions: AWS managed policy `SecurityAudit`, plus `iam:GenerateCredentialReport` and `iam:GetCredentialReport` (both are account-level; see `aws_integration.py` and `manifest.yaml` `auth`).

Set the role `max_session_duration` to at least **3600** seconds. Fathom's STS adapter calls `AssumeRole` with `DurationSeconds=3600` ([`fathom/adapters/sts.py`](https://github.com/adversitydotdev/fathom/blob/main/fathom/adapters/sts.py)).

### Trust policy (copy and paste)

Replace placeholders before you apply:

- `GRC_ACCOUNT_ID`: AWS account id where Fathom runs (the account whose task role assumes this role).
- `FATHOM_TASK_ROLE_ARN_PATTERN`: ARN pattern for the Fathom ECS task role. For the stock CloudFormation stack named `fathom`, use `arn:aws:iam::GRC_ACCOUNT_ID:role/fathom-TaskRole-*` (see [`cmmc-enclave` `fathom_read_role`](https://github.com/adversitydotdev/cmmc-enclave/blob/main/terraform/modules/fathom_read_role/main.tf)).
- `EXTERNAL_ID`: The `external_id` for this connection from Fathom (see [ExternalId flow](#externalid-flow)).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "FathomTaskRole",
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::GRC_ACCOUNT_ID:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "ArnLike": {
          "aws:PrincipalArn": "FATHOM_TASK_ROLE_ARN_PATTERN"
        },
        "StringEquals": {
          "sts:ExternalId": "EXTERNAL_ID"
        }
      }
    }
  ]
}
```

You may instead set `Principal.AWS` to the full task role ARN if you prefer a single principal over `ArnLike`.

Tag the role (not the trust policy):

```text
ogrl-integration = true
```

### Permissions policy

Attach the AWS managed policy:

```text
arn:aws:iam::aws:policy/SecurityAudit
```

Add an inline policy (or customer-managed policy) for the credential report actions required by `iam-users`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CredentialReport",
      "Effect": "Allow",
      "Action": [
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport"
      ],
      "Resource": "*"
    }
  ]
}
```

`iam:GenerateCredentialReport` and `iam:GetCredentialReport` have no resource-level permissions in IAM.

The AWS Config resources call these actions (all read-only):

| Resource | Actions |
|---|---|
| `config-rule-compliance` | `config:DescribeComplianceByConfigRule`, `config:DescribeConformancePackCompliance`, `config:GetConformancePackComplianceDetails` |
| `config-conformance-pack-compliance` | `config:DescribeConformancePackCompliance` |

If your role's policies don't already grant them, add them to the inline policy above.

## ExternalId flow

RFC 0005 states that Fathom generates a unique `external_id` per `aws_role` connection when the connection is created. The operator must put that value in the role trust policy. Fathom does not accept a caller-supplied ExternalId ([adversitydotdev/fathom#26](https://github.com/adversitydotdev/fathom/issues/26)).

Typical steps:

1. In Fathom, create the `aws_role` connection with `aws_role_arn` and configuration (`region`, optional `regions`). Leave the role trust without an ExternalId condition if you are provisioning with Terraform first apply.
2. Read `external_id` from the connection in Fathom (API or UI).
3. Update the role trust policy `sts:ExternalId` condition to that value and apply again.

Infrastructure-as-code often needs **two applies**: first deploy the role and connection without ExternalId on the trust, then add `external_id` from Fathom and re-apply. See [`cmmc-enclave` `fathom_read.tf`](https://github.com/adversitydotdev/cmmc-enclave/blob/main/terraform/stacks/baseline/fathom_read.tf) and `fathom_read_external_ids`.

After the trust policy changes, Fathom may need a fresh STS client before assume succeeds; the host creates a new boto3 STS client per assume for that reason (`fathom/adapters/sts.py`).

## Session duration

| Setting | Value |
|---------|--------|
| Fathom `AssumeRole` `DurationSeconds` | 3600 |
| Recommended role `max_session_duration` | 3600 or higher |

Sessions last up to one hour unless the role maximum is lower.

## Supported regions and partitions

**Current behavior** (this repository at release 0.4.1):

| Topic | Behavior |
|-------|----------|
| **Partitions** | Commercial AWS partition (`aws`) only. IAM calls use `https://iam.amazonaws.com` signed in `us-east-1` (`aws_integration.py`, `manifest.yaml` `smithy.services.iam`). |
| **Regions** | Connection `region` and `regions` must match `manifest.yaml`: `^(us\|eu\|ap\|ca\|sa\|me\|af\|il\|mx)-[a-z]+-[0-9]$`. Examples: `us-east-1`, `eu-west-1`. |
| **GovCloud** | `us-gov-west-1` and `us-gov-east-1` are **not** accepted by the manifest pattern yet. GovCloud support is tracked in [adversitydotdev/fathom-aws#3](https://github.com/adversitydotdev/fathom-aws/issues/3). |
| **China** | Not supported by the region pattern. |

Query sources with `regions: "*"` use the connection `regions` list, or `region` when `regions` is unset (`manifest.yaml` `config`).

## `AWS_USE_FIPS_ENDPOINT`

**Current behavior:** This integration signs its own HTTPS requests (SigV4). It does **not** read `AWS_USE_FIPS_ENDPOINT`. Hosts are the standard commercial endpoints in `manifest.yaml` (`smithy.services` and `egress`) and `aws_integration.py` (`iam.amazonaws.com`, `https://sts.{region}.amazonaws.com`, `https://cloudtrail.{region}.amazonaws.com`, and the other regional service URLs).

Fathom's deployment template will set `AWS_USE_FIPS_ENDPOINT=true` when FIPS is enabled ([adversitydotdev/fathom#15](https://github.com/adversitydotdev/fathom/issues/15)). Planned behavior for this package (same variable, one shared flag) is described in [adversitydotdev/fathom-aws#3](https://github.com/adversitydotdev/fathom-aws/issues/3): when the variable is `true`, use FIPS hostnames where AWS provides them (for example `iam-fips.amazonaws.com`, `sts-fips.{region}.amazonaws.com`, `{service}-fips.{region}.amazonaws.com` for services this integration calls), keep the standard hostname when no FIPS endpoint exists, and log that choice. Until that issue merges, leave the variable unset or `false` for integration traffic.

## References

- [RFC 0005: Integrations](https://tools.adversity.dev/rfcs/0005-integrations/) section 5 (`aws_role`)
- Fathom AWS template task role: [`deploy/aws/template.yaml`](https://github.com/adversitydotdev/fathom/blob/main/deploy/aws/template.yaml) (`TaskRole`)
- Example read role module: [`cmmc-enclave` `fathom_read_role`](https://github.com/adversitydotdev/cmmc-enclave/blob/main/terraform/modules/fathom_read_role/main.tf)