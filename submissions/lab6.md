# Lab 6 — Submission

> Target: `labs/lab6/vulnerable-iac/` (deliberately insecure Terraform / Pulumi / Ansible).
> Tools: Checkov 3.3.2 (pip), KICS `checkmarx/kics:latest` (Docker), jq.

## Task 1: Checkov on Terraform + Pulumi

### Terraform scan
`checkov -d labs/lab6/vulnerable-iac/terraform` (auto-detected two frameworks: `terraform` + `secrets`)

- **terraform** framework: Total checks **127** — Passed **49**, Failed **78**, Resources 16
- **secrets** framework: Failed **2** — `CKV_SECRET_2` (AWS Access Key) + `CKV_SECRET_6` (Base64 high-entropy string)

> ⚠️ **No severity table from Checkov CE.** The open-source CLI returns `severity: null` for every
> finding (78/78) — severities are only populated when connected to the Prisma Cloud/Bridgecrew
> platform with an API key. So instead of a fabricated severity table, here is the real failed-check
> distribution **by resource type** (which is also the basis for the module-leverage triage below):

| Resource type | Failed checks |
|---------------|--------------:|
| aws_db_instance (RDS) | 19 |
| aws_s3_bucket | 15 |
| aws_security_group | 14 |
| aws_iam_policy | 12 |
| aws_iam_user_policy | 6 |
| aws_s3_bucket_public_access_block | 4 |
| aws_iam_role_policy | 4 |
| aws_dynamodb_table | 2 |
| aws_iam_user / provider | 2 |
| **Total** | **78** |

(IAM-related rules total **23** — the single largest class once `iam_policy`/`user_policy`/`role_policy` are summed.)

### Top 5 rule IDs (by frequency)
| Rule ID | Count | What it checks |
|---------|------:|----------------|
| CKV_AWS_289 | 4 | IAM policy allows permissions-management / resource exposure without constraints |
| CKV_AWS_355 | 4 | IAM policy uses `"*"` as a statement Resource for restrictable actions |
| CKV_AWS_23 | 3 | Every security group rule has a description |
| CKV_AWS_288 | 3 | IAM policy allows data exfiltration |
| CKV_AWS_290 | 3 | IAM policy allows write access without constraints |

### Pulumi scan
`checkov -d labs/lab6/vulnerable-iac/pulumi` → only the **secrets** framework ran: **1 failed**
(`CKV_SECRET_6` in `Pulumi-vulnerable.yaml`). Checkov 3.x has **no native Pulumi framework**, so the 21
resource misconfigurations in `__main__.py` (public RDS, unencrypted DynamoDB, wildcard IAM, …) are
**completely invisible to it** — it sees only the hardcoded secret. This is the tool-specialization
trade-off the lab predicted, and exactly why Pulumi is handed to KICS in Task 2.

### Module-leverage analysis (Lecture 6 slide 17)
The four highest-frequency rules are **all IAM** (`CKV_AWS_289` ×4, `CKV_AWS_355` ×4, `CKV_AWS_288` ×3,
`CKV_AWS_290` ×3 = **14 findings**) and they all originate from the same root cause: the over-permissive
IAM policy documents in `iam.tf` that use `Action: "*"` / `Resource: "*"`. **Fixing that one policy
pattern** — scoping actions to the minimum set and pinning resources to specific ARNs — collapses all 14
of those findings at once. That single module-level change is worth more than chasing 14 individual rows,
and it's the textbook "one fix at the module level closes many findings" leverage point.

---

## Task 2: KICS on Ansible + Pulumi

### Ansible — severity breakdown
`docker run … checkmarx/kics scan -p …/ansible/`

| Severity | Count |
|----------|------:|
| HIGH | 9 |
| MEDIUM | 0 |
| LOW | 1 |
| INFO | 0 |
| **Total** | **10** |

### Top KICS queries — Ansible (by # files)
| Query | Severity | Files |
|-------|----------|------:|
| Passwords And Secrets - Generic Password | HIGH | 6 |
| Passwords And Secrets - Password in URL | HIGH | 2 |
| Passwords And Secrets - Generic Secret | HIGH | 1 |
| Unpinned Package Version | LOW | 1 |

> Observation: on this Ansible sample KICS is **secrets-dominated** — it reliably finds the hardcoded
> passwords/keys but did **not** flag many of the config-hardening issues the README catalogs (SELinux
> disabled, `PermitRootLogin yes`, world-writable 0777 files, ufw disabled). Those need an Ansible-aware
> linter like `ansible-lint`; KICS's value here is catching the credential leaks with high confidence.

### Pulumi — KICS (for comparison with Checkov's blind spot)
| Severity | Query | 
|----------|-------|
| CRITICAL | RDS DB Instance Publicly Accessible |
| HIGH | DynamoDB Table Not Encrypted |
| HIGH | Passwords And Secrets - Generic Password |
| MEDIUM | EC2 Instance Monitoring Disabled |
| INFO | DynamoDB Table Point-In-Time Recovery Disabled |
| INFO | EC2 Not EBS Optimized |

(Total 6: CRITICAL 1 / HIGH 2 / MEDIUM 1 / INFO 2.)

### Checkov vs KICS — when to use which? (Lecture 6 slide 10)
- **Checkov did Terraform better.** It produced 78 granular `CKV_AWS_*` findings including *graph* rules
  (`CKV2_AWS_5` "SG attached to a resource", `CKV2_AWS_6` "S3 has a Public Access block") that reason
  across resources — depth and a richer HCL policy catalog than KICS gave on the same files.
- **KICS did Pulumi better — decisively.** KICS has first-class Pulumi support and surfaced real resource
  misconfigurations (public RDS = CRITICAL, unencrypted DynamoDB) that **Checkov could not see at all**
  (Checkov found a single secret). For Pulumi, KICS isn't just better, it's the only one that works.
- **Same resource type, different tool depending on format:** an **RDS instance that is publicly
  accessible** is caught by Checkov when written in Terraform HCL, but on the Pulumi version only **KICS**
  flags it ("RDS DB Instance Publicly Accessible", CRITICAL) — Checkov's Pulumi blindness means the same
  risk slips through if you only run Checkov. Tool choice must follow the IaC *format*, not just the cloud.

---

## Bonus: Custom Checkov Policy

### Policy file (`labs/lab6/policies/my-custom-policy.yaml`)
```yaml
metadata:
  id: "CKV2_CUSTOM_1"
  name: "Ensure every RDS instance carries a DataClassification tag"
  category: "GENERAL_SECURITY"
  severity: "HIGH"
definition:
  cond_type: "attribute"
  resource_types:
    - "aws_db_instance"
  attribute: "tags.DataClassification"
  operator: "exists"
```

### Rule fires
`checkov -d …/terraform --external-checks-dir labs/lab6/policies`, then
`jq '… select(.check_id=="CKV2_CUSTOM_1")'`:
```
CKV2_CUSTOM_1   aws_db_instance.unencrypted_db   database.tf:5-37
CKV2_CUSTOM_1   aws_db_instance.weak_db          database.tf:40-69
```
Both RDS instances fail — each carries only a `Name` tag (the source even comments "Missing required
tags"), so the required `DataClassification` key is absent. **2 failed checks**, exactly as designed.

### Why this rule matters
Mandatory data-classification tagging is a real governance control, not a vendor default. Once every
datastore is labelled (`public` / `internal` / `confidential` / `regulated`), the rest of the security
program can be automated against it: scoping audits and access reviews to regulated stores, driving
backup-retention and encryption tiers, and proving a complete **data inventory** for GDPR Art. 30 / a
NIST 800-53 **RA-2 (Security Categorization)** assessment. An untagged production database is exactly how
regulated data ends up in a forgotten, unmonitored RDS instance — the recurring root cause behind real
breach disclosures. Checkov ships generic security rules but cannot know *your* org's required tag keys;
a custom policy is the only way to enforce that org-specific contract in CI.
