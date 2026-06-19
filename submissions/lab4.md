# Lab 4 — Submission

> Image: `bkimminich/juice-shop:v20.0.0`
> Tooling: Syft 1.45.1, Grype (DB updated 2026-06-19), Trivy 0.71.1, jq 1.x.
> CVE counts are a snapshot of the DBs as of 2026-06-19; both vuln DBs refresh daily.

## Task 1: Syft + Grype on Juice Shop

### SBOM stats
- `juice-shop.cdx.json` component count (`jq '.components | length'`): **1846**
- `juice-shop.cdx.json` size: **1,504,963 bytes (~1.5 MB)**
- `juice-shop.spdx.json` package count (`jq '.packages | length'`): **911**

(The CycloneDX count is higher than SPDX because Syft's CycloneDX output also emits
file-/relationship-level components, not just resolved packages.)

### Grype severity breakdown
Source: `jq '[.matches[].vulnerability.severity] | group_by(.) | map({severity:.[0],count:length})'`
```json
[{"severity":"Critical","count":7},{"severity":"High","count":52},{"severity":"Low","count":4},{"severity":"Medium","count":35},{"severity":"Negligible","count":7}]
```

| Severity | Count |
|----------|------:|
| Critical | 7 |
| High | 52 |
| Medium | 35 |
| Low | 4 |
| Negligible | 7 |
| **Total** | **105** |

### Top 10 CVEs (severity-ordered: Critical → High)
| # | CVE / Advisory | Severity | Package | Installed | Fix |
|--:|----------------|----------|---------|-----------|-----|
| 1 | GHSA-c7hr-j4mj-j2w6 | Critical | jsonwebtoken | 0.1.0 | 4.2.2 |
| 2 | GHSA-c7hr-j4mj-j2w6 | Critical | jsonwebtoken | 0.4.0 | 4.2.2 |
| 3 | GHSA-jf85-cpcp-j695 | Critical | lodash | 2.4.2 | 4.17.12 |
| 4 | GHSA-xwcq-pm8m-c4vf | Critical | crypto-js | 3.3.0 | 4.2.0 |
| 5 | CVE-2026-5450 | Critical | libc6 | 2.41-12+deb13u2 | _(none)_ |
| 6 | CVE-2026-34182 | Critical | libssl3t64 | 3.5.5-1~deb13u2 | 3.5.6-1~deb13u2 |
| 7 | GHSA-5mrr-rgp6-x4gr | Critical | marsdb | 0.6.11 | _(none)_ |
| 8 | GHSA-35jh-r3h4-6jhm | High | lodash | 2.4.2 | 4.17.21 |
| 9 | GHSA-8hfj-j24r-96c4 | High | moment | 2.0.0 | 2.29.2 |
| 10 | GHSA-p6mc-m468-83gw | High | lodash.set | 4.3.2 | _(none)_ |

### Fix-available rate
Of the top 10, **7 have a fix available** and 3 do not (libc6 `CVE-2026-5450`, `marsdb`,
`lodash.set`). Following Lecture 4's triage shortcut — *sort by fix-available AND severity ≥
HIGH first* — those 7 are the immediate patch queue: they're Critical/High **and** actionable
(mostly stale npm deps like `jsonwebtoken`, `lodash`, `crypto-js`, `moment` that just need a
version bump). The 3 without a fix can't be patched by a bump, so they drop to a second track:
they need either a mitigation/workaround, removal of the dependency (`marsdb` is unmaintained),
or accepting/monitoring the risk — not blocking the patch cadence on un-fixable findings.

---

## Task 2: Trivy Comparison

### Trivy severity breakdown
Source: `jq '[.Results[].Vulnerabilities[]?|.Severity] | group_by(.) | map({severity:.[0],count:length})'`
```json
[{"severity":"CRITICAL","count":5},{"severity":"HIGH","count":43},{"severity":"LOW","count":22},{"severity":"MEDIUM","count":39}]
```

### Side-by-side counts (Δ = Trivy − Grype)
| Severity | Grype | Trivy | Δ |
|----------|------:|------:|--:|
| Critical | 7 | 5 | −2 |
| High | 52 | 43 | −9 |
| Medium | 35 | 39 | +4 |
| Low | 4 | 22 | +18 |
| Negligible | 7 | 0 | −7 |
| **Total** | **105** | **109** | **+4** |

> Note: Trivy has **no "Negligible" bucket** — it folds those into LOW/UNKNOWN. That alone
> explains most of the Low/Negligible swing (Grype 4 Low + 7 Negligible ≈ Trivy's larger Low
> pool). The totals are close (105 vs 109), but the *labels* differ a lot, which is the real
> lesson: a naive ID-level diff makes the two tools look far more divergent than they are.

After expanding Grype's GHSA primary IDs to their `relatedVulnerabilities` CVE aliases, the
two tools actually **overlap on 91 findings**. Worked example — `lodash@2.4.2` (same 5 vulns,
different primary IDs):

| Vulnerability | Grype ID | Grype sev | Trivy ID | Trivy sev |
|---------------|----------|-----------|----------|-----------|
| defaultsDeep prototype pollution | GHSA-jf85-cpcp-j695 | Critical | CVE-2019-10744 | CRITICAL |
| `template` command injection | GHSA-35jh-r3h4-6jhm | High | CVE-2021-23337 | HIGH |
| `merge` prototype pollution | GHSA-4xc9-xhrj-v574 | High | CVE-2018-16487 | HIGH |
| prototype pollution (2018) | GHSA-fvqr-27wr-82fm | **Medium** | CVE-2018-3721 | **Low** |

### Why the difference? — two genuinely tool-divergent CVEs
1. **CVE-2025-57349** — `messageformat@2.3.0` (Low, fix `3.0.0-beta.0`). **Trivy found it;
   Grype did not** (absent even after alias expansion). Likely cause: **different advisory-DB
   coverage/refresh** for newer npm advisories — Trivy's DB had ingested this 2025 GHSA→npm
   mapping for `messageformat`'s version range; Grype's GitHub-advisory match for that package
   either lagged or didn't match the range.
2. **CVE-2022-4899** — `libzstd 1.5.7+dfsg-1` (High, **OS package**). **Grype found it; Trivy
   did not.** Likely cause: **different distro fix-version awareness.** Trivy leans heavily on
   the Debian security tracker's per-release status (it will suppress a CVE the distro marks
   *not-affected / already-fixed* for that exact `deb13` build), whereas Grype matched the
   upstream advisory's affected range. This is the classic distro-data vs upstream-range split.

   (Trivy also reports `NSWG-ECO-*` Node Security Working Group advisories — e.g. on
   `jsonwebtoken`, `base64url`, `sanitize-html` — an advisory namespace Grype doesn't use,
   another source-DB difference.)

### When would you pick each?
- **Syft + Grype (decoupled)** wins when the **SBOM is itself an artifact** you want to keep,
  sign, and re-query: generate the SBOM once, sign it as an attestation (Lab 8), then re-run
  Grype against that *same* SBOM whenever a new CVE drops — no image re-pull, and the scan is
  reproducible against a fixed inventory. Best for supply-chain/attestation workflows and
  "are we affected by the next Log4Shell?" incident response.
- **Trivy (all-in-one)** wins when you want **one simple CI step with the broadest scope**:
  a single `trivy image` (or `fs`/`repo`/`k8s`) call covers OS+language CVEs **plus** secrets,
  misconfigurations, IaC and licenses, with the DB managed for you. Best for a fast quality
  gate in a pipeline where you don't need a portable, signable inventory.

---

## Bonus: Sign-Ready SBOM for Lab 8

### CycloneDX schema version
- `specVersion`: **1.5**
- `bomFormat`: **CycloneDX**
- `metadata.timestamp`: `2026-06-19T21:04:42+05:00`; `metadata.tools`: syft 1.45.1 (anchore)

### Image digest captured
`docker inspect bkimminich/juice-shop:v20.0.0 --format '{{index .RepoDigests 0}}'`:
```
bkimminich/juice-shop@sha256:fd58bdc9745416afce8184ee0666278a436574633ea7880365153a63bfd418b0
```

### Attestation predicate (first 30 lines of `labs/lab4/juice-shop-attestation.json`)
```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "docker.io/bkimminich/juice-shop:v20.0.0",
      "digest": {
        "sha256": "fd58bdc9745416afce8184ee0666278a436574633ea7880365153a63bfd418b0"
      }
    }
  ],
  "predicateType": "https://cyclonedx.org/bom/v1.5",
  "predicate": {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:a60f050f-4529-4245-a7eb-72a5b33f758a",
    "version": 1,
    "metadata": {
      "timestamp": "2026-06-19T21:04:42+05:00",
      "tools": {
        "components": [
          {
            "type": "application",
            "author": "anchore",
            "name": "syft",
            "version": "1.45.1"
          }
        ]
      },
      "component": {
```
Built with a single `jq -n` one-liner (no Python):
```bash
DIGEST=$(docker inspect bkimminich/juice-shop:v20.0.0 --format '{{index .RepoDigests 0}}' | sed 's/.*sha256://')
jq -n --arg name "docker.io/bkimminich/juice-shop:v20.0.0" --arg digest "$DIGEST" \
  --slurpfile bom labs/lab4/juice-shop.cdx.json \
  '{ "_type":"https://in-toto.io/Statement/v1",
     "subject":[{"name":$name,"digest":{"sha256":$digest}}],
     "predicateType":"https://cyclonedx.org/bom/v1.5",
     "predicate":$bom[0] }' > labs/lab4/juice-shop-attestation.json
```

### What this enables in Lab 8
When Lab 8 runs `cosign attest --type cyclonedx --predicate juice-shop-attestation.json <image>@sha256:fd58…`,
Cosign wraps this in-toto Statement in a DSSE envelope and signs it, binding three things
together: the **subject** (the exact image *by digest*, not a mutable tag), the
**predicateType** (a claim that the predicate is a CycloneDX 1.5 SBOM), and the **predicate**
(the full component inventory). The signature proves a verifiable claim: *"this specific image
digest has exactly this SBOM, and an identity I trust vouches for it."* Anyone can later
`cosign verify-attestation` to confirm the SBOM wasn't swapped or tampered with and that it
genuinely describes that image digest — the trust anchor for the "are we affected?" query in
incident response.
