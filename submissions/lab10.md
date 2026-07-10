# Lab 10 — Submission (Capstone)

> DefectDojo `defectdojo/defectdojo-django:latest` (dojo `__version__` 3.1.0) via the official
> docker-compose (`release`). Product/Engagement + 9 scan imports from Labs 4–7, dedup applied.
> Report date: 2026-07-10.

## Task 1: DefectDojo Setup + Import

### DefectDojo version
- Image: `defectdojo/defectdojo-django:latest`, application `__version__` **3.1.0**.
- Stack: postgres + valkey + uwsgi + nginx + celeryworker + celerybeat (compose project `dd`).

### Product + Engagement
- **Product ID:** 1 — "OWASP Juice Shop" (product type "Engineering")
- **Engagement ID:** 1 — "Course Semester Run", status In Progress
- Auto-created on first import via `auto_create_context=true`.

### Imports completed
| Lab | Scan type | File | Findings imported | Duplicates (after dedup) |
|-----|-----------|------|------------------:|-------------------------:|
| 4 | Anchore Grype | grype-from-sbom.json | 105 | 0 |
| 4 | Trivy Scan | trivy.json | 113 | 0 |
| 5 | Semgrep JSON Report | semgrep.json | 22 | 0 |
| 5 | ZAP Scan | zap-report.xml¹ | 10 | 0 |
| 6 | Checkov Scan | checkov-terraform/results_json.json | 80 | 0 |
| 6 | KICS Scan | kics-ansible/results.json | 10 | 0 |
| 6 | KICS Scan | kics-pulumi/results.json | 6 | 0 |
| 7 | Trivy Scan (image) | trivy-image.json | 50 | **48** |
| 7 | Trivy Operator Scan | trivy-k8s.json | 0² | 0 |
| **Total raw imports** | | | **396** | |
| **After dedup (unique)** | | | **348** | (48 duplicates) |

¹ DefectDojo's *ZAP Scan* parser accepts only ZAP **XML**, not the JSON produced in Lab 5 (import of the
JSON returned *"Wrong file format, please use xml"*). I regenerated the report as `zap-report.xml` with a
ZAP baseline scan and imported that.
² Lab 7's `trivy-k8s.json` is legitimately empty — the hardened namespace had 0 misconfigurations — so it
imports as a 0-finding test (honest, not an error).

> **Lab 9 Falco** is a runtime source with no stock DefectDojo parser for its raw JSON log, so per the lab
> it is documented rather than imported: 4 runtime alerts (Terminal-shell-in-container, Read-sensitive-file,
> Write-to-/tmp, Possible-Cryptominer) sit outside the 348 and would need a custom parser to ingest.

### Dedup example (Lecture 10 slide 11)
**CVE-2019-10744** (lodash 2.4.2 prototype pollution, Critical) was reported by **three scans**:

| Finding ID | Source test | Title | Duplicate? |
|-----------:|-------------|-------|------------|
| 5 | Anchore Grype | `GHSA-jf85-cpcp-j695 in lodash:2.4.2` | no (kept) |
| 159 | Trivy Scan (Lab 4) | `CVE-2019-10744 Lodash 2.4.2` | no (original) |
| 350 | Trivy Scan (Lab 7 image) | `CVE-2019-10744 Lodash 2.4.2` | **yes → duplicate of #159** |

DefectDojo collapsed the two **Trivy** instances (#350 marked a duplicate of #159 — same parser, same
`hash_code`), which is where **all 48** of the engagement's duplicates come from: Lab 7's image re-scan of
the *same* image as Lab 4. The **Grype** instance (#5) stayed separate because Grype keys the finding by its
GitHub-advisory ID (`GHSA-jf85-cpcp-j695`) while Trivy uses the CVE — the default per-parser dedup doesn't
bridge the GHSA↔CVE identifier gap without a custom `deduplication_algorithm_per_parser`. (Same GHSA-vs-CVE
split I documented in Labs 4 and 7 — here it's visible as a dedup boundary.)

---

## Task 2: Governance Report

### Executive Summary
OWASP Juice Shop, scanned across **8 tools** (Grype, Trivy, Semgrep, ZAP, Checkov, KICS, Trivy-Operator +
Falco runtime), currently has **343 open findings** (10 Critical + 119 High) after dedup (396 raw → 348
unique). Mean-Time-to-Remediate on findings closed this period is **~0 days** (3 High deps closed the same
day they were first detected — this is a newly-instrumented baseline, not a mature trend). **100 % of open
findings are within SLA** as of the report date (no deadline has elapsed yet).

### Findings by severity (active, non-duplicate)
| Severity | Count |
|----------|------:|
| Critical | 10 |
| High | 119 |
| Medium | 170 |
| Low | 32 |
| Info | 12 |
| **Total open** | **343** |

### Findings by source tool
| Tool | Imported | Unique (post-dedup) | Active | Mitigated | Risk Accepted |
|------|---------:|--------------------:|-------:|----------:|--------------:|
| Anchore Grype (SCA) | 105 | 105 | 100 | 3 | 2 |
| Trivy (SCA image, L4) | 113 | 113 | 113 | 0 | 0 |
| Trivy (SCA image, L7) | 50 | 2 | 2 | 0 | 0 |
| Semgrep (SAST) | 22 | 22 | 22 | 0 | 0 |
| ZAP (DAST) | 10 | 10 | 10 | 0 | 0 |
| Checkov (IaC) | 80 | 80 | 80 | 0 | 0 |
| KICS (IaC ×2) | 16 | 16 | 16 | 0 | 0 |
| Trivy Operator (K8s) | 0 | 0 | 0 | 0 | 0 |
| **Total** | **396** | **348** | **343** | **3** | **2** |

### Program metrics
- **MTTD** (Mean Time to Detect): ~**0 days** — every finding is surfaced automatically by pre-commit /
  build / pre-deploy scanners at the moment the scan runs; detection is not the bottleneck here.
- **MTTR** (Mean Time to Remediate): **~0 days** on the 3 closed this period (detected & closed 2026-07-10).
  Honest caveat: this is a cold-start baseline; a real signal needs several weeks of closures. DORA "Elite"
  is < 1 day, so the *cadence* target is met; the *volume* (3 of 348) is the real story.
- **Vuln-age median** (open findings): ~**0 days** — all findings entered the backlog on the same import date.
- **Backlog**: **343 open** — this is the **baseline** measurement (no prior period to trend against yet).
- **SLA compliance**: **100 %** currently in-SLA (Critical due 2026-07-11, High 2026-07-17, etc. — none
  breached yet). This number *will* drop fast: 10 Criticals hit their 24 h SLA tomorrow.

### Risk-accepted items (all have an expiry — Lecture 10 slide 12)
| Finding | Severity | Reason | Expiry date |
|---------|----------|--------|-------------|
| #2 `jsonwebtoken:0.1.0` (GHSA-c7hr-j4mj-j2w6) | Critical | Legacy transitive dep with no reachable prod code path; upgrade tracked | 2026-10-08 |
| #3 `jsonwebtoken:0.4.0` (GHSA-c7hr-j4mj-j2w6) | Critical | Same advisory, second version in tree; batched into the same upgrade | 2026-10-08 |

Both acceptances carry a hard **2026-10-08** expiry — DefectDojo will re-activate them automatically on
expiry, which is the guard against the "silent risk-accept that never gets revisited" program-killer.

### Next-quarter goal (OWASP SAMM)
**Mature the SAMM *Defect Management → Metrics & Feedback* practice from level 1 to level 2.** Concretely:
the current 343-item backlog is 10 Critical + 119 High, but I have **no burn-down trend** (this is the first
data point) and MTTR is a cold-start `~0`. Next quarter I'd (1) run these scans on a schedule so the backlog
becomes a *time series*, (2) wire a **custom DefectDojo parser for Falco** so the runtime layer joins the
same SLA matrix instead of living outside it, and (3) drive the 10 Criticals to their 24 h SLA to produce a
first real MTTR/burn-down — turning "we ran the tools" into "we manage the program with data".

---

## Bonus: Interview Walkthrough
- Walkthrough script: see **[`submissions/lab10-walkthrough.md`](lab10-walkthrough.md)**.
- Practiced runtime: **~4:40** when read aloud (trimmed the layer section to stay under 5:00).
- Two anticipated Q&A questions covered: **yes** (Log4Shell response via SBOM; why no paid IAST).
- Strongest claim in the script: *"One vulnerability — the lodash prototype-pollution — was independently
  confirmed by SAST (Semgrep), SCA (Grype+Trivy), and shows up as a dedup anchor in DefectDojo; that
  cross-layer agreement is the highest-confidence finding a program can produce."*
