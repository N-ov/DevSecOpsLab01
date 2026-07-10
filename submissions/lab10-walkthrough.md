# 5-Minute DevSecOps Program Walkthrough — OWASP Juice Shop

## (0:00–0:30) Context
I built an end-to-end DevSecOps program around OWASP Juice Shop v20 as the target of record — one
deliberately-vulnerable app carried through every layer from commit to runtime. Everything is scanned,
signed, or verified: secrets are blocked pre-commit, dependencies get an SBOM + two SCA scanners, the code
gets SAST, the IaC gets policy scanning, the image is Cosign-signed with its SBOM attested, the K8s
deployment is PSS-restricted, runtime is watched by Falco, and all of it aggregates into DefectDojo under a
single SLA matrix.

## (0:30–2:00) The layers
Walking the pipeline top to bottom:
- **Pre-commit** — gitleaks blocks secret commits; every commit is SSH-signed and shows *Verified* on
  GitHub (STRIDE-R / repudiation control).
- **Build** — Syft generates a CycloneDX SBOM; Grype and Trivy both scan it for CVEs; Semgrep runs SAST
  (OWASP-Top-10 ruleset) against the pinned source.
- **Pre-deploy** — Checkov + KICS scan the Terraform/Pulumi/Ansible IaC; Cosign signs the image *by digest*
  and attaches the SBOM as an in-toto attestation; a Conftest/Rego gate fails CI on any pod missing
  non-root / read-only-root / dropped-capabilities.
- **Deploy** — the workload runs under Pod Security Standards **restricted**: non-root UID, read-only root
  filesystem (with an initContainer seeding the writable dirs), all Linux capabilities dropped, a
  default-deny NetworkPolicy, and no auto-mounted service-account token.
- **Runtime** — Falco (modern eBPF) fires on shell-in-container, sensitive-file reads, /tmp writes, and a
  custom cryptominer rule.
- **Program** — DefectDojo ingests every scanner's output, deduplicates across tools, and applies a
  24h/7d/30d/90d SLA matrix.

## (2:00–3:00) Findings + closures
- The program aggregates to **348 unique findings** from 396 raw (48 cross-scan duplicates collapsed).
- I closed 3 High-severity stale-dependency findings this period and **risk-accepted 2 Criticals** — the
  `jsonwebtoken 0.x` transitive advisories — each with a hard **2026-10-08 expiry** so they can't rot
  silently in the backlog.
- The strongest finding is the **lodash prototype-pollution (CVE-2019-10744)**: Semgrep flagged the sink in
  source, Grype and Trivy flagged the package, and in DefectDojo it's a dedup anchor across three scans —
  cross-layer agreement is the highest-confidence result a program can produce, and the fix is a one-line
  dependency bump.

## (3:00–4:00) Metrics
- **Backlog**: 343 open — 10 Critical, 119 High, 170 Medium — this is the baseline data point.
- **MTTR**: ~0 days on what's closed so far; honestly a cold start, but the *cadence* already matches DORA
  "Elite" (< 1 day) — the work is scaling the *volume*, not the speed.
- **SLA compliance**: 100 % in-SLA today, but the 10 Criticals breach their 24 h window tomorrow — that's
  the first real burn-down test.
- **Dedup ratio**: 12 % of raw findings were duplicates, all from re-scanning the same image with a second
  tool — which is exactly why you aggregate instead of reading ten separate reports.

## (4:00–4:30) Next steps
If I had another quarter I'd ship a **custom DefectDojo parser for Falco** so the runtime layer lands under
the same SLA matrix, and I'd put every scan on a schedule so the 343-item backlog becomes a burn-down *trend*
instead of a snapshot — that's the SAMM *Defect Management* jump from "we scan" to "we manage with data".

## (4:30–5:00) Q&A anticipation
**Q: "Log4Shell drops tomorrow — what do you do?"** I don't rebuild or guess. The image is signed with its
CycloneDX SBOM attached as a Cosign attestation, so I pull the attestation for the exact deployed digest,
`grep` the SBOM for the vulnerable coordinate, and get a tamper-evident yes/no on exposure in seconds — then
re-run Grype against that same stored SBOM to confirm. Detection is a lookup, not a fire drill.

**Q: "Why only open-source — no paid IAST/DAST?"** Honest tradeoff: this program optimizes for *coverage and
verifiability* over a single deep tool. Semgrep+ZAP give me static+dynamic overlap, and the SBOM+signing
chain gives me provenance no scanner sells. IAST would add runtime taint-tracking I don't have — that's the
first thing I'd pilot with a budget, measured against whether it actually shrinks the High backlog faster
than the current stack.
