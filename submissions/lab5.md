# Lab 5 — Submission

> Target: `bkimminich/juice-shop:v20.0.0` on Docker network `lab5-net`.
> Tools: OWASP ZAP `ghcr.io/zaproxy/zaproxy:stable`, Semgrep CE (`semgrep/semgrep:latest`).
> Source scanned: `juice-shop` cloned at tag **v20.0.0** (matches the running container).

## Task 1: DAST with OWASP ZAP

### Baseline (unauthenticated) scan
- Duration: ~1 minute (passive only — spider + passive rules)
- Total alerts: **10** · Instances: 42 · Unique URLs with findings: 15

| Severity | Count |
|----------|------:|
| High | 0 |
| Medium | 2 |
| Low | 5 |
| Informational | 3 |

### Authenticated full scan
- Duration: ~9 minutes (spider 18s + AJAX spider 1m29s + active scan 7m18s)
- Total alerts: **12** · Instances: 42 · Unique URLs with findings: 22
- Logged in as `admin@juice-sh.op` via the Automation Framework JSON auth (`zap-auth.yaml`)

| Severity | Count |
|----------|------:|
| High | 1 |
| Medium | 4 |
| Low | 3 |
| Informational | 4 |

### The "10–20× more" claim (Lecture 5 slide 11)
- Ratio (auth alerts / baseline alerts): **12 / 10 = 1.2×** (and instance counts were identical at 42/42).
- **My run did NOT match the lecture's 10–20×** — and the reason is instructive, not a failed scan.
  Two things compress the *count*: (1) ZAP de-duplicates alerts to one per rule and the config caps
  output (`maxAlertsPerRule: 10`, ~5 instances shown per rule), so raw counts saturate quickly; and
  (2) Juice Shop's unauthenticated surface is already large (the SPA serves most routes pre-login), so
  the baseline spider already sees a lot. The lecture's 10–20× assumes a deep authenticated surface and
  an *uncapped* active scan. **Where the auth scan actually wins is severity/criticality, not volume:**
  it surfaced an entirely new **High-severity SQL Injection** plus a cluster of session/auth-management
  findings that a passive baseline is structurally incapable of producing. Quality over quantity.

### Two alerts only the authenticated scan found
1. **SQL Injection — High.** Found at `GET /rest/products/search?q='(` (param `q`). Unreachable to the
   baseline because the baseline runs **passive only** — it never injects attack payloads, so injection
   flaws are invisible to it by construction; only the authenticated run's *active* scanner sent the
   malicious `'(` payload that triggered the `HTTP 500`.
2. **Session ID in URL Rewrite — Medium** (and the related *Session Management Response Identified* /
   *Authentication Request Identified* info alerts). These only exist once the scanner has **logged in**:
   there is no session token or post-login response for an anonymous baseline crawl to observe, so the
   session-handling weakness simply isn't present in the unauthenticated view.

---

## Task 2: SAST with Semgrep

Configs: `p/owasp-top-ten` + `p/javascript` + `p/secrets`, against the pinned v20.0.0 clone
(`--exclude=test`). 38 parser edge-cases were skipped (TS sources) — they did not block the scan.

### Semgrep severity breakdown
| Severity | Count |
|----------|------:|
| ERROR | 12 |
| WARNING | 10 |
| INFO | 0 |
| **Total** | **22** |

### Top rules by frequency
| Rule ID | Count | OWASP category |
|---------|------:|----------------|
| javascript.sequelize.security.audit.sequelize-injection-express.express-sequelize-injection | 6 | A03 Injection |
| yaml.github-actions.security.run-shell-injection.run-shell-injection | 5 | A03 Injection (CI/CD) |
| javascript.express.security.audit.express-check-directory-listing.express-check-directory-listing | 4 | A05 Security Misconfiguration |
| javascript.express.security.audit.express-res-sendfile.express-res-sendfile | 4 | A01 Broken Access Control (path traversal) |
| javascript.express.security.audit.express-open-redirect.express-open-redirect | 1 | A01 Broken Access Control |
| javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret | 1 | A02 Cryptographic Failures |
| javascript.lang.security.audit.code-string-concat.code-string-concat | 1 | A03 Injection |

### Triage shortcut (Lecture 5 slide 8)
**Fix `express-sequelize-injection` in the `routes/` files first.** It's the highest-frequency rule (6),
AND it's the only finding **independently confirmed by DAST** (ZAP's High SQL Injection), AND it's the
highest-impact class (raw `sequelize.query` string interpolation → data exfiltration via UNION and the
classic `' OR 1=1--` auth bypass). Note the nuance the count hides: 4 of the 6 hits are in
`data/static/codefixes/` (non-routed challenge snippets — see FP below); the two that matter are
`routes/search.ts:23` and `routes/login.ts:34`. One pattern-level fix (parameterized queries) closes both
live, exploitable instances — maximum leverage per fix.

### False-positive sample
`data/static/codefixes/dbSchemaChallenge_1.ts:5` — `express-sequelize-injection`. **Suppress as FP.**
The `data/static/codefixes/*.ts` files are static answer-snippets rendered by Juice Shop's in-app
"Coding Challenge" feature; they are never `import`ed, routed, or executed by the server. The taint
pattern matches, but the code has **zero runtime attack surface** (dead code w.r.t. the running app), so
it's a false positive for *exploitability*. The honest fix is a path-scoped ignore (`data/static/codefixes/`),
not touching the snippets — exactly the "narrow allowlist vs broad path exclusion" trade-off from Lab 3.

---

## Bonus: SAST/DAST Correlation

### Correlation table
| # | OWASP cat | ZAP alert | ZAP URI | Semgrep rule | Semgrep file:line | Confidence |
|---|-----------|-----------|---------|--------------|-------------------|------------|
| 1 | A03 Injection | SQL Injection (High) | `GET /rest/products/search?q='(` | express-sequelize-injection | `routes/search.ts:23` | **High — both tools agree** |

> One rock-solid cross-tool correlation. The remaining ZAP alerts are runtime concerns (missing security
> headers, session-in-URL) with no static signature, and the remaining Semgrep findings (hardcoded JWT
> secret, open redirect, sendfile path traversal) weren't actively exercised by the ZAP run — a good
> illustration that SAST and DAST overlap only where a code-level sink meets a reachable, attacked route.

### Strongest correlation deep-dive

**1. Vulnerable code** — `routes/search.ts:23` (Semgrep `express-sequelize-injection`):
```ts
let criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
criteria = (criteria.length <= 200) ? criteria : criteria.substring(0, 200)
models.sequelize.query(
  `SELECT * FROM Products WHERE ((name LIKE '%${criteria}%' OR description LIKE '%${criteria}%') AND deletedAt IS NULL) ORDER BY name`
)
```
User input `req.query.q` is string-interpolated straight into a raw SQL string — the textbook injection sink.

**2. Working payload** — from ZAP's authenticated active scan:
```
GET http://juice-shop:3000/rest/products/search?q='(
param: q   attack: '(   evidence: HTTP/1.1 500 Internal Server Error
```
The unbalanced `'(` breaks out of the `'%...%'` literal and corrupts the SQL grammar → 500. The same hole
is exploited with a UNION payload (`')) UNION SELECT ... --`) to exfiltrate the Users table.

**3. The fix** — parameterized query (Sequelize replacements), no string interpolation:
```ts
models.sequelize.query(
  'SELECT * FROM Products WHERE ((name LIKE :term OR description LIKE :term) AND deletedAt IS NULL) ORDER BY name',
  { replacements: { term: `%${criteria}%` }, type: QueryTypes.SELECT }
)
```
The driver now binds `:term` as data, so `'(` (or any payload) can never alter query structure.

**4. Why both tools caught it.** Static + dynamic converged because this is a *direct* taint path with no
sanitizer: Semgrep traced `req.query.q → sequelize.query(...)` in source (a reachable Express route sink),
while ZAP, from the outside, hit the very same route with a malformed string and observed the database
error leak through as a 500. SAST proved the sink exists in code; DAST proved it's live and exploitable
over HTTP — the same bug, seen from both ends.

### Reflection
This is "the highest-confidence finding type" because two independent methods agree. In a real PR review I'd
want the **DAST evidence first**: the SAST hit tells me a dangerous *pattern* exists, but the working ZAP
payload (`q='(` → 500, UNION → data dump) proves it's actually *reachable and exploitable* on the deployed
app — that turns "should fix" into "must fix now," and the reproducible request is exactly what a reviewer
(or a skeptical author) needs to stop arguing and merge the parameterized-query fix.
