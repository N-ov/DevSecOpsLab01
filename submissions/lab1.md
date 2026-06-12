# Lab 1 - Submission

## Triage Report: OWASP Juice Shop

### Scope & Asset
- Asset: OWASP Juice Shop (local lab instance)
- Image: `bkimminich/juice-shop:v20.0.0`
- Image digest: `sha256:fd58bdc9745416afce8184ee0666278a436574633ea7880365153a63bfd418b0`
- Host OS: Microsoft Windows NT 10.0.26200.0
- Docker version: Docker version 29.5.3, build d1c06ef

### Deployment Details
- Run command used: `docker run -d --name juice-shop -p 127.0.0.1:3000:3000 bkimminich/juice-shop:v20.0.0`
- Access URL: http://127.0.0.1:3000
- Network exposure: 127.0.0.1 only? [x] Yes [ ] No
- Container restart policy: default `no`

### Health Check
- HTTP code on `/`: 200
- API check (first 200 chars of `/api/Products`):
  ```
  {"status":"success","data":[{"id":1,"name":"Apple Juice (1000ml)","description":"The all-time classic.","price":1.99,"deluxePrice":0.99,"image":"apple_juice.jpg","createdAt":"2026-06-12T14:05:08.073Z"
  ```
- Product count from `/api/Products`: 46
- Application version: `{"version":"20.0.0"}`
- Container uptime: `juice-shop | Up About a minute | 127.0.0.1:3000->3000/tcp`

### Initial Surface Snapshot (from browser/API exploration)
- Login/Registration visible: [x] Yes [ ] No - notes: Juice Shop exposes the standard Angular single-page storefront, including account workflows reachable from the client UI.
- Product listing/search present: [x] Yes [ ] No - notes: `/api/Products` returned 46 catalog items without authentication.
- Admin or account area discoverable: [x] Yes [ ] No - notes: the `X-Recruiting: /#/jobs` response header exposes an additional client route; account functionality is part of the public UI.
- Client-side errors in DevTools console: [ ] Yes [x] No - notes: no browser console was available in this environment; HTTP/API checks succeeded for the main page and product API.
- Pre-populated local storage / cookies: not directly inspected because in-app browser automation was unavailable; unauthenticated API responses show catalog and reviews are reachable before login.
- Product reviews: `GET /rest/products/1/reviews` returned HTTP 200 with two review records without authentication.
- Unexpected path behavior: `GET /api/Products/1/reviews` returned an Express 500 error page (`Unexpected path`), while `GET /rest/products/1/reviews` worked.

### Security Headers (Quick Look)
Run: `curl -I http://127.0.0.1:3000`. Output:
```
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Feature-Policy: payment 'self'
X-Recruiting: /#/jobs
Accept-Ranges: bytes
Cache-Control: public, max-age=0
Last-Modified: Fri, 12 Jun 2026 14:05:08 GMT
ETag: W/"26af-19ebc26a0c8"
Content-Type: text/html; charset=UTF-8
Content-Length: 9903
Vary: Accept-Encoding
Date: Fri, 12 Jun 2026 14:05:32 GMT
Connection: keep-alive
Keep-Alive: timeout=5
```

Which of these are MISSING? (cross-reference Lecture 1 OWASP Top 10:2025 - A06)
- [x] `Content-Security-Policy`
- [x] `Strict-Transport-Security`
- [ ] `X-Content-Type-Options: nosniff`
- [ ] `X-Frame-Options`

### Top 3 Risks Observed
1. **Overly permissive browser policy surface** - The response is missing `Content-Security-Policy`, so the browser has fewer guardrails against injected script execution. This maps to OWASP A06 Security Misconfiguration because hardening headers are part of secure deployment configuration.
2. **Unauthenticated data exposure** - The product catalog and product reviews are available without login, including review authors such as `admin@juice-sh.op`. For a training target this is expected, but in a real system it would need a data classification decision and maps to OWASP A01 Broken Access Control when sensitive records are exposed without authorization.
3. **Verbose server error path** - An unexpected endpoint such as `/api/Products/1/reviews` returns a 500 page that reveals Express framework details and stack trace paths. This maps to OWASP A05 Security Misconfiguration because production error handling should avoid leaking implementation details.

## PR Template Setup

- File: `.github/PULL_REQUEST_TEMPLATE.md`
- Sections included: Goal / Changes / Testing / Artifacts & Screenshots
- Checklist items:
  - Title is clear (`feat(labN): <topic>` style)
  - No secrets/large temp files committed
  - Submission file at `submissions/labN.md` exists
- Auto-fill verified: [x] Yes - PR body follows the template sections in https://github.com/N-ov/DevSecOpsLab01/pull/1

## GitHub Community

Stars help open-source users bookmark projects, signal interest, and give maintainers visible feedback that their work is useful. Following developers helps a team discover each other's projects and activity, which supports collaboration during the course and builds professional awareness over time.

- Starred repositories:
  - `N-ov/DevSecOpsLab01`
  - `simple-container-com/api`
- Course staff follows:
  - `Cre-eD`
  - `Naghme98`
  - `pierrepicaud`
- Status: pending explicit confirmation before changing the account's public follow graph.
- Followed classmates: pending three GitHub usernames from the course roster and explicit confirmation.

## Bonus: CI Smoke Test

- Workflow file: `.github/workflows/lab1-smoke.yml`
- Trigger: `pull_request` on main
- Run URL (must be green): https://github.com/N-ov/DevSecOpsLab01/actions/runs/27421545800
- Workflow run duration: 19s
- Curl response excerpt:
  ```
  HTTP 000
  HTTP 200

  HTTP/1.1 200 OK
  Access-Control-Allow-Origin: *
  X-Content-Type-Options: nosniff
  X-Frame-Options: SAMEORIGIN
  Feature-Policy: payment 'self'
  X-Recruiting: /#/jobs
  Content-Type: application/json; charset=utf-8
  Content-Length: 20

  {"version":"20.0.0"}true
  ```
