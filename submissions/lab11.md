# Lab 11 — BONUS — Submission

> Stack: `nginx:stable-alpine` reverse proxy → `bkimminich/juice-shop:v20.0.0`, docker-compose.
> Self-signed cert (`CN=juice.local`, RSA-4096). WAF layer: `owasp/modsecurity-crs:nginx` (ModSecurity v3 + OWASP CRS v4).

## Task 1: TLS + Security Headers

### nginx.conf (SSL + header sections)
```nginx
listen 443 ssl;
http2 on;
ssl_certificate     /etc/nginx/certs/localhost.crt;
ssl_certificate_key /etc/nginx/certs/localhost.key;
ssl_protocols TLSv1.3;                     # TLS 1.3 ONLY
ssl_prefer_server_ciphers off;             # TLS 1.3 ignores server preference anyway
ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256;
ssl_ecdh_curve X25519:secp384r1;
ssl_session_cache shared:SSL:10m; ssl_session_timeout 1d; ssl_session_tickets off;

add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Content-Security-Policy-Report-Only "default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'" always;

# HTTP :80 server:  return 308 https://$host$request_uri;
```
> Note: nginx's `ssl_ciphers` accepts only TLS ≤1.2 cipher names — the lab's literal
> `ssl_ciphers TLS_AES_128_GCM_SHA256:...` makes nginx abort with *"no cipher match"*. The correct
> place for TLS 1.3 suites is `ssl_conf_command Ciphersuites` (used above).

### A. HTTPS redirect proof
```
HTTP/1.1 308 Permanent Redirect
Location: https://localhost/
```

### B. TLS 1.3 proof
```
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Peer certificate: CN=juice.local
```

### C. Security headers proof (all 6 present)
```
Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
Content-Security-Policy-Report-Only: default-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'
```

### What each header defends against
- **HSTS**: forces the browser to use HTTPS for 2 years even if the user types `http://`, defeating SSL-strip / downgrade MITM on the first and subsequent visits.
- **X-Content-Type-Options: nosniff**: stops the browser from MIME-sniffing a response into an executable type (e.g. treating an uploaded `.txt` as JavaScript), killing a class of stored-XSS-via-upload.
- **X-Frame-Options: DENY**: forbids the page from being embedded in any `<iframe>`, preventing clickjacking / UI-redress attacks.
- **Referrer-Policy**: strips the path/query from the `Referer` header on cross-origin navigations, so session tokens or IDs in URLs don't leak to third-party sites.
- **Permissions-Policy**: hard-denies the page (and its iframes) access to camera, microphone and geolocation, shrinking the attack surface a compromised script can abuse.
- **Content-Security-Policy(-Report-Only)**: constrains where scripts/styles/images may load from; in Report-Only mode it flags violations without breaking Juice Shop's inline scripts, so the policy can be tightened iteratively before enforcing.

---

## Task 2: Production Posture

### Rate limit proof (60 rapid POSTs to /rest/user/login)
| HTTP code | Count out of 60 |
|-----------|----------------:|
| 401 (passed to app) | 6 |
| 429 (rate-limited by nginx) | 54 |
| 5xx | 0 |

The zone is `rate=10r/m` with `burst=5 nodelay` → ~6 requests admitted immediately (1 + burst of 5), the
remaining **54 rejected with 429** — exactly the fail-closed behaviour we want on an auth endpoint.

### Timeout enforced (slowloris)
Sent an incomplete request header over TLS and waited:
```
nginx responded/closed after 10.0s
```
`client_header_timeout 10s` fired at exactly 10.0s and closed the half-open connection — a slowloris client
holding the header open indefinitely is cut off instead of tying up a worker.

### Cipher hardening
```
Protocol: TLSv1.3
Cipher    : TLS_AES_256_GCM_SHA384
Peer Temp Key: X25519, 253 bits
```
AEAD TLS 1.3 suite + X25519 ephemeral key exchange (forward secrecy) — Mozilla "Modern" posture.

### Cert rotation runbook (7 steps)
1. **Detect expiry**: monitor with `openssl x509 -enddate -noout -in localhost.crt` in a cron/Prometheus
   blackbox exporter; alert at 30/14/7 days remaining.
2. **Order new cert**: request the replacement (ACME/`certbot` for Let's Encrypt, or the internal CA) into a
   *staging* path — never overwrite the live file yet.
3. **Validate**: verify the new cert's chain, key match (`openssl x509 -modulus` == `openssl rsa -modulus`),
   SANs, and validity window before it goes anywhere near nginx.
4. **Atomic swap**: write to a new file and `mv` it over the target (atomic rename), or symlink-swap
   `certs/current -> certs/2026-xx`, so nginx never reads a half-written file.
5. **Verify**: `nginx -t` (config test) then `nginx -s reload` (graceful, no dropped connections); confirm
   with `openssl s_client -connect host:443` that the new `notAfter` and fingerprint are served.
6. **Rollback plan**: keep the previous cert+key one symlink back; if step 5 fails, repoint the symlink and
   `nginx -s reload` — recovery is one atomic swap, no re-issue needed.
7. **Audit**: log the rotation (who/when/old+new fingerprints) to the change record and update the expiry
   monitor's baseline.

### What OCSP stapling buys you
OCSP stapling has nginx fetch the CA's signed "this cert isn't revoked" response and **staple** it into the
TLS handshake, so the *client* doesn't make its own privacy-leaking round-trip to the CA and the handshake
is faster and more reliable. It's meaningless for this lab because a **self-signed cert has no issuing CA
and no OCSP responder** — there's nothing to check revocation against — so `ssl_stapling` is left `off` here
and documented as production-only (it needs a publicly-trusted, CA-issued cert with an OCSP URL).

---

## Bonus: WAF Sidecar with OWASP CRS

### Setup choice
- WAF used: **ModSecurity v3** (libmodsecurity3) via the `owasp/modsecurity-crs:nginx` image.
- OWASP CRS version: **v4.x** (bundled in the image).
- Paranoia level: **1** (production-safe starting point).
- Chose ModSecurity over Coraza because the OWASP CRS docs and the official pre-wired image make it the
  gentler, reproducible path (Coraza is the modern Go reimplementation at ~70% parity — either works).

### Attack payload sent
`GET /rest/products/search?q=' OR 1=1--` (URL-encoded `q=%27%20OR%201=1--`)

### Before WAF (Nginx alone, :443)
```
no-waf (nginx:443): HTTP 500
```
The plain reverse proxy forwards the payload straight to Juice Shop, which returns a 500 (the SQL injection
reaches the backend — nginx never inspected the query string).

### After WAF (ModSecurity + CRS, :8080)
```
with-waf (modsec:8080): HTTP 403
with-waf clean request (q=apple): HTTP 200
```
The WAF blocks the injection with 403 while legitimate traffic still passes 200.

### Audit log excerpt (the rule that fired)
```
ruleId=942100 | SQL Injection Attack Detected via libinjection | Matched Data: s&1c found within ARGS:q: ' OR 1=1--
ruleId=949110 | Inbound Anomaly Score Exceeded (Total Score: 5)
```
Rule ID: **942100** — OWASP CRS "SQL Injection Attack Detected via libinjection"; the request crossed the
inbound anomaly-score threshold (949110) and was denied.

### Tradeoff analysis
The WAF buys a **generic, request-time signature layer** that catches injection/XSS/traversal payloads the
SAST/DAST/Conftest gates can't — those run at build/deploy time against *my* code and manifests, whereas the
WAF inspects *live traffic* and covers the app's runtime behaviour + third-party components I don't control.
It **costs** false positives that grow sharply with paranoia level (PL4 blocks legitimate traffic — you must
tune per-endpoint), plus ops overhead (another proxy hop, rule/CRS updates, cert+config sprawl) and latency.
I would **not** put a WAF in front of a service that's already strongly typed and parameterized end-to-end
with no untrusted input surface (e.g. an internal gRPC service behind mTLS on a private network) — there the
WAF adds latency and FP risk while catching nothing the app doesn't already reject.
