# Lab 2 - Submission

## Task 1: Baseline Threat Model

### Generated artifacts
- Model: `labs/lab2/threagile-model.yaml`
- Output directory: `labs/lab2/output/` (generated locally, gitignored)
- Generated files used: `report.pdf`, `risks.json`, `stats.json`, `data-asset-diagram.png`, `data-flow-diagram.png`
- Note: Excel outputs were disabled because Threagile failed on this model with `the sheet name length exceeds the 31 characters limit`; JSON/PDF/PNG outputs were generated successfully.

### Risk count by severity
| Severity | Count |
|----------|------:|
| Critical | 0 |
| High | 0 |
| Elevated | 4 |
| Medium | 14 |
| Low | 5 |
| **Total** | 23 |

### Top 5 risks
1. **cross-site-scripting** - Cross-Site Scripting risk at `Juice Shop Application`; severity elevated; affecting `juice-shop`.
2. **missing-authentication** - Missing Authentication on `Reverse Proxy -> Juice Shop Application` link `To App`; severity elevated; affecting `juice-shop`.
3. **unencrypted-communication** - Unencrypted Communication on `Reverse Proxy -> Juice Shop Application` link `To App`; severity elevated; affecting `reverse-proxy`.
4. **unencrypted-communication** - Unencrypted Communication on `User Browser -> Juice Shop Application` link `Direct to App (no proxy)` carrying auth/session data; severity elevated; affecting `user-browser`.
5. **container-baseimage-backdooring** - Container Base Image Backdooring risk at `Juice Shop Application`; severity medium; affecting `juice-shop`.

### STRIDE mapping
- Risk 1: **T/I/E** - XSS can tamper with client-side page behavior, expose user/session data, and execute attacker-controlled actions in a victim context.
- Risk 2: **S/E** - Missing authentication between the reverse proxy and application lets requests reach the app without strong identity proof at that boundary.
- Risk 3: **I/T** - Plain HTTP between proxy and app allows disclosure and modification of traffic inside the host/container path.
- Risk 4: **I/T/S** - Direct HTTP from browser to app exposes credentials or tokens and makes spoofing or session takeover easier.
- Risk 5: **T/E** - A backdoored container base image can alter application behavior and potentially run with the app's privileges.

### Trust boundary observation
The `User Browser -> Juice Shop Application` direct access arrow crosses from the untrusted `Internet` boundary into the `Container Network` boundary. It is attractive to an attacker because it carries `tokens-sessions` data and, in the baseline model, uses HTTP on the direct path, so an attacker positioned on that route could observe or tamper with authentication material.

## Task 2: Secure Variant & Diff

### Secure model changes
- Changed direct browser-to-app traffic from `protocol: http` to `protocol: https`.
- Changed reverse-proxy-to-app traffic from `protocol: http` to `protocol: https`.
- Kept outbound WebHook traffic on `protocol: https` and clarified the description as HTTPS POST.
- Changed `Persistent Storage` encryption from `none` to `data-with-symmetric-shared-key`.
- Added prepared-statement/parameterized-query notes to the app and storage descriptions.
- Disabled plain log-at-rest exposure by encrypting the storage asset that stores logs.

### Risk count comparison
| Severity | Baseline | Secure | Delta |
|----------|---------:|-------:|------:|
| Critical | 0 | 0 | 0 |
| High | 0 | 0 | 0 |
| Elevated | 4 | 2 | -2 |
| Medium | 14 | 13 | -1 |
| Low | 5 | 5 | 0 |
| **Total** | 23 | 20 | -3 |

### Which rules are GONE in the secure variant?
1. `unencrypted-communication@user-browser>direct-to-app-no-proxy@user-browser@juice-shop` - fixed by changing the direct browser-to-app protocol from `http` to `https`.
2. `unencrypted-communication@reverse-proxy>to-app@reverse-proxy@juice-shop` - fixed by changing the internal proxy-to-app protocol from `http` to `https`.
3. `unencrypted-asset@persistent-storage` - fixed by changing persistent storage encryption from `none` to `data-with-symmetric-shared-key`.

### Which rules are STILL THERE in the secure variant?
1. `cross-site-scripting@juice-shop` still fires because TLS and encrypted storage do not remove unsafe client-side rendering or stored/reflected script injection paths. This needs input/output encoding, CSP, sanitizer coverage, and tests against the app behavior.
2. `missing-authentication@reverse-proxy>to-app@reverse-proxy@juice-shop` still fires because HTTPS protects transport but does not prove the proxy or caller identity to the app. The link still needs a stronger authentication/authorization model, such as mTLS, signed internal headers, or an authenticated service identity.

### Honesty check
The total did not drop more than 50%; it dropped from 23 to 20 risks, about 13%. These hardening changes are still high-value because they remove transport and at-rest exposure with small configuration changes, but most remaining risks are application or architecture concerns that require code changes, identity design, hardening, and supply-chain controls.

## Bonus Task: Auth Flow Threat Model

### Risk count
| Severity | Count |
|----------|------:|
| Critical | 0 |
| High | 1 |
| Elevated | 2 |
| Medium | 14 |
| Low | 2 |
| **Total** | 19 |

### Three auth-specific risks (NOT in the baseline model's top 5)
1. **sql-nosql-injection** - STRIDE: **T/E** - Mitigation: use parameterized queries for credential checks, keep ORM/query-builder safeguards enabled, and add tests for login SQL injection payloads. This risk appears on the Auth API to User DB credential-check flow.
2. **missing-authentication-second-factor** - STRIDE: **S/E** - Mitigation: require MFA at least for admin-role accounts and sensitive admin operations, not just username/password plus bearer token. This is especially relevant to the `Browser -> Admin Endpoint` JWT flow.
3. **missing-vault** - STRIDE: **I/E** - Mitigation: store JWT signing keys in a vault or managed secret store, rotate them, and keep them out of code, logs, and container images. A leaked signing key lets an attacker forge privileged tokens.

### Reflection
The focused auth model surfaced risks that the architecture-level model only hinted at or did not prioritize, especially credential-check injection, MFA gaps on admin requests, and JWT signing-key storage. The baseline model is useful for boundary and transport risks, while the feature-level model is better at showing how token issuance, verification, and admin authorization can fail.
