# Lab 7 — Submission

> Image: `bkimminich/juice-shop:v20.0.0`. Cluster: `kind` (context `kind-lab7`, k8s v1.34).
> Tools: Trivy 0.71.1, kubectl v1.34, kind 0.32, Conftest (via `openpolicyagent/conftest`).

## Task 1: Trivy Image + Config Scan

### Image scan severity breakdown (`--severity HIGH,CRITICAL`)
| Severity | Total | With fix available |
|----------|------:|------------------:|
| Critical | 5 | 4 |
| High | 43 | 42 |
| **Total** | **48** | **46** |

### Top 10 CVEs with fixes
| CVE | Severity | Package | Installed | Fix |
|-----|----------|---------|-----------|-----|
| CVE-2023-46233 | CRITICAL | crypto-js | 3.3.0 | 4.2.0 |
| CVE-2015-9235 | CRITICAL | jsonwebtoken | 0.1.0 | 4.2.2 |
| CVE-2015-9235 | CRITICAL | jsonwebtoken | 0.4.0 | 4.2.2 |
| CVE-2019-10744 | CRITICAL | lodash | 2.4.2 | 4.17.12 |
| CVE-2026-45447 | HIGH | libssl3t64 | 3.5.5-1~deb13u2 | 3.5.6-1~deb13u2 |
| NSWG-ECO-428 | HIGH | base64url | 0.0.6 | >=3.0.0 |
| CVE-2020-15084 | HIGH | express-jwt | 0.1.3 | 6.0.0 |
| CVE-2022-25881 | HIGH | http-cache-semantics | 3.8.1 | 4.1.1 |
| CVE-2022-23539 | HIGH | jsonwebtoken | 0.1.0 | 9.0.0 |
| NSWG-ECO-17 | HIGH | jsonwebtoken | 0.1.0 | >=4.2.2 |

46 of 48 HIGH/CRITICAL findings have a fix — triage shortcut (fix-available AND severity ≥ HIGH first)
means almost the entire high-severity set is a dependency-bump away; only 2 (both OS-package CVEs with no
Debian fix yet) drop to the mitigation track.

### Dockerfile misconfig scan (`trivy config`)
The intentionally-bad Dockerfile (`FROM node:latest`, `USER root`, `EXPOSE 22`, `ADD <url>`) produced:
| ID | Severity | Finding |
|----|----------|---------|
| DS-0002 | HIGH | Image user should not be 'root' |
| DS-0001 | MEDIUM | ':latest' tag used |
| DS-0004 | MEDIUM | Port 22 (SSH) exposed |
| DS-0026 | LOW | No HEALTHCHECK defined |

### Compared to Lab 4's Grype scan (same image)
1. **Found by BOTH — CVE-2019-10744** (lodash 2.4.2 prototype pollution, Critical). Trivy reports it under
   the CVE ID; Lab 4's Grype reported it as **GHSA-jf85-cpcp-j695** with `relatedVulnerabilities` =
   `CVE-2019-10744`. Same underlying bug — the tools just differ on *primary identifier* (Grype prefers
   GitHub Security Advisory IDs for npm; Trivy prefers CVE IDs). A naive ID diff would wrongly call this
   "divergent."
2. **Found by ONE only — CVE-2022-4899** (`libzstd`/`zstd`, an OS package, High). **Grype flagged it in
   Lab 4; Trivy does NOT** (confirmed absent from this scan). Cause: for OS packages Trivy leans on the
   **Debian security tracker's per-release status** and suppresses CVEs the distro marks not-affected /
   already-fixed for that exact `deb13` build, whereas Grype matches the **upstream advisory's affected
   version range**. This is the classic distro-data-vs-upstream-range divergence (DB *scope*, not DB
   *freshness*) — both scans ran on fresh DBs the same day.

---

## Task 2: Kubernetes Hardening

### Manifests
`namespace.yaml` PSS labels (all three modes = restricted):
```yaml
pod-security.kubernetes.io/enforce: restricted
pod-security.kubernetes.io/warn: restricted
pod-security.kubernetes.io/audit: restricted
```
`deployment.yaml` securityContext (pod + container), as read back from the live pod:
```yaml
# pod-level
securityContext:
  runAsNonRoot: true
  runAsUser: 65532        # the juice-shop v20 image runs as UID 65532 (distroless), NOT 1000
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile: { type: RuntimeDefault }
# container-level
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities: { drop: ["ALL"] }
```
`networkpolicy.yaml` (default-deny + explicit allows):
```yaml
policyTypes: [Ingress, Egress]
ingress:                      # HTTP :3000 from within the cluster only
  - from: [{ namespaceSelector: {} }]
    ports: [{ protocol: TCP, port: 3000 }]
egress:                       # DNS to kube-system + outbound HTTPS only
  - to: [{ namespaceSelector: { matchLabels: { kubernetes.io/metadata.name: kube-system } } }]
    ports: [{ protocol: UDP, port: 53 }, { protocol: TCP, port: 53 }]
  - to: [{ ipBlock: { cidr: 0.0.0.0/0 } }]
    ports: [{ protocol: TCP, port: 443 }]
```
Also: dedicated `ServiceAccount` with `automountServiceAccountToken: false` (verified `false` on the pod).

> Honest note: `kind`'s default CNI (kindnet) does not *enforce* NetworkPolicy — the policy is admitted
> and correct, but full enforcement needs a policy-capable CNI (Calico/Cilium). PSS `enforce` IS active.

### Pod is running
```
NAME                          READY   STATUS    RESTARTS   AGE
juice-shop-7d754c76f8-v5q6l   1/1     Running   0          53s
```
The namespace enforces PSS `restricted` and the pod was admitted with **no PSS warnings** — proof the spec
is compliant (a non-compliant pod would be rejected at admission).

### Trivy K8s scan
`trivy k8s --include-namespaces juice-shop --scanners misconfig`: **0 misconfigurations** (all severities)
on the running workload — the hardening closes every KSV check Trivy runs against a live pod.
`trivy config labs/lab7/k8s/` on the manifests: **99/101 checks pass**; the only 2 failures are
`KSV-0125` (MEDIUM, "Restrict container images to trusted registries", once per container) — which fires
only because Juice Shop is pulled from Docker Hub, not a hardening gap.

### What broke and how I fixed it
`readOnlyRootFilesystem: true` broke Juice Shop three times, each revealing another write path:
1. **`SQLITE_CANTOPEN`** — it creates its SQLite DB under `/juice-shop/data`.
2. **"Exiting due to unsatisfied precondition"** — a boot check requires `/juice-shop/frontend/dist/.../index.html`;
   it also *rewrites* index.html (runtime config injection) and regenerates `/juice-shop/i18n`.
3. **`questions.map is not a function`** — `/juice-shop/data` **also ships static config** (`data/static/*.yml`),
   so a plain empty volume there breaks the data loader.

The twist: those dirs are **both read (shipped content) and written**, so a blank `emptyDir` masks the
content the app needs. Fix — an **initContainer** (`fs.cpSync`) seeds `data/`, `frontend/`, `i18n/`,
`.well-known/`, `ftp/` from the image into their emptyDirs *before* the app starts; `logs/` and `/tmp` are
plain empty emptyDirs. `fsGroup: 65532` makes them group-writable by the UID-65532 app.

---

## Bonus: Conftest Policy

### Policy (`labs/lab7/policies/pod-hardening.rego`)
```rego
package main
import rego.v1

podspec := input.spec.template.spec if input.kind == "Deployment"
podspec := input.spec if input.kind == "Pod"

deny contains msg if {
    podspec
    not podspec.securityContext.runAsNonRoot == true
    msg := "pod securityContext.runAsNonRoot must be true"
}
deny contains msg if {
    some c in podspec.containers
    not c.securityContext.readOnlyRootFilesystem == true
    msg := sprintf("container %q must set securityContext.readOnlyRootFilesystem: true", [c.name])
}
deny contains msg if {
    some c in podspec.containers
    not c.securityContext.allowPrivilegeEscalation == false
    msg := sprintf("container %q must set securityContext.allowPrivilegeEscalation: false", [c.name])
}
deny contains msg if {
    some c in podspec.containers
    not "ALL" in {cap | some cap in c.securityContext.capabilities.drop}
    msg := sprintf("container %q must drop ALL capabilities", [c.name])
}
```

### PASS on hardened manifest
```
$ conftest test labs/lab7/k8s/deployment.yaml --policy labs/lab7/policies
8 tests, 8 passed, 0 warnings, 0 failures, 0 exceptions
```

### FAIL on bad manifest
```
$ conftest test bad-pod.yaml --policy labs/lab7/policies
FAIL - bad-pod.yaml - main - container "app" must drop ALL capabilities
FAIL - bad-pod.yaml - main - container "app" must set securityContext.allowPrivilegeEscalation: false
FAIL - bad-pod.yaml - main - container "app" must set securityContext.readOnlyRootFilesystem: true
FAIL - bad-pod.yaml - main - pod securityContext.runAsNonRoot must be true
4 tests, 0 passed, 0 warnings, 4 failures, 0 exceptions
```

### What this prevents at CI time
This gate catches **privilege-and-isolation misconfigurations** (root containers, writable root FS,
escalation-allowed, un-dropped capabilities — the container-escape enablers from "containers don't
contain") *before* the manifest is ever applied. Catching it at **CI time** is better than relying only on
**admission-time** PSS because CI fails the pull request with a clear diff-scoped message while the change
is still cheap to fix, keeps a non-compliant manifest out of `main` entirely, and works even for clusters
whose admission controller is misconfigured or bypassed — defense in depth: the same rule is enforced at
two stages (CI shift-left + admission), so a gap in one is covered by the other.
