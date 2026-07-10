# Lab 9 — Submission

> Falco **0.43.1** in a privileged container, **modern eBPF** driver (WSL2 kernel 6.18, BTF present).
> Proof of driver: `docker logs falco | grep -i probe` → `Opening 'syscall' source with modern BPF probe.`
> Target: `lab9-target` (alpine:3.20). Conftest run via `openpolicyagent/conftest`.

## Task 1: Runtime Detection with Falco

### Baseline alert A — Terminal shell in container
Triggered with `docker exec -t lab9-target /bin/sh -c '…'` (the `-t` matters — the rule requires a tty):
```json
{"rule":"Terminal shell in container","priority":"Notice","source":"syscall",
 "output_fields":{"container.name":"lab9-target","proc.cmdline":"sh -c echo tty-shell-test",
                  "user.name":"root","evt.type":"execve"}}
```

### Baseline alert B — Read sensitive file untrusted (`cat /etc/shadow`)
```json
{"rule":"Read sensitive file untrusted","priority":"Warning","source":"syscall",
 "tags":["T1555","container","filesystem","mitre_credential_access"],
 "output_fields":{"container.name":"lab9-target","fd.name":"/etc/shadow","evt.type":"open",
                  "proc.cmdline":"cat /etc/shadow","proc.name":"cat","user.name":"root"}}
```

### Custom rule (`labs/lab9/falco/rules/custom-rules.yaml`)
```yaml
- rule: Write to /tmp by container
  desc: A process inside a container wrote a file under /tmp (payload staging / drift).
  condition: >
    open_write and container and fd.name startswith /tmp/
  output: >
    Write to /tmp inside container
    (container=%container.name image=%container.image.repository user=%user.name
     file=%fd.name cmd=%proc.cmdline)
  priority: WARNING
  tags: [container, drift, filesystem]
```

### Custom rule fired
`docker exec --user 0 lab9-target /bin/sh -c 'echo test > /tmp/my-write.txt'`:
```json
{"rule":"Write to /tmp by container","priority":"Warning","source":"syscall",
 "tags":["container","drift","filesystem"],
 "output_fields":{"container.name":"lab9-target","fd.name":"/tmp/my-write.txt",
                  "proc.cmdline":"sh -c echo test > /tmp/my-write.txt","user.name":"root"}}
```

### Tuning consideration
This rule will fire on legitimate `/tmp` writes too — logging frameworks, `pip`/`npm` unpacking to
tempdirs, Java's `/tmp/hsperfdata_*`, etc. My tuning approach is an **`exceptions:` block** rather than
piling `and not …` clauses onto the condition: exceptions are a first-class, named, appendable list, so I
can add `[proc.name]` exception tuples like `(java)`, `(pip)`, `(node)` as they're triaged, and each
exception is self-documenting and testable — whereas a growing `and not proc.name=…` chain becomes an
unreadable one-liner that's easy to break. For a truly immutable workload the better long-term fix is
upstream (`readOnlyRootFilesystem: true`, Lab 7) so the write never happens; the Falco rule then only fires
on *real* drift.

---

## Task 2: Conftest Policy-as-Code

### My policy file (`labs/lab9/policies/extra/hardening.rego`)
```rego
package main
import rego.v1

pod := input.spec.template.spec if input.kind == "Deployment"

deny contains msg if {  # 1. non-root (pod or container level)
    pod; some c in pod.containers
    not pod.securityContext.runAsNonRoot == true
    not c.securityContext.runAsNonRoot == true
    msg := sprintf("container %q must run as non-root (runAsNonRoot: true at pod or container level)", [c.name])
}
deny contains msg if {  # 2. no privilege escalation
    pod; some c in pod.containers
    not c.securityContext.allowPrivilegeEscalation == false
    msg := sprintf("container %q must set allowPrivilegeEscalation: false", [c.name])
}
deny contains msg if {  # 3. drop ALL caps
    pod; some c in pod.containers
    not "ALL" in {cap | some cap in c.securityContext.capabilities.drop}
    msg := sprintf("container %q must drop ALL capabilities", [c.name])
}
deny contains msg if {  # 4. memory limit set
    pod; some c in pod.containers
    not c.resources.limits.memory
    msg := sprintf("container %q must set resources.limits.memory", [c.name])
}
deny contains msg if {  # 5. image pinned by digest
    pod; some c in pod.containers
    not contains(c.image, "@sha256:")
    msg := sprintf("container %q image must be pinned by @sha256: digest, not a tag (%s)", [c.name, c.image])
}
```

### Compliant manifest passes (`juice-hardened.yaml`)
```
$ conftest test manifests/k8s/juice-hardened.yaml --policy policies/extra/
10 tests, 10 passed, 0 warnings, 0 failures, 0 exceptions
```

### Non-compliant manifest fails (`juice-unhardened.yaml`)
```
FAIL - juice-unhardened.yaml - main - container "juice" image must be pinned by @sha256: digest, not a tag (bkimminich/juice-shop:latest)
FAIL - juice-unhardened.yaml - main - container "juice" must drop ALL capabilities
FAIL - juice-unhardened.yaml - main - container "juice" must run as non-root (runAsNonRoot: true at pod or container level)
FAIL - juice-unhardened.yaml - main - container "juice" must set allowPrivilegeEscalation: false
FAIL - juice-unhardened.yaml - main - container "juice" must set resources.limits.memory
10 tests, 5 passed, 0 warnings, 5 failures, 0 exceptions
```

### Compose policy generalizes (shipped `compose-security.rego`, `--namespace compose.security`)
```
# hardened compose:
$ conftest test manifests/compose/juice-compose.yml --policy policies/compose-security.rego --namespace compose.security
4 tests, 4 passed, 0 warnings, 0 failures, 0 exceptions

# bad compose (nginx:latest, no user/read_only):
$ conftest test bad-compose.yml --policy policies/compose-security.rego --namespace compose.security
FAIL - bad-compose.yml - compose.security - services must set an explicit non-root user
FAIL - bad-compose.yml - compose.security - services must set read_only: true
4 tests, 2 passed, 0 warnings, 2 failures, 0 exceptions
```
The identical `deny contains msg` pattern reads a **Deployment** (`input.spec.template.spec.containers`)
in my policy and a **compose file** (`input.services`) in the shipped one — same skill, two input shapes.

### Why CI-time vs admission-time
Running **both** is defense in depth. **CI-time** Conftest fails the pull request during review — the
author gets a diff-scoped message while the change is cheap to fix, and a non-compliant manifest never
reaches `main`. **Admission-time** (Kyverno / OPA Gatekeeper at `kubectl apply`) is the backstop: it
catches anything that bypassed CI — a hand-applied manifest, a Helm chart rendering to something the PR
never showed, config drift, or a cluster whose CI was skipped. CI gives fast, shift-left feedback; admission
gives a non-bypassable enforcement boundary at the cluster edge. A gap in one is covered by the other.

---

## Bonus: Cryptominer Detection Rule

### Rule
```yaml
- rule: Possible Cryptominer Activity
  desc: Container connected to a mining-pool port OR ran a known-miner process (Tesla 2018 pattern).
  condition: >
    container and
    (
      (evt.type in (connect, sendto, sendmsg) and
       (fd.rport in (3333, 4444, 5555, 7777, 14444, 19999, 45700) or
        fd.sport in (3333, 4444, 5555, 7777, 14444, 19999, 45700)))
      or
      proc.name in (xmrig, ethminer, cgminer, t-rex, claymore, minerd, nbminer)
    )
  output: >
    Possible cryptominer activity
    (container=%container.name proc=%proc.name cmd=%proc.cmdline
     connection=%fd.name rport=%fd.rport sport=%fd.sport)
  priority: CRITICAL
  tags: [container, mitre_execution, mitre_command_and_control]
```

### Triggered alert
`docker exec lab9-target sh -c 'nc -l -p 3333 & …; nc -w1 127.0.0.1 3333'`:
```json
{"rule":"Possible Cryptominer Activity","priority":"Critical","source":"syscall",
 "tags":["container","mitre_command_and_control","mitre_execution"],
 "output_fields":{"container.name":"lab9-target","proc.name":"nc",
                  "proc.cmdline":"nc -w1 127.0.0.1 3333",
                  "fd.name":"127.0.0.1:36003->127.0.0.1:3333","fd.sport":3333,"fd.rport":36003}}
```

### Reflection
- **Two indicators used:** (1) a network connection to a well-known **mining-pool port** (3333/4444/…),
  and (2) a **known-miner process name** (xmrig/ethminer/…). Two independent signals raise confidence and
  catch either the "custom binary on a standard port" or "renamed binary" variant.
- **What it misses (false negatives):** a miner that talks to its pool over **TLS/443** (or a pool proxy on
  80/443) looks like ordinary web traffic and slips past the port list; likewise a renamed binary
  (`proc.name` = `systemd-worker`) defeats the process-name check. Real detection needs behavioural signals
  (sustained high CPU + steady low-bandwidth egress, stratum protocol DPI) which Falco alone can't see.
- **SLA matrix integration:** this rule is `priority: CRITICAL`, so on the Lecture 9 matrix it maps to the
  **Critical → 24h** response lane — page on-call, isolate the pod, rotate anything it could reach. Pairing a
  high-confidence-but-narrow signal with a strict SLA is the point: few false positives, fast response.
