# Lab 8 — Submission

> Image: `bkimminich/juice-shop:v20.0.0` pushed to a local `registry:3` at `localhost:5000`.
> Tool: Cosign **v2.4.3** (winget shipped v3.1.1, whose tlog/signing-config changes break the
> `--tlog-upload=false` keyed-offline flow the lab uses, so I pinned v2.4.3 to match the course).

## Task 1: Sign + Tamper Demo

### Registry + image push
- Registry container: `lab8-registry` on `localhost:5000` (Distribution v3).
- Image pushed: `localhost:5000/juice-shop:v20.0.0`.
- **Image digest** (registry-served, single-platform — the multi-arch index is not fully present locally):
  `localhost:5000/juice-shop@sha256:28870b9d2bec49e605d6ebbf4b22ed1ec1ca0a72347ef19217bbbb21ea44e3fe`

### Signing
```
$ cosign sign --key cosign.key --yes --tlog-upload=false --allow-http-registry <digest>
Pushing signature to: localhost:5000/juice-shop
```

### Verification (PASSED)
```
Verification for localhost:5000/juice-shop@sha256:28870b9d... --
The following checks were performed on each of these signatures:
  - The cosign claims were validated
  - The signatures were verified against the specified public key
[{"critical":{"identity":{"docker-reference":"localhost:5000/juice-shop"},
  "image":{"docker-manifest-digest":"sha256:28870b9d2bec...4e3fe"},
  "type":"cosign container image signature"},"optional":null}]
```

### Tamper Demo (FAILED — correctly)
Re-tagged `alpine:3.20` as `localhost:5000/juice-shop:v20.0.0-tampered` (a **different digest**,
`sha256:d9e853e8…`) and pushed it under the juice-shop name:
```
$ cosign verify --key cosign.pub --insecure-ignore-tlog --allow-http-registry \
    localhost:5000/juice-shop@sha256:d9e853e8...
Error: no signatures found
error during command execution: no signatures found
```

### Sanity — original still verifies
```
The following checks were performed on each of these signatures:
  - The signatures were verified against the specified public key
```

### Why digest binding matters
The signature is bound to the **content digest** `sha256:28870b9d…`, not the mutable tag `:v20.0.0`.
The tamper re-tag pointed the *name* at a different image, which resolves to a different digest that was
never signed — so verification finds "no signatures found" and fails closed. Had Cosign signed the **tag**
instead, an attacker who can push to the registry could re-point `:v20.0.0` at a malicious image and the
signature would still "match the tag," silently validating poisoned content. Digest binding makes the
signature vouch for *exact bytes*, defeating the tag-mutation attack.

---

## Task 2: SBOM + Provenance Attestations

### SBOM attestation
- Attached: yes (`cosign attest --type cyclonedx --predicate labs/lab4/juice-shop.cdx.json`, exit 0).
- `verify-attestation --type cyclonedx` decoded payload:
```json
{
  "_type": "https://in-toto.io/Statement/v0.1",
  "predicateType": "https://cyclonedx.org/bom",
  "subject": [
    { "name": "localhost:5000/juice-shop",
      "digest": { "sha256": "28870b9d2bec49e605d6ebbf4b22ed1ec1ca0a72347ef19217bbbb21ea44e3fe" } }
  ],
  "predicate": { "bomFormat": "CycloneDX", "specVersion": "1.5", "components": [ … 1846 … ] }
}
```
- Component count matches Lab 4 source: **yes** — `diff` of the two component counts printed nothing
  (both `1846`). The Lab 4 SBOM is now cryptographically bound to the image digest.

### Provenance attestation
- Attached: yes (`cosign attest --type slsaprovenance`, verify exit 0).
- Builder ID in predicate: `https://localhost/lab8-student`
- buildType in predicate: `https://example.com/lab8/local-build`

### What this gives a Lab 9 verifier
A "signed but no SBOM" image proves *who built it* but says nothing about *what's inside*; a "signed with
SBOM" image lets an admission controller (Kyverno / policy-controller `verifyImages`) require **both** a
valid signature **and** a CycloneDX attestation before scheduling the pod. Operationally, when the next
Log4Shell drops, the SBOM-bearing image can be queried offline — pull the attestation, `grep` the SBOM for
the vulnerable library, and get an instant, tamper-evident yes/no on exposure for that exact digest —
without re-pulling or rebuilding. The signed-but-no-SBOM image forces a slow rescan; the attestation turns
incident response into a lookup.

---

## Bonus: Blob Signing (Codecov 2021 mitigation)

### Sign + verify
- Signed `my-tool.tar.gz` → produced `my-tool.tar.gz.bundle` (`cosign sign-blob --bundle …`).
- Verified on a **fresh copy** (simulating a download):
```
$ cosign verify-blob --key cosign.pub --bundle my-tool.tar.gz.bundle --insecure-ignore-tlog my-tool.tar.gz
Verified OK
```

### Tamper test failed (correctly)
Appended `MALICIOUS PAYLOAD` to the downloaded tarball, then re-verified:
```
$ cosign verify-blob --key cosign.pub --bundle my-tool.tar.gz.bundle --insecure-ignore-tlog my-tool.tar.gz
Error: invalid signature when validating ASN.1 encoded signature
```

### Codecov 2021 mitigation
Codecov's Bash uploader was shipped via `curl … | bash` with **no integrity check**, so an attacker who
modified the hosted script had every CI consumer execute it blindly. If consumers had run
`cosign verify-blob --key <codecov-pub> --bundle uploader.bundle uploader.sh` **before** piping it to
`bash`, the tampered bytes would have produced an `invalid signature` error (exactly as above) and the
pipeline would have aborted instead of exfiltrating environment secrets. The signature is bound to the
byte stream, so any modification — one appended line included — breaks verification. `verify-blob` is the
gate that turns "trust the download" into "verify the download."

---

## Secret hygiene — gitleaks blocks the private key
Force-adding `labs/lab8/keys/cosign.key` and committing is rejected by the Lab 3 pre-commit hook:
```
Detect hardcoded secrets.................................................Failed
- hook id: gitleaks
- exit code: 1
RuleID:      private-key
Fingerprint: labs/lab8/keys/cosign.key:private-key:1
```
(Note: `detect-private-key` *passed* — it doesn't recognise Cosign's
`-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----` header — but **gitleaks' `private-key` rule caught it**,
so the key is blocked. `cosign.key` is also in `.gitignore`; only `cosign.pub` is committed.)
