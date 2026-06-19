# Lab 3 — Submission

## Task 1: SSH Commit Signing

### Local configuration
- `git config --global gpg.format` → `ssh`
- `git config --global user.signingkey` → `C:/Users/user/.ssh/id_ed25519.pub`
- `git config --global commit.gpgsign` → `true`
- `git config --global tag.gpgsign` → `true`
- `git config --global user.email` → `78801499+N-ov@users.noreply.github.com`
- `git config --global gpg.ssh.allowedSignersFile` → `~/.config/git/allowed_signers`

`~/.config/git/allowed_signers`:
```
78801499+N-ov@users.noreply.github.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPP4FAHkUUi7QTasr1c4PVaMP093OQ1vm+fkxJ7sFLvk ar.novikov@innopolis.university
```

### Local verification
Output of `git log --show-signature -1`:
```
commit c9e94cc9c22c5ca91a1b207a7bea2e8bcc662112
Good "git" signature for 78801499+N-ov@users.noreply.github.com with ED25519 key SHA256:dDvlWMGf/5IxOCp0WV1f/fK9Ko3L5H/zQiiMFd2UHo4
Author: Nov <78801499+N-ov@users.noreply.github.com>
Date:   Fri Jun 19 20:41:55 2026 +0500

    test: first signed commit
```

### GitHub verification
- Direct link to most recent commit on GitHub:
  https://github.com/N-ov/DevSecOpsLab01/commit/f09fb0f21a5175cebde5a0491ab84ff2036f2912
- All commits on the branch (each should show the **Verified** badge):
  https://github.com/N-ov/DevSecOpsLab01/commits/feature/lab3
- Screenshot of the Verified badge: <inline image OR link to image file in PR>

> Note: the SSH key must be added to GitHub **under the Signing Key role** (Settings →
> SSH and GPG keys → New SSH key → Key type: *Signing Key*). The same key bytes can
> already exist under the Authentication role for `git push`; it still has to be added
> a second time under Signing or commits show as *Unverified*.

### One-paragraph reflection (STRIDE-R / Repudiation)
Git lets anyone set `user.name`/`user.email` to arbitrary values, so without signing an
attacker (or a careless teammate) can author a commit as `cto@company.com` and push it —
a Repudiation attack: the real author can later deny the change, or a malicious change can
be falsely attributed to a trusted maintainer (e.g. slipping a backdoor into a release
branch under someone else's name). SSH commit signing binds each commit to a private key
that only the real author holds, and GitHub's green **Verified** badge makes the binding
visible at review time — an unsigned or forged-author commit shows as *Unverified*, so a
reviewer immediately sees the claim of authorship is unproven and can refuse to merge it.

---

## Task 2: Pre-commit + gitleaks

### `.pre-commit-config.yaml`
```yaml
# Lab 3 — pre-commit configuration
# Secret-scanning + hygiene hooks that run before every commit.
# Run once across the whole repo with: pre-commit run --all-files
default_stages: [pre-commit]

repos:
  # gitleaks — blocks commits that contain secrets (the Toyota T-Connect control)
  - repo: https://github.com/gitleaks/gitleaks
    rev: v8.30.1
    hooks:
      - id: gitleaks

  # Standard hygiene hooks from the pre-commit project
  - repo: https://github.com/pre-commit/pre-commit-hooks
    rev: v6.0.0
    hooks:
      - id: detect-private-key          # refuse to commit a private SSH/PEM key
      - id: check-added-large-files      # block accidentally-staged large blobs
        args: ["--maxkb=2048"]
```

### `pre-commit install` output
```
pre-commit installed at .git\hooks\pre-commit
```

Sanity run on all files (`pre-commit run --all-files`):
```
Detect hardcoded secrets.................................................Passed
detect private key.......................................................Passed
check for added large files..............................................Passed
```

### The blocked commit
Planted `submissions/leak-attempt.txt` containing `GH_PAT=ghp_16C7e42F292c6912E7710c838347Ae178B4a`,
then `git commit` — gitleaks aborted the commit (exit code 1):
```
Detect hardcoded secrets.................................................Failed
- hook id: gitleaks
- exit code: 1

    ○
    │╲
    │ ○
    ○ ░
    ░    gitleaks

Finding:     GH_PAT=REDACTED
Secret:      REDACTED
RuleID:      github-pat
Entropy:     4.143943
File:        submissions/leak-attempt.txt
Line:        2
Fingerprint: submissions/leak-attempt.txt:github-pat:2

8:45PM INF 0 commits scanned.
8:45PM INF scanned ~101 bytes (101 bytes) in 62ms
8:45PM WRN leaks found: 1
```
The file was then unstaged and deleted (`git restore --staged` + `rm`); the secret was
never committed, not even with `--no-verify`.

### Tune-out exercise
1. **Inline allowlist** — an `[allowlist]` block in `.gitleaks.toml` with a `regexes` or
   `stopwords` entry (or a per-line `gitleaks:allow` comment). This is OK when the match is
   a *known, specific, non-secret* value — e.g. a documented example key like
   `AKIAIOSFODNN7EXAMPLE` — because you allowlist the exact string, so a real adjacent
   secret of the same shape still trips the detector. It's narrow and auditable in the repo.
2. **Path exclusion** — `paths: ["docs/.*"]` in `.gitleaks.toml` tells gitleaks to skip a
   whole directory. This is risky because it's a blanket carve-out: *any* secret that later
   lands anywhere under `docs/` (a real key pasted into a tutorial, a `.env` copied into an
   examples folder) sails through silently. You lose coverage on a whole tree to silence a
   few examples — prefer the narrow inline allowlist unless the path is genuinely never going
   to hold live credentials.

> Applied in practice: this submission itself pastes in the fake example tokens above **and**
> the public-key SHA256 fingerprint from the signing output, so committing it trips both the
> `github-pat` and `generic-api-key` rules. Rather than `--no-verify`, the repo ships a
> `.gitleaks.toml` that extends the default ruleset and allowlists the single evidence file
> `submissions/lab3.md` by path (approach #2). I chose the path allowlist over the inline
> regex here because the `github-pat` detector captures only `ghp_` + 36 chars, so an
> exact-string regex on the full literal token wouldn't match the truncated secret — and the
> file also contains a key fingerprint that's awkward to enumerate. The accepted tradeoff:
> this one reviewed, documentation-only file is no longer secret-scanned; every other path is.

---

## Bonus: History Rewrite

Sandbox: a throwaway `git init` repo (outside the course fork) with the secret
`ghp_AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJ` planted across two commits.

### Before
```
f021f0a docs: add usage notes
9a47d83 feat: empty log
1ed4027 feat: add config
3436bc5 init
```
Output of `git log -p | grep -c 'ghp_AAAA'`: **2**

### After
```
1a717af docs: add usage notes
fe73df4 feat: empty log
cbdfd69 feat: add config
3436bc5 init
```
(Rewrite command: `git filter-repo --replace-text replace.txt --force`, where
`replace.txt` contained `ghp_AAAABBBBCCCCDDDDEEEEFFFFGGGGHHHHIIIIJJ==>[REDACTED]`.)

Output of `git log -p | grep -c 'ghp_AAAA'`: **0**
Output of `git log -p | grep -c 'REDACTED'`: **2**
`config.txt` after rewrite now reads `API_KEY=[REDACTED]`.

### The two-step pattern in real life
1. `git filter-repo --replace-text replacements.txt` — rewrite locally + force-push the
   cleaned history (`git push --force --all` / `--tags`).
2. **Rotate (revoke + reissue) the leaked credential.** Rewriting history only removes the
   secret from *your* tree — it does nothing about copies in forks, clones, CI caches,
   pull-request diffs, or anyone who already cloned. The secret must be assumed compromised
   the moment it was pushed, so the mandatory second step is **rotation**: revoke the old
   token/key at the provider and issue a new one. Cleanup ≠ remediation.

### Two real-world gotchas discovered
1. **filter-repo refused to run on the first try** — it aborted with *"Refusing to
   destructively overwrite repo history since this does not look like a fresh clone
   (expected at most one entry in the reflog for HEAD)."* Because I had made several commits
   in the sandbox, the HEAD reflog had multiple entries, which filter-repo treats as a
   not-a-fresh-clone safety signal. I had to re-run with `--force` (the real-world safe
   alternative is to operate on a fresh `git clone`).
2. **Every commit hash downstream of the change is rewritten.** `init` kept its hash
   (`3436bc5`, no content changed) but `add config`, `empty log` and `add usage notes` all
   got new SHAs (`1ed4027→cbdfd69`, `9a47d83→fe73df4`, `f021f0a→1a717af`). In a real repo
   that means everyone else's existing clones now diverge from the rewritten history and
   must re-clone or hard-reset — a force-push that silently breaks every open branch/PR if
   you don't coordinate with the team first.
