# Lab 12 — BONUS — Submission

> Run on a dedicated **Ubuntu-24.04 WSL2** distro (the Docker Desktop distro exposes no `/dev/kvm`;
> a standalone WSL2 distro with `nestedVirtualization=true` in `.wslconfig` does). Runtime stack:
> containerd v2.3.2 + nerdctl 2.3.4 + runc 1.5.0 (from `nerdctl-full`), Kata Containers **3.32.0**
> (runtime-rs / dragonball hypervisor).

## Task 1: Install + Hello-World

### Host environment
- Host kernel: `6.18.33.1-microsoft-standard-WSL2` (the shared WSL2 kernel — this is what every `runc` container sees)
- KVM accessible: `crw-rw---- 1 root kvm 10, 232 /dev/kvm` (nested virtualization enabled; `kvm_intel` module loaded)
- containerd version: `containerd github.com/containerd/containerd/v2 v2.3.2`

### Kata installation
- Kata version (`cat /opt/kata/VERSION`): **3.32.0**
- containerd config snippet:
```toml
[plugins.'io.containerd.grpc.v1.cri'.containerd.runtimes.kata]
  runtime_type = 'io.containerd.kata.v2'
```
(Gotcha: `kata-static` installs the shim under `/opt/kata/runtime-rs/bin/`; it must be symlinked onto
containerd's `PATH` — `ln -sf .../containerd-shim-kata-v2 /usr/local/bin/` — or containerd reports
*"binary not installed"*.)

### Kernel inside containers
**runc** (`nerdctl run --rm alpine uname -a`):
```
Linux 9710a3450992 6.18.33.1-microsoft-standard-WSL2 #1 SMP ... x86_64 Linux
```
**kata** (`nerdctl run --rm --runtime io.containerd.kata.v2 alpine uname -a`):
```
Linux f93820b89723 6.18.35 #1 SMP Mon Jun 15 12:55:10 UTC 2026 x86_64 Linux
```
The runc container reports the **host's** kernel; the Kata container reports a **different** kernel
(`6.18.35`, built into Kata's guest image) — it is booting a real, separate Linux kernel in a micro-VM.

### Why the kernel differs
`runc` is a namespaces+cgroups sandbox: the container **shares the host kernel** — the "kernel" a runc
container sees IS the host's. Kata gives each container its **own guest kernel inside a KVM micro-VM**, with
only a paravirtualized boundary (virtio) to the host. That boundary is the whole point for the runc-CVE
class like **CVE-2024-21626 (Leaky Vessels)**: that bug lets a container escape to the *host filesystem*
through a leaked file descriptor in the shared-kernel runtime. Under Kata, the same escape lands the
attacker in the disposable guest kernel — they'd then still need a separate **hypervisor** break-out (a much
rarer, harder bug class) to reach the host. Separate kernel = the container-runtime CVE stops at the VM wall.

---

## Task 2: Isolation + Performance

### Isolation: /dev diff (non-privileged)
```
runc-only devices: core
kata-only devices: (none)
```
For an ordinary unprivileged container the two `/dev` sets are nearly identical (both get the minimal
runtime-provided device set; runc additionally exposes `/dev/core`). The dramatic device isolation shows up
under `--privileged` (see Bonus): runc hands over the **host's** block devices, Kata physically cannot.

### Isolation: capability sets (PID 1)
runc:
```
CapPrm: 00000000a80425fb   CapEff: 00000000a80425fb   CapBnd: 00000000a80425fb
```
kata:
```
CapPrm: 00000000a80425fb   CapEff: 00000000a80425fb   CapBnd: 00000000a80425fb
```
**Identical.** This is the key insight: Kata does **not** isolate by dropping more capabilities — the cap set
is the same. The difference is *what those capabilities act on* — in runc they apply to the **host kernel**;
in Kata they apply to the **guest kernel** inside the VM. Same powers, radically different blast radius.

### Startup time (5-run avg)
| Runtime | Runs (s) | Avg (s) |
|---------|----------|--------:|
| runc | 0.64 / 0.52 / 0.53 / 0.61 / 0.58 | **0.58** |
| kata | 1.09 / 1.20 / 1.25 / 1.20 / 1.21 | **1.19** |

**Overhead: ~2.05× cold start.** Lower than Reading 12's ~5× rule-of-thumb because Kata's runtime-rs +
dragonball hypervisor boots faster than the classic QEMU path — but the VM-boot cost is real and consistent.

### I/O throughput (1 GB `dd` to /dev/null)
| Runtime | Throughput |
|---------|-----------|
| runc | 68.9 GB/s |
| kata | 63.7 GB/s |

Only ~8% apart — but honestly, `dd if=/dev/zero of=/dev/null` is **memory-bound, not real disk I/O**, so both
just measure page throughput; it does *not* capture Kata's real virtio-fs/virtio-blk overhead on actual
disk-backed workloads (which is larger). It's a fair CPU/memory-path number, not a storage benchmark.

### Trade-off analysis
The security gain (separate kernel → the runc-CVE / container-escape class is contained) is worth the ~2×
startup + memory overhead when you run **untrusted or multi-tenant code on shared hosts** — CI runners
executing arbitrary PRs, a SaaS that runs customer-supplied functions, or any node mixing tenants. It is
**not** worth it for **single-tenant, trusted, latency- or density-sensitive** workloads — a batch job you
wrote, running on a node only your team uses, where a 2× cold-start and per-container VM RAM just burns money
for isolation you don't need (PSS + seccomp + dropped caps already suffice there).

---

## Bonus: Container-Escape PoC

### Vector chosen
- **Option: B**, but corrected. The lab's vector B (`--privileged -v /:/host` then write to the bind mount)
  **does not actually discriminate runc from Kata** — an explicit `-v` volume is a *deliberate* host share
  (virtio-fs on Kata) and reaches the host on **both** runtimes. I proved this and pivoted to the real
  isolation boundary: **host block-device access under `--privileged`**.
- **Why:** it's the honest, reproducible version of the same threat model (a misconfigured `--privileged`
  container trying to touch the host), and it's where Kata's VM wall is actually visible.

### Evidence — bind mount is shared on BOTH (not an escape)
```
runc (no priv) write via -v /tmp:  host=RUNC_BIND
kata (no priv) write via -v /tmp:  host=KATA_BIND
```
Both reach the host file — an explicit bind mount is a chosen share, identical on both runtimes.

### runc: escape succeeds (host device reachable, no bind mount)
`--privileged` runc container, reading the **host root block device** directly:
```
$ nerdctl run --rm --privileged alpine sh -c 'dd if=/dev/sdd bs=1 count=8 | od -c'
0000000  \0  \0  \0  \0  \0  \0  \0  \0
  -> runc CAN open host disk /dev/sdd
# host block devices visible inside the privileged runc container:
/dev/sda /dev/sdb /dev/sdc /dev/sdd /dev/sde /dev/sdf     (host root = /dev/sdd)
```
A privileged runc container sees and can open the **host's** disks with no bind mount at all — from here it's
one `mount /dev/sdd /mnt` to read/write the entire host filesystem. That is the escape.

### Kata: escape blocked (container won't even start)
Same `--privileged` request under Kata:
```
$ nerdctl run --rm --runtime io.containerd.kata.v2 --privileged alpine sh -c 'ls /dev/sdd'
level=fatal msg="failed to create shim task: ... get host path failed: No such file or directory"
# host block devices visible inside the privileged kata container:  (none)
# host /tmp/lab12-target after the kata attempt:  original   (untouched)
```
Kata's `--privileged` tries to pass the host's devices into the guest, but **those host block devices do not
exist inside the micro-VM**, so `get_host_path` fails and the container is never created. The host disk is
structurally unreachable and the host file is untouched.

### Threat model implication
- **Why Kata blocks what runc allows:** runc's container is the host kernel with namespaces drawn around it,
  so `--privileged` = "here are the host's real devices." Kata's container is a *guest* — its `/dev` is the
  micro-VM's virtual devices, and there is no path from the guest to the host's `/dev/sdd`; the request fails
  closed at the virtio boundary.
- **Real-world map:** multi-tenant **CI runners** or Kubernetes nodes that (mis)run `--privileged` pods — on
  runc one compromised privileged pod owns the node and every tenant on it; on Kata the same pod is boxed in
  a throwaway VM.
- **What this does NOT block (honest limits):** an explicit shared volume still crosses (I showed
  `-v /tmp` reaching the host on Kata) — Kata isolates the *implicit* host, not deliberate shares. And Kata
  does **not** defend against hypervisor/KVM 0-days or cross-tenant **CPU side-channel / timing** attacks on
  shared hardware — those need the memory-encryption layer (Intel TDX / AMD SEV-SNP) that Reading 12's
  **Confidential Containers** section covers.
