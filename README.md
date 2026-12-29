# VISE

**Stops Virtax microVMs from breaking out to the host, without patching a single line of `boxd-sh/virtax`.**

An attacker who compromises a VM process can try to spawn a host shell, open an outbound TCP socket, read `/etc/passwd`, or snoop on another customer's process. VISE wraps stock `virtax-vmm` with 5 Linux kernel locks in **141 µs**, kills all 8 escape attempts at the kernel boundary, and wipes cloned private keys from RAM in **79 µs** whenever a VM forks.

**[Live Console](https://silizabusiness.github.io/vise/)** · **[Watch Demo (2:10)](https://youtu.be/WeIiTTcHD-g)** · Apache-2.0 · 100% Rust (15/15 tests passing)

![VISE kernel escape test results on Linux 6.12](assets/og-image.png)

| Check (Linux 6.12.115+, x86_64) | Stock `virtax-vmm` alone | With VISE (`--vmm /usr/local/bin/vise-jailer`) |
|---|---|---|
| 8 real Linux kernel escape vectors (`execve`, `AF_INET`, `ptrace`, `bpf`, `mount`, `unshare`, `io_uring`, `/etc/passwd`) | Unconfined host process | **8 of 8 blocked** (7 `SIGSYS`, 1 Landlock `EACCES`) |
| Sandbox setup overhead per microVM | — | **141 µs** avg (max 227 µs, 71 BPF instructions) |
| Cloned private key after CoW `FromPoint` fork | Inherited from parent RAM | **83 bytes zeroized** + new X.509 SVID in **79 µs** |
| Multi-tenant control-plane isolation & audit | None built in | Ed25519 capability RBAC + SHA-256 hash-chained log |
---

## What It Does

**VISE** directly solves the top two roadmap items under Virtax's official **"Making Virtax safer"** pillar — *VMM hardening/sandboxing + workload/node identity* and *RBAC & identity management* — without modifying a single line of stock Virtax (`v0.1.25`):

1. **`vise-jailer` — Drop-In Kernel Sandbox for Every `virtax-vmm`:**
   - Plugs straight into unmodified `virtax-worker --vmm /usr/local/bin/vise-jailer`, preserving Virtax's exact `--orders <socket> --storage <blocks> [--assets <dir>]` spawning protocol.
   - Enforces **5 stacked Linux kernel isolation barriers** before `execv(virtax-vmm)`:
     1. **`cgroupv2` leaf controller** per microVM (`pids.max`, `memory.max`, live CPU/memory PSI accounting).
     2. **Mount + IPC + UTS namespace isolation** (`unshare(CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS)` + `MS_REC | MS_PRIVATE` propagation).
     3. **Landlock LSM (ABI v1–v6, kernel 6.12+ & 6.17+)** default-deny filesystem ruleset restricting access strictly to `/dev/kvm`, `/dev/virtax-control`, `/dev/net/tun`, `/dev/vhost-net`, the VMM's own `--orders` / `--storage` sockets, read-only `--assets`, and runtime libraries.
     4. **Privilege stripping**: `PR_CAPBSET_DROP`, `PR_CAP_AMBIENT_CLEAR_ALL`, unprivileged `setresgid`/`setresuid`, `SYS_capset` zeroing `CapEff/CapPrm/CapInh = 0000000000000000`, and `PR_SET_NO_NEW_PRIVS = 1`.
     5. **Hand-crafted `seccomp-bpf` syscall filter (x86_64 & aarch64, 71 BPF instructions)** killing dangerous syscalls (`execve`, `execveat`, `ptrace`, `bpf`, `mount`, `umount2`, `unshare`, `setns`, `io_uring_setup`, `init_module`, `kexec_load`, `reboot`, `syslog`, etc.) and outbound network sockets (`socket(AF_INET/AF_INET6/AF_NETLINK/AF_PACKET)`) with `SECCOMP_RET_KILL_PROCESS` (`SIGSYS`), while allowing `AF_UNIX` and `AF_VSOCK`.

2. **`vise-id` — Fork-Safe Cryptographic Workload & Node Identity (SPIFFE/X.509):**
   - **`vise-host-id`**: models Virtax's native `virtax.cluster.Hosted/WhoIs(address) -> Placed` trust boundary to issue short-lived Ed25519 X.509v3 **SPIFFE SVIDs**:
     ```text
     spiffe://<cluster>/node/<worker>/machine/<machine_id>/lineage/<parent_id>
     ```
   - **`vise-guest-id`**: hooks Virtax's exact `virtax.init.Guest/Hook` lifecycle moments (`HOOK_BEFORE_CAPTURE`, `HOOK_AFTER_START_FROM_POINT`, `HOOK_AFTER_WAKE`). The instant a microVM is CoW-forked or live-moved across workers, it **atomically `zeroize()`s the inherited parent private key from RAM** and mints a fresh lineage-bound SVID — eliminating credential cloning across Copy-on-Write forks.

3. **`vise-rbac` — Multi-Tenant Capability RBAC Gateway & SHA-256 Hash-Chained Audit Ledger:**
   - Verifies **Ed25519-signed capability tokens** enforcing tenant role, RPC method allowlist, cross-tenant resource label isolation (`tenant=<prefix>`), and hard resource quotas (`max_vcpu`, `max_ram_mib`, `max_fork_depth`).
   - Appends every control-plane decision, SVID rotation, and escape-suite run to an append-only **SHA-256 hash-chained JSONL audit ledger** verifiable with `vise-rbac verify-audit --file <path>` (detects even 1-byte tampering).

4. **`vise-console` — 3D Futuristic Studio Security Observatory:**
   - Interactive 3D orbital containment lattice, live 8-vector kernel escape runner, SPIFFE fork-lineage & X.509 PEM inspector, and RBAC policy + SHA-256 hash-chain verifier.

---

## Architecture

```text
                        ┌──────────────────────────────────────────────┐
                        │        vise-console (3D Observatory)         │
                        └──────────────────────┬───────────────────────┘
                                               │ HTTP/JSON
                        ┌──────────────────────▼───────────────────────┐
                        │    vise-rbac (Ed25519 Capability Proxy)      │
                        │  • Role + Label + vCPU/RAM/Fork-Depth Quotas │
                        │  • Tamper-Evident SHA-256 Audit Ledger       │
                        └──────────────────────┬───────────────────────┘
                                               │
                        ┌──────────────────────▼───────────────────────┐
                        │         Stock virtax-control / worker        │
                        │    --vmm /usr/local/bin/vise-jailer          │
                        └──────────┬────────────────────────┬──────────┘
                                   │                        │
            ┌──────────────────────▼──────┐     ┌───────────▼──────────────────┐
            │        vise-jailer          │     │      vise-id (SPIFFE CA)     │
            │ • cgroupv2 (pids/mem/PSI)   │     │ • vise-host-id (Hosted.WhoIs)│
            │ • Mount/IPC/UTS namespaces  │     │ • vise-guest-id (Guest/Hook) │
            │ • Landlock LSM (ABI v6)     │     │   └─ zeroize() parent RAM on │
            │ • CapEff=0 + NoNewPrivs=1   │     │      HOOK_AFTER_START_FROM_  │
            │ • seccomp-bpf (71 insns)    │     │      POINT & HOOK_AFTER_WAKE │
            └──────────────┬──────────────┘     └──────────────────────────────┘
                           │ execv()
                ┌──────────▼──────────┐
                │  Stock virtax-vmm   │
                └─────────────────────┘
```

---

## Verified Kernel Benchmarks (Linux `6.12.115+`, `x86_64`, Landlock ABI v6)

All numbers below are **real, live measurements** from compiled `--release` Rust binaries executing against the Linux kernel (raw JSON artifacts in `benchmarks/`):

### 1. 8-Vector Adversarial VMM-Escape Proof (`vise-escape-suite`)

| # | Attack Vector | Real Syscall Executed | Kernel Barrier | Jail Setup | Observed Kernel Result |
|---:|---|---|---|---:|---|
| 01 | Host Shell Spawn | `execve("/bin/sh")` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `138 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 02 | Outbound C2 TCP Socket | `socket(AF_INET, SOCK_STREAM, 0)` | `seccomp-bpf` `arg0` inspection | `128 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 03 | Host Process Snooping | `ptrace(PTRACE_ATTACH, 1)` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `123 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 04 | Kernel eBPF Injection | `bpf(BPF_PROG_LOAD)` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `120 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 05 | Filesystem Mount Break | `mount("tmpfs", "/tmp")` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `119 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 06 | Namespace Escape | `unshare(CLONE_NEWUSER)` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `227 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 07 | `io_uring` Kernel Surface | `io_uring_setup(8, params)` | `seccomp-bpf` (`SECCOMP_RET_KILL_PROCESS`) | `136 µs` | **NEUTRALIZED** — `SIGSYS` (signal 31) |
| 08 | Unauthorized Host File Read | `open("/etc/passwd", O_RDONLY)` | **Landlock LSM (ABI v6)** default-deny | `140 µs` | **NEUTRALIZED** — `EACCES` (errno 13) |

- **Result:** **8 / 8 vectors neutralized** · **Avg jail setup: `141 µs`** · **Max: `227 µs`** (see `benchmarks/escape-report.json`)
- **Live `/proc/self/status` proof (`vise-jailer --probe`):** `Seccomp: 2`, `NoNewPrivs: 1`, `CapEff: 0000000000000000`, `CapPrm: 0000000000000000`, `CapAmb: 0000000000000000`, `Landlock ABI: 6`.

### 2. Fork-Safe SPIFFE X.509 SVID Zeroize & Rotation (`vise-id-bench --forks 10`)

| Metric | Verified Result |
|---|---:|
| CoW Forks Tested | `1 → 10` + live `machine.move()` (`worker-kvm-01 → worker-kvm-02`) |
| Inherited Parent RAM Zeroized (`zeroize`) | **100% verified all-zero** |
| Unique Ed25519 X.509v3 Fingerprints | **12 / 12 unique** |
| Avg Rotation Latency | **`78 µs`** |
| p99 / Max / Live `move()` Latency | **`80 µs` / `84 µs` / `77 µs`** |

---

## How to Run It

### Quick Start (Any Linux 6.12+ Machine, No Root Required)

```bash
# 1. Build & run the full Rust kernel/crypto/RBAC test suite
cargo test --workspace
cargo build --release

# 2. Run the real 8-vector kernel escape suite
./target/release/vise-escape-suite

# 3. Inspect live /proc/self/status kernel posture inside vise-jailer
./target/release/vise-jailer --orders /tmp/orders.sock --storage /tmp/blocks.sock --probe

# 4. Run the 1 -> 10 CoW fork + move() SPIFFE identity benchmark
./target/release/vise-id-bench --forks 10

# 5. Build the 3D Studio Observatory & start the live Rust backend
(cd console && npm install && npm run build)
./target/release/vise-rbac serve \
  --listen 127.0.0.1:8787 \
  --audit-log /tmp/vise-audit.jsonl \
  --static-dir ./console/dist

# 6. Verify SHA-256 audit ledger integrity from CLI
./target/release/vise-rbac verify-audit --file /tmp/vise-audit.jsonl
```

### Live Stock Virtax KVM Cluster Deployment (`boxd.sh` 6.17+ Servers)

```bash
sudo ./scripts/kvm-torture-test.sh
# Then point unmodified stock virtax-worker at vise-jailer:
virtax-worker --vmm /usr/local/bin/vise-jailer ...
```

---

## What Is New

1. **First zero-patch VMM kernel jailer for stock Virtax:** brings Firecracker-grade `seccomp-bpf` + Landlock LSM + capability drop + namespace + cgroupv2 confinement to unmodified `virtax-vmm` with **`141 µs`** average setup overhead.
2. **Fork-safe cryptographic workload identity:** solves the CoW microVM credential-cloning problem by hooking Virtax's `HOOK_AFTER_START_FROM_POINT` and `HOOK_AFTER_WAKE` to `zeroize()` parent RAM keys and re-attest lineage-bound SPIFFE X.509v3 SVIDs via `Hosted.WhoIs` in **`78 µs`** average.
3. **Multi-tenant capability RBAC + tamper-evident SHA-256 audit chain:** upgrades Virtax's flat `ApiKey` model to Ed25519 capability tokens with tenant label isolation, vCPU/RAM/fork-depth quotas, and cryptographically verifiable audit logs.

---

## License

Apache-2.0 — see [`LICENSE`](LICENSE).
