# VISE — Zero-Patch Kernel Sandbox, Fork-Safe Identity & RBAC for Virtax

**Stops virtual machines from breaking out to the host server.**  
VISE wraps unmodified stock `virtax-vmm` (`v0.1.25`) with **5 Linux kernel locks** in **196 µs avg**, kills breakout syscalls inside the kernel (`SIGSYS` / Landlock `EACCES`), wipes cloned parent private keys in **358 µs avg** on CoW fork, and enforces Ed25519 multi-tenant RBAC with a tamper-evident SHA-256 audit ledger.

[![Live Console](https://img.shields.io/badge/Live_Console-silizabusiness.github.io%2Fvise-3B82F6?style=for-the-badge)](https://silizabusiness.github.io/vise/)
[![Product Launch Video (1080p MP4)](https://img.shields.io/badge/Launch_Video-1080p_MP4-10B981?style=for-the-badge)](https://github.com/silizabusiness/vise/releases/download/v0.2.0-demo/vise-demo.mp4)
[![Demo Video](https://img.shields.io/badge/Demo_Video-YouTube-EF4444?style=for-the-badge)](https://youtu.be/WeIiTTcHD-g)
[![Rust Tests](https://img.shields.io/badge/Rust_Tests-15%2F15_Passing-10B981?style=for-the-badge)](#verify-in-30-seconds)

![VISE Security Console Overview](screenshots/pro/overview-1440x900.png)

---

## Verify in 30 Seconds

1. **Open the live security console (no login required):** [https://silizabusiness.github.io/vise/](https://silizabusiness.github.io/vise/)
   - **Overview:** Fleet posture, 8-vector jail setup latency chart, and 10-fork SPIFFE rotation latency chart driven directly by real Rust output (`console/src/data/realTraces.json`).
   - **Attack Lab:** Pick any of the 8 real escape attempts (`execve`, `AF_INET`, `ptrace`, `bpf`, `mount`, `unshare`, `io_uring_setup`, `open("/etc/passwd")`), watch VISE kill it step by step, and toggle **With VISE vs Without VISE**.
   - **Protected VMs & VM Detail:** Inspect all 11 microVMs (1 genesis + 10 CoW forks + 1 cross-node live move), X.509 SHA-256 fingerprints, 83 B zeroized parent key proof, and confinement posture.
   - **Policies:** Toggle kernel rules in What-If mode to see exposed vectors immediately, and test live Ed25519 RBAC + quota evaluation.
   - **Event Log:** Filter by layer/severity, verify SHA-256 hash-chain integrity, and export JSON or CSV.
2. **Reproduce the real Linux kernel proofs locally (< 10 seconds):**
```bash
git clone https://github.com/silizabusiness/vise.git
cd vise

# 1. Run all 15 Rust unit & kernel integration tests
cargo test

# 2. Fork 8 real Linux child processes inside VISE's sandbox and execute 8 escape syscalls
cargo run --bin vise-escape-suite -- --json

# 3. Benchmark 1 -> 10 CoW forks + live move SPIFFE X.509 rotation & parent RAM zeroization
cargo run --bin vise-id-bench -- --json

# 4. Inspect live /proc/self/status kernel confinement posture
cargo run --bin vise-jailer -- --orders /tmp/vise-orders.sock --storage /tmp/vise-blocks.img --probe
```

---

## Measured Benchmarks (Linux 6.12.115+ · x86_64 · Landlock ABI v6)

| Metric | Measured Result | How It Was Verified |
|---|---:|---|
| **Kernel escape vectors blocked** | **8 / 8** (7 `SIGSYS`, 1 Landlock `EACCES`) | `cargo run --bin vise-escape-suite -- --json` |
| **Jail setup overhead (5 barriers)** | **196 µs avg** (max **263 µs**) | Real per-fork monotonic clock before attack syscall |
| **seccomp-bpf filter size** | **71 BPF instructions** (29 syscalls + 4 socket families) | `vise-jailer --probe` (`SECCOMP_RET_KILL_PROCESS`) |
| **CoW fork SPIFFE X.509 rotation** | **358 µs avg** (p99 **374 µs**, live move **336 µs**) | `cargo run --bin vise-id-bench -- --json` (10 forks + wake) |
| **Parent private key RAM wipe** | **83 / 83 bytes verified all-zero** (11/11 unique X.509) | Explicit volatile zeroize check after CoW fork |
| **Automated Rust test suite** | **15 / 15 passing** (< 0.1 s) | `cargo test` across `vise-jailer`, `vise-id`, `vise-rbac` |

---

## Zero-Patch Virtax Integration

`virtax-worker` already accepts `--vmm`. VISE plugs directly into that seam while preserving the stock `--orders <socket> --storage <blocks> [--assets <dir>]` spawn protocol:

```bash
virtax-worker --vmm /usr/local/bin/vise-jailer
```

Before `execv(virtax-vmm)`, `vise-jailer` enforces 5 Linux kernel barriers:
1. **cgroupv2 leaf** (`pids.max=128`, `memory.max=4096 MiB`, PSI tracking).
2. **Mount / IPC / UTS namespaces** (on privileged KVM workers).
3. **Landlock LSM default-deny ruleset** (direct syscalls `444/445/446`, ABI v5/v6) allowing only `/dev/kvm`, `/dev/virtax-control`, `/dev/net/tun`, `/dev/vhost-net`, VMM sockets, read-only assets, and runtime libraries.
4. **Privilege stripping** (`NoNewPrivs=1`, `CapEff=CapPrm=CapAmb=0000000000000000`).
5. **71-instruction seccomp-bpf filter** terminating `execve`, `ptrace`, `bpf`, `mount`, `unshare`, `io_uring_setup`, and outbound `AF_INET`/`AF_INET6`/`AF_NETLINK`/`AF_PACKET` sockets with `SECCOMP_RET_KILL_PROCESS`.

---

## Workspace Architecture

| Crate | Purpose |
|---|---|
| `crates/vise-jailer` | Drop-in `--vmm` wrapper, 71-insn `seccomp-bpf`, Landlock ABI v6, cgroupv2, capability drop, `/proc/self/status` posture verifier, and 8-vector live kernel escape suite. |
| `crates/vise-id` | Fork-safe SPIFFE X.509 workload identity (`HOOK_AFTER_START_FROM_POINT`, `HOOK_AFTER_WAKE`) with parent key RAM zeroization and `vise-id-bench`. |
| `crates/vise-rbac` | Ed25519 capability tokens, multi-tenant label-prefix isolation, vCPU/RAM/fork-depth quotas, and SHA-256 hash-chained audit ledger (`verify-audit`). |
| `console/` | React + TypeScript + Tailwind runtime security console backed by `console/src/data/realTraces.json`. |

---

## Honest Scope & Current Verification Limits

- **Verified live today (Linux 6.12.115+ x86_64):** All 15 Rust tests, all 8 real kernel escape blocks (seccomp-bpf `SIGSYS` + Landlock ABI v6 `EACCES`), 10 CoW forks + live move SPIFFE rotation with 83 B parent key zeroization, and Ed25519 RBAC + SHA-256 audit chain.
- **Pending hardware proof:** End-to-end live execution wrapping stock `virtax-vmm` with `/dev/kvm` and privileged cgroupv2/namespace isolation awaits bare-metal KVM access from `hidde@boxd.sh`.
- **Out of scope:** Guest-internal OS bugs that never escape KVM, and CPU microarchitectural side-channels (Spectre/MDS/Retbleed), which require host microcode and kernel mitigations.

---

## License

Apache-2.0
