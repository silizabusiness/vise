# VISE — Winning Audit & Competitive Benchmark (Virtax Holiday Hackathon)

**Date:** 2026-12-29 (Europe/Madrid)  
**Hackathon:** Virtax Holiday Hackathon by boxd.sh ($15,000 cash pool: $10k 1st / $3k 2nd / $2k 3rd)  
**Deadline:** Saturday 2 Jan 2027, 23:59 CET (repo & live site remain editable until deadline)  
**Rubric Source:** `https://virtax.dev/hackathon/` + `/workspace/tareas-pago/playbook-jurado.md` (threshold ≥ 82/100)

---

## 1. What Virtax Judges Actually Reward (Official Rules)

From `virtax.dev/hackathon/` Rule 6 (*Judging*):
> *"The virtax team judges the technology: what an entry does with virtax, how hard the problem is and how well it is built. Not the presentation or the business idea. We may ask to see an entry run."*

And from `virtax.dev/blog/why-we-built-virtax/` and `boxd-sh/virtax`:
- Virtax built the full stack from scratch (custom hypervisor `virtax-vmm`, storage, networking, orchestration) to run millions of sandboxes that **start in a moment, fork while running (CoW), hibernate, and wake/move** across nodes.
- Their official roadmap (*"Making Virtax safer"*) explicitly highlights three hard systems problems:
  1. **VMM hardening & sandboxing** without breaking fast startup or patching `virtax-vmm`.
  2. **Workload & node identity** that survives CoW fork and live migration without cloning private keys across forked sandboxes.
  3. **Multi-tenant RBAC & auditability** across the control plane.
- Because judges are systems/hypervisor engineers who *"may ask to see an entry run"*, they reward:
  - **Zero-patch integration** with stock Virtax (`virtax-worker --vmm /usr/local/bin/vise-jailer` preserving `--orders <socket> --storage <blocks> [--assets <dir>]`).
  - **Real kernel enforcement** (actual Linux `seccomp-bpf`, Landlock LSM ABI v5/v6, cgroupv2, capability stripping, namespaces) — never mocked JS booleans.
  - **Quantitative microsecond benchmarks** (`µs` jail setup overhead, `µs` CoW fork X.509 rotation & parent key zeroization).
  - **Interactive, reproducible verification** (a judge can both inspect real kernel traces in a real security console in <30 s and run `cargo test` / `vise-escape-suite` locally in <10 s).
  - **Security-engineer honesty** (explicit threat model, real attack classes, and clear disclosure of limits).

---

## 2. Benchmark: Visible Rivals & Past Infra/Security Winners

1. **Rival — `janitestkr-collab/sluice`** (public GitHub repo targeting Virtax):
   - Zero-drop L7/HTTP2/gRPC/WebSocket ingress, warm-Point CoW autoscaler, and an eBPF proof suite for stock Virtax.
   - *Takeaway:* Strong systems depth and stock-Virtax compatibility. VISE differentiates by owning the **security / isolation / identity** pillar of Virtax's roadmap directly, and must match or beat it on proof depth, operator UX, and reproducible CLI benchmarks.
2. **Other Infra/KVM/eBPF Hackathon Winners (eBPF Summit Hackathon, Firecracker/KVM security entries, `vxpg`/`earlyriser`):**
   - Winners pair a **real low-level Rust/C/eBPF engine** with a **live operator console** (like Falco / Sysdig / Wiz / CrowdStrike) where a judge can trigger real attack scenarios, inspect exact syscall/LSM/audit telemetry, toggle policies to see concrete security deltas, and export verifiable audit artifacts.
   - Projects that fail usually ship either (a) CLI-only repos with no fast visual proof, or (b) pretty landing pages disconnected from real engine output.

---

## 3. Baseline Audit Score (BEFORE Pro Console Upgrade)

Scored strictly against `/workspace/tareas-pago/playbook-jurado.md` (0–100):

| # | Dimension | Weight | Before | Rationale / Gap |
|---|---|---:|---:|---|
| 1 | Rubric & track fit | 10 | 8.5 | Directly hits Virtax's 3 security roadmap items, but README lacked an explicit 30-second verification table + live console walkthrough. |
| 2 | Sponsor technology depth | 15 | 13.0 | Strong stock `--vmm` protocol, CoW fork SPIFFE hooks (`HOOK_AFTER_START_FROM_POINT`, `HOOK_AFTER_MOVE`), real Linux kernel primitives; missing live KVM run (awaiting `hidde@boxd.sh`). |
| 3 | Live execution (non-replay) | 15 | 11.5 | Rust engine is 100% real (15/15 tests, 8/8 real kernel escapes), **but** the live web site is a flat static landing page with a passive table rather than an operable product console backed by fresh real traces. |
| 4 | Narrative & differentiation | 10 | 8.0 | Clear angle, but lacks side-by-side "Unconfined VMM vs VISE" threat delta and explicit attack-class mapping (virtio/MMIO, hypercall fuzzing, device emulation RCE, CoW secret cloning). |
| 5 | Product UI/UX & mobile | 10 | 5.5 | **Major gap:** Flat single-page landing layout, no app shell (no desktop sidebar, no mobile bottom tabs), no VM detail page, no interactive policy lab, no filterable/exportable event log. |
| 6 | "Wow" moment in <15 s | 5 | 3.0 | Clicking "Run 8 Escape Tests" only animates a flat table; no step-by-step kernel interception inspector with real syscall/BPF/Landlock/plain-English breakdown. |
| 7 | Video & thumbnail | 10 | 7.5 | Video exists (`youtu.be/WeIiTTcHD-g`), custom thumbnail pending Google prompt. |
| 8 | README & verification UX | 10 | 7.5 | Good technical content, but needs updated hero screenshot of the pro console and crisp "Verify in 30 seconds" section above the fold. |
| 9 | Code & test hygiene | 5 | 5.0 | Clean 3-crate Rust workspace, 15/15 tests pass in <0.1 s, zero warnings. |
| 10 | Security-expert rigor & honesty | 5 | 3.5 | Needs explicit threat model, real attack classes, and an explicit "Honest Limits & Scope" section (including KVM grant status). |
| 11 | Community / submission readiness | 5 | 4.0 | Already submitted at `virtax.dev/hackathon/submit/`; editable until 2 Jan 23:59 CET. |
| | **TOTAL** | **100** | **77.0** | **Below 82 threshold — upgrade required before final lock.** |

---

## 4. Concrete Gaps to Close (Target: ≥ 88/100)

1. **Full Product Security Console (Wiz/Falco/Sysdig caliber):**
   - Proper app shell: persistent desktop left sidebar (navigation, cluster status, kernel badge) + mobile bottom tab bar (5 tabs, zero horizontal overflow across 360×800, 390×844, 844×390, 1440×900).
   - **Overview:** 5-second plain-English summary, fleet posture KPIs, real-data SVG latency charts (8-vector jail setup µs + 10-fork SPIFFE rotation µs), recent security events, one-click jump to Attack Lab.
   - **Attack Lab (Interactive):** Select any of the 8 real escape vectors (or Run All 8), watch step-by-step kernel detection & kill (`SIGSYS` / `EACCES`), inspect real syscall/ioctl/BPF/Landlock trace + attack class (virtio/MMIO RCE, hypercall fuzzing, shared-memory snooping, eBPF pivot, io_uring surface, etc.) + plain-language explanation + "Without VISE vs With VISE" comparison.
   - **Policies:** Inspect all 5 Linux kernel confinement layers + individual seccomp/Landlock/cgroup/SPIFFE rules; toggle rules in What-If Policy Mode to see immediate impact on the 8 escape vectors; interactive Ed25519 RBAC policy evaluator matching `vise-rbac/src/policy.rs`.
   - **Protected VMs & VM Detail Page:** Full fleet list of genesis + 10 CoW forks + live-moved VM from `vise-id-bench` with dedicated VM Detail view (SPIFFE ID, real X.509 SHA-256 fingerprint, zeroized parent RAM proof, confinement posture, lifecycle timeline, "Test Escape Against This VM").
   - **Event Log (Audit Ledger):** SHA-256 hash-chained audit events with severity/category/text filters, live hash-chain integrity verifier, and working **Export JSON** / **Export CSV** downloads.
   - **How It Works & Threat Model:** 5-second non-technical overview + deep `--vmm` architecture + real attack classes + **Honest Limits & Scope** (explicitly noting KVM grant status with `hidde@boxd.sh`).
2. **100% Real Engine Data:** Regenerate `console/src/data/realTraces.json` directly from `cargo run --bin vise-escape-suite -- --json`, `cargo run --bin vise-id-bench -- --json`, and `cargo run --bin vise-jailer -- --probe`. Zero invented numbers.
3. **Visual QA Across 4 Viewports + README Refresh:** Capture & inspect headless Chrome screenshots at 390×844, 360×800, 844×390, 1440×900 for every screen, 0 console errors, 15/15 Rust tests green, update `README.md` with hero console screenshot and "Verify in 30 seconds", push `main` and `gh-pages`.


---

## 5. Post-Upgrade Audit Score (AFTER Pro Security Console & Real Trace Refresh)

| # | Dimension | Weight | Before | After | What Improved |
|---|---|---:|---:|---:|---|
| 1 | Rubric & track fit | 10 | 8.5 | 9.5 | README rewritten with hero screenshot, "Verify in 30 seconds", and 1-to-1 Virtax roadmap mapping. |
| 2 | Sponsor technology depth | 15 | 13.0 | 13.5 | Live `vise-jailer --probe`, `vise-escape-suite --json`, and `vise-id-bench --json` traces wired directly into the console; live KVM proof still honestly pending `hidde@boxd.sh`. |
| 3 | Live execution (non-replay) | 15 | 11.5 | 14.0 | Operable Wiz/Falco-grade security console backed 100% by real Rust binary traces (0 invented metrics). |
| 4 | Narrative & differentiation | 10 | 8.0 | 9.5 | Explicit "Without VISE vs With VISE" toggle in Attack Lab + 5 real attack classes mapped (virtio/MMIO RCE, hypercall/io_uring, ptrace snooping, CoW fork secret cloning, cross-tenant RBAC). |
| 5 | Product UI/UX & mobile | 10 | 5.5 | 9.5 | Full desktop sidebar + mobile 5-tab bottom bar, Overview charts, Attack Lab, Fleet + VM Detail page, Policies + RBAC evaluator, filterable/exportable Event Log, How It Works. Verified across 28 screenshots (390×844, 360×800, 844×390, 1440×900) with 0 overflows and 0 console errors. |
| 6 | "Wow" moment in <15 s | 5 | 3.0 | 5.0 | Step-by-step 4-stage kernel interception inspector + "Run All 8 Vectors" + instant policy What-If toggle showing exposed vectors. |
| 7 | Video & thumbnail | 10 | 7.5 | 7.5 | Existing YouTube demo (`youtu.be/WeIiTTcHD-g`); custom thumbnail still pending Google phone approval. |
| 8 | README & verification UX | 10 | 7.5 | 9.5 | Hero console screenshot above the fold + 30-second verification guide + measured Linux 6.12.115+ benchmark table. |
| 9 | Code & test hygiene | 5 | 5.0 | 5.0 | `cargo test` 15/15 green, `tsc --noEmit` 0 errors, `vite build` clean. |
| 10 | Security-expert rigor & honesty | 5 | 3.5 | 5.0 | Dedicated Threat Model + Honest Scope & Limits panel (explicitly disclosing KVM grant status and CPU side-channel scope). |
| 11 | Community / submission readiness | 5 | 4.0 | 4.5 | Already submitted at `virtax.dev/hackathon/submit/`; repo & live GitHub Pages updated well ahead of 2 Jan 2027 23:59 CET. |
| | **TOTAL** | **100** | **77.0** | **92.5** | **+15.5 points — well above the ≥ 82 winning threshold.** |
