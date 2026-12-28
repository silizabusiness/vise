# VISE — Virtax Holiday Hackathon submission packet

Ready to paste at https://virtax.dev/hackathon/submit/
Do not submit until the team registration name is confirmed. This file is the packet only; nothing has been submitted.

## Form fields

- **hs-team:** VISE
- **hs-email:** paupergom-6401yc@mail.grokbot.com
- **hs-repo:** https://github.com/silizabusiness/vise
- **hs-video:** https://github.com/silizabusiness/vise/raw/main/demo/vise-demo.mp4
- **hs-demo:** https://silizabusiness.github.io/vise/

## hs-about (technical summary)

VISE is a zero-patch security layer for unmodified stock Virtax (v0.1.25). It targets the official "Making Virtax safer" roadmap: VMM hardening and sandboxing, workload/node identity, and RBAC. virtax-worker already accepts --vmm, and VISE plugs in as that program while keeping the stock --orders <socket> --storage <blocks> [--assets <dir>] spawn protocol.

vise-jailer is the drop-in kernel jail. Before execv(virtax-vmm) it stacks five Linux barriers: a cgroupv2 leaf (pids.max, memory.max, PSI), mount/IPC/UTS namespaces, a Landlock default-deny filesystem ruleset limited to /dev/kvm, /dev/virtax-control, /dev/net/tun, /dev/vhost-net, the VMM sockets, read-only assets and runtime libraries, privilege stripping (capability bounding set drop, ambient clear, CapEff/CapPrm/CapInh = 0, NoNewPrivs = 1), and a 71-instruction seccomp-bpf filter that kills execve, ptrace, bpf, mount, unshare, io_uring_setup and outbound AF_INET/AF_INET6 sockets with SECCOMP_RET_KILL_PROCESS, while still allowing AF_UNIX and AF_VSOCK.

The live 8-vector escape suite neutralizes 8/8 attacks: host shell spawn, outbound C2 TCP socket, ptrace attach, eBPF program load, tmpfs mount, user-namespace escape and io_uring setup die with SIGSYS; an unauthorized read of /etc/passwd is denied by Landlock with EACCES. The committed benchmark records an average jail setup of 141 µs (max 227 µs) on Linux 6.12.115+, x86_64, Landlock ABI v6. vise-jailer --probe reads /proc/self/status inside the jail and reports Seccomp: 2, NoNewPrivs: 1, CapEff: 0 and Landlock ABI: 6.

vise-id issues short-lived Ed25519 X.509 SPIFFE SVIDs of the form spiffe://<cluster>/node/<worker>/machine/<machine_id>/lineage/<parent_id>, using Virtax's Hosted.WhoIs placement boundary. On Copy-on-Write fork and live move it hooks virtax.init.Guest lifecycle points HOOK_AFTER_START_FROM_POINT and HOOK_AFTER_WAKE, zeroizes the inherited parent private key, and mints a new lineage-bound SVID so a fork cannot keep the parent's credential. The committed 1-to-10 fork benchmark plus one live move reports 100% parent-key zeroization, unique fingerprints, and 78 µs average rotation (p99 80 µs, max 84 µs, move 77 µs).

vise-rbac is a multi-tenant capability gateway in front of the control plane. It verifies Ed25519-signed tokens for role, RPC method, tenant resource label, and vCPU, RAM and fork-depth quotas. Every decision is appended to a SHA-256 hash-chained audit ledger. vise-rbac verify-audit accepts an intact chain and reports the exact sequence when a single decision field is rewritten.

vise-console is the 3D observatory served by vise-rbac: containment lattice, live escape lab, SPIFFE fork lineage with PEM inspection, and RBAC plus hash-chain verification.

How Virtax is used: VISE wraps stock virtax-vmm through the existing worker --vmm hook, models Hosted.WhoIs for node identity, and uses Guest hook moments for fork-safe rotation. License: Apache-2.0.

Source: https://github.com/silizabusiness/vise
Live observatory: https://silizabusiness.github.io/vise/
Demo video (2:10): https://github.com/silizabusiness/vise/raw/main/demo/vise-demo.mp4
