import React from "react";
import {
  Box,
  Lock,
  ShieldCheck,
  Terminal,
  AlertTriangle,
  CheckCircle2,
  ExternalLink
} from "lucide-react";
import { ENGINE_META } from "../data/viseModel";

export const HowItWorksView: React.FC = () => {
  const threatClasses = [
    {
      cls: "Virtio / MMIO device-emulation RCE",
      vector: "Guest exploits a bug in VMM device emulation to run arbitrary code in the host VMM process.",
      defense: "seccomp-bpf (71 insns) kills execve/execveat and outbound AF_INET/AF_INET6 sockets with SIGSYS; Landlock ABI v6 denies host files."
    },
    {
      cls: "Hypercall / KVM ioctl & kernel surface abuse",
      vector: "Compromised VMM invokes io_uring_setup, bpf(), or unshare(CLONE_NEWUSER) to reach host kernel CVEs.",
      defense: "CapEff=0, NoNewPrivs=1, and hard-kill seccomp rules block bpf, io_uring_*, unshare, setns, and module loading."
    },
    {
      cls: "Shared-memory & neighbor-VM snooping",
      vector: "Attacker tries to attach to sibling VMM processes or read host credentials (/etc/passwd, SSH keys).",
      defense: "ptrace, process_vm_readv/writev are killed with SIGSYS; Landlock allowlists only this VM's sockets and assets."
    },
    {
      cls: "Copy-on-Write (CoW) fork secret cloning",
      vector: "When Virtax forks 10 microVMs from a golden snapshot, every fork inherits the parent's private key in RAM.",
      defense: "vise-id runs on HOOK_AFTER_START_FROM_POINT and HOOK_AFTER_WAKE, zeroizing 83 B of parent key RAM and minting unique X.509 SVIDs in 358 us avg."
    },
    {
      cls: "Cross-tenant control-plane escalation",
      vector: "A tenant operator or CI token attempts to fork/delete another tenant's VM or exceed compute quotas.",
      defense: "vise-rbac verifies Ed25519 capability tokens, enforces required label prefixes and vCPU/RAM/fork-depth quotas, and logs to a SHA-256 hash chain."
    }
  ];

  return (
    <div className="space-y-5">
      {/* 5-Second Plain-English Flow */}
      <section className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
        <h1 className="text-base font-semibold text-[#F1F5F9] sm:text-lg">How VISE Works (in 15 Seconds)</h1>
        <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">
          Built for unmodified stock Virtax (<code className="text-[#CBD5E1]">v0.1.25</code>). Zero hypervisor patches required.
        </p>

        <div className="mt-4 grid grid-cols-1 gap-3 md:grid-cols-3">
          <div className="rounded-md border border-[#1E2530] bg-[#151921] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#3B82F6]">
              <Box className="h-4 w-4" />
              1. Virtax Spawns VISE
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#CBD5E1]">
              Point <code className="text-[#F1F5F9]">virtax-worker --vmm</code> to <code className="text-[#F1F5F9]">vise-jailer</code>. VISE keeps the exact stock <code className="text-[#F1F5F9]">--orders</code>, <code className="text-[#F1F5F9]">--storage</code>, and <code className="text-[#F1F5F9]">--assets</code> protocol.
            </p>
          </div>
          <div className="rounded-md border border-[#1E2530] bg-[#151921] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-[#3B82F6]">
              <Lock className="h-4 w-4" />
              2. 5 Kernel Locks in {ENGINE_META.avgJailSetupUs} us
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#CBD5E1]">
              Before <code className="text-[#F1F5F9]">execv(virtax-vmm)</code>, VISE applies cgroupv2 limits, namespaces, Landlock ABI v{ENGINE_META.landlockAbi}, zero capabilities, and a {ENGINE_META.bpfInstructionCount}-insn seccomp-bpf filter.
            </p>
          </div>
          <div className="rounded-md border border-[#1E2530] bg-[#151921] p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-400">
              <ShieldCheck className="h-4 w-4" />
              3. Breakouts Die in Kernel
            </div>
            <p className="mt-2 text-xs leading-relaxed text-[#CBD5E1]">
              Any escape syscall (shell, outbound TCP, ptrace, eBPF, mount, unshare, io_uring) is killed with <code className="text-emerald-400">SIGSYS</code>; unauthorized host file reads get <code className="text-emerald-400">EACCES</code>.
            </p>
          </div>
        </div>
      </section>

      {/* Drop-in Command */}
      <section className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-[#F1F5F9]">
          <Terminal className="h-4 w-4 text-[#3B82F6]" />
          Zero-Patch Integration & 30-Second Local Verification
        </div>
        <div className="mt-3 space-y-2">
          <pre className="overflow-x-auto rounded-md border border-[#1E2530] bg-[#090B0E] p-3 font-mono text-xs text-[#CBD5E1]">
{`# 1. Drop-in wrapper for stock virtax-worker (zero patches to virtax-vmm)
virtax-worker --vmm /usr/local/bin/vise-jailer

# 2. Reproduce all 15 Rust tests + 8 real Linux kernel escape blocks locally
cargo test
cargo run --bin vise-escape-suite -- --json
cargo run --bin vise-id-bench -- --json`}
          </pre>
        </div>
      </section>

      {/* Threat Model & Attack Classes */}
      <section className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
        <h2 className="text-sm font-semibold text-[#F1F5F9]">Security Threat Model & Real Attack Classes</h2>
        <div className="mt-3 divide-y divide-[#1E2530]">
          {threatClasses.map((t) => (
            <div key={t.cls} className="grid grid-cols-1 gap-2 py-3 first:pt-0 last:pb-0 md:grid-cols-12">
              <div className="text-xs font-semibold text-[#F1F5F9] md:col-span-3">{t.cls}</div>
              <div className="text-xs text-[#94A3B8] md:col-span-4">{t.vector}</div>
              <div className="text-xs text-emerald-300/90 md:col-span-5">{t.defense}</div>
            </div>
          ))}
        </div>
      </section>

      {/* Honest Limits & Scope (critical for security engineers) */}
      <section className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-4 sm:p-5">
        <div className="flex items-center gap-2 text-sm font-semibold text-amber-300">
          <AlertTriangle className="h-4 w-4" />
          Honest Scope & Current Verification Limits
        </div>
        <div className="mt-3 grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="space-y-1.5 text-xs text-[#CBD5E1]">
            <div className="flex items-center gap-1.5 font-semibold text-emerald-400">
              <CheckCircle2 className="h-3.5 w-3.5" />
              Verified Live on Linux {ENGINE_META.kernel} ({ENGINE_META.arch})
            </div>
            <ul className="list-disc space-y-1 pl-5 text-[#94A3B8]">
              <li>15/15 Rust unit & kernel integration tests passing in &lt;0.1 s.</li>
              <li>8/8 real forked child escape attempts killed by kernel seccomp-bpf (SIGSYS) and Landlock ABI v6 (EACCES).</li>
              <li>10 CoW forks + live move X.509 SPIFFE rotation with 83 B parent key zeroization verified all-zero.</li>
              <li>Ed25519 capability RBAC, quota enforcement, and SHA-256 tamper-evident hash chain.</li>
            </ul>
          </div>
          <div className="space-y-1.5 text-xs text-[#CBD5E1]">
            <div className="flex items-center gap-1.5 font-semibold text-amber-300">
              <AlertTriangle className="h-3.5 w-3.5" />
              Explicit Limits & Pending Hardware Proof
            </div>
            <ul className="list-disc space-y-1 pl-5 text-[#94A3B8]">
              <li>
                <strong>Live KVM end-to-end run:</strong> Wrapping stock <code className="text-[#E2E8F0]">virtax-vmm</code> with <code className="text-[#E2E8F0]">/dev/kvm</code> and privileged cgroupv2/namespaces awaits bare-metal KVM access from <code className="text-[#E2E8F0]">hidde@boxd.sh</code>.
              </li>
              <li>
                <strong>Out of scope:</strong> Guest-internal OS bugs that never escape KVM, and CPU microarchitectural side-channels (Spectre/MDS/Retbleed), which require host microcode and kernel mitigations.
              </li>
            </ul>
          </div>
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-3 border-t border-amber-500/20 pt-3 text-xs">
          <a
            href="https://github.com/silizabusiness/vise"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-medium text-[#93C5FD] hover:underline"
          >
            GitHub Repository <ExternalLink className="h-3 w-3" />
          </a>
          <a
            href="https://youtu.be/WeIiTTcHD-g"
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 font-medium text-[#93C5FD] hover:underline"
          >
            Demo Video (YouTube) <ExternalLink className="h-3 w-3" />
          </a>
        </div>
      </section>
    </div>
  );
};
