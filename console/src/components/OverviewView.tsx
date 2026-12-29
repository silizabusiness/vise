import React from "react";
import {
  ShieldCheck,
  ShieldAlert,
  Cpu,
  KeyRound,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  Activity,
  Server,
  Lock
} from "lucide-react";
import {
  ATTACK_VECTORS,
  ENGINE_META,
  ID_ROTATION_EVENTS,
  PROTECTED_VMS,
  type AuditEvent,
  type NavSection,
  type PolicyRule
} from "../data/viseModel";

interface OverviewViewProps {
  policies: PolicyRule[];
  events: AuditEvent[];
  onNavigate: (section: NavSection) => void;
  onSelectVm: (vmId: string) => void;
  onLaunchAttack: (vectorId: number) => void;
}

export const OverviewView: React.FC<OverviewViewProps> = ({
  policies,
  events,
  onNavigate,
  onSelectVm,
  onLaunchAttack
}) => {
  const enabledRuleIds = new Set(policies.filter((p) => p.enabled).map((p) => p.id));
  const blockedCount = ATTACK_VECTORS.filter((v) => enabledRuleIds.has(v.policyRuleId)).length;
  const relaxedCount = policies.filter((p) => !p.enabled).length;

  const maxSetupUs = Math.max(...ATTACK_VECTORS.map((v) => v.jailSetupUs), 300);
  const maxRotUs = Math.max(...ID_ROTATION_EVENTS.map((e) => e.rotation_latency_us), 400);

  const layers = [
    {
      name: "seccomp-bpf Filter",
      status: "Enforced",
      ok: true,
      detail: `${ENGINE_META.bpfInstructionCount} BPF instructions · ${ENGINE_META.blockedSyscallCount} syscalls + 4 socket families -> SIGSYS`
    },
    {
      name: "Landlock LSM Filesystem",
      status: `ABI v${ENGINE_META.landlockAbi} Active`,
      ok: true,
      detail: "Default-deny host paths; allows only VMM sockets, /dev/kvm, assets, and /usr/lib"
    },
    {
      name: "Privilege Stripping",
      status: "CapEff = 0",
      ok: true,
      detail: "NoNewPrivs=1, CapEff/CapPrm/CapAmb=0000000000000000 verified in /proc/self/status"
    },
    {
      name: "cgroupv2 Resource Leaf",
      status: "KVM Host Mode",
      ok: false,
      detail: "pids.max=128, memory.max=4096 MiB (requires root/delegation on bare-metal KVM worker)"
    },
    {
      name: "Mount / IPC / UTS Namespaces",
      status: "KVM Host Mode",
      ok: false,
      detail: "Isolated on privileged KVM worker; Landlock + seccomp stay enforced unprivileged"
    }
  ];

  return (
    <div className="space-y-5">
      {/* 5-Second Plain-English Executive Summary Banner */}
      <section className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="min-w-0 space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                Linux {ENGINE_META.kernel} ({ENGINE_META.arch}) · {ENGINE_META.rustTestsPassed}/{ENGINE_META.rustTestsTotal} Rust Tests Passing
              </span>
              {relaxedCount > 0 && (
                <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  What-If Mode: {relaxedCount} rule{relaxedCount > 1 ? "s" : ""} relaxed
                </span>
              )}
            </div>
            <h1 className="text-lg font-semibold tracking-tight text-[#F1F5F9] sm:text-xl">
              Stops virtual machines from breaking out to the host server.
            </h1>
            <p className="max-w-3xl text-sm leading-relaxed text-[#94A3B8]">
              VISE wraps unmodified <code className="rounded bg-[#151921] px-1.5 py-0.5 text-xs text-[#E2E8F0]">virtax-vmm</code> with 5 Linux kernel locks in{" "}
              <span className="font-mono font-medium text-[#F1F5F9]">{ENGINE_META.avgJailSetupUs} µs</span>, kills breakout syscalls inside the kernel, and wipes cloned private keys when a VM forks.
            </p>
          </div>
          <div className="flex shrink-0 flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onNavigate("attack-lab")}
              className="inline-flex items-center gap-2 rounded-md bg-[#3B82F6] px-3.5 py-2 text-sm font-medium text-white transition hover:bg-[#2563EB]"
            >
              <ShieldAlert className="h-4 w-4" />
              Open Attack Lab
            </button>
            <button
              type="button"
              onClick={() => onNavigate("how-it-works")}
              className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2530] bg-[#151921] px-3.5 py-2 text-sm font-medium text-[#CBD5E1] transition hover:border-[#334155] hover:text-white"
            >
              How It Works
              <ArrowRight className="h-4 w-4" />
            </button>
          </div>
        </div>
      </section>

      {/* 4 KPI Cards (100% real Rust binary output) */}
      <section className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <button
          type="button"
          onClick={() => onNavigate("attack-lab")}
          className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-3.5 text-left transition hover:border-[#334155] sm:p-4"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#94A3B8]">
            <span>Escape Attacks Blocked</span>
            <ShieldCheck className={blockedCount === 8 ? "h-4 w-4 text-emerald-400" : "h-4 w-4 text-amber-400"} />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className={`font-mono text-2xl font-semibold ${blockedCount === 8 ? "text-emerald-400" : "text-amber-400"}`}>
              {blockedCount} / 8
            </span>
          </div>
          <p className="mt-1 text-xs text-[#64748B]">7 SIGSYS · 1 Landlock EACCES</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("policies")}
          className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-3.5 text-left transition hover:border-[#334155] sm:p-4"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#94A3B8]">
            <span>Kernel Jail Setup</span>
            <Cpu className="h-4 w-4 text-[#3B82F6]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-mono text-2xl font-semibold text-[#F1F5F9]">{ENGINE_META.avgJailSetupUs} µs</span>
          </div>
          <p className="mt-1 text-xs text-[#64748B]">max {ENGINE_META.maxJailSetupUs} µs · {ENGINE_META.bpfInstructionCount} BPF insns</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("vms")}
          className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-3.5 text-left transition hover:border-[#334155] sm:p-4"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#94A3B8]">
            <span>Protected MicroVMs</span>
            <Server className="h-4 w-4 text-[#3B82F6]" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-mono text-2xl font-semibold text-[#F1F5F9]">{PROTECTED_VMS.length}</span>
            <span className="text-xs text-emerald-400">confined</span>
          </div>
          <p className="mt-1 text-xs text-[#64748B]">1 genesis · {ENGINE_META.forksTested} CoW forks · 2 nodes</p>
        </button>

        <button
          type="button"
          onClick={() => onNavigate("vms")}
          className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-3.5 text-left transition hover:border-[#334155] sm:p-4"
        >
          <div className="flex items-center justify-between text-xs font-medium text-[#94A3B8]">
            <span>Fork Key Rotation</span>
            <KeyRound className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 flex items-baseline gap-1.5">
            <span className="font-mono text-2xl font-semibold text-[#F1F5F9]">{ENGINE_META.avgSpiffeRotationUs} µs</span>
          </div>
          <p className="mt-1 text-xs text-[#64748B]">p99 {ENGINE_META.p99SpiffeRotationUs} µs · 83 B wiped</p>
        </button>
      </section>

      {/* Two Real-Data Telemetry Charts (SVG with axes, gridlines, labels) */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* Chart 1: 8-Vector Jail Setup Latency */}
        <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Kernel Jail Setup Overhead by Attack Vector</h2>
              <p className="text-xs text-[#64748B]">
                Measured live via <code className="text-[#94A3B8]">vise-escape-suite --json</code> (microseconds)
              </p>
            </div>
            <span className="rounded border border-[#1E2530] bg-[#151921] px-2 py-0.5 font-mono text-xs text-[#94A3B8]">
              avg {ENGINE_META.avgJailSetupUs} µs
            </span>
          </div>
          <div className="w-full overflow-hidden">
            <svg viewBox="0 0 520 205" className="h-auto w-full" role="img" aria-label="Jail setup latency chart">
              {[0, 100, 200, 300].map((tick) => {
                const y = 165 - (tick / maxSetupUs) * 135;
                return (
                  <g key={tick}>
                    <line x1="38" y1={y} x2="508" y2={y} stroke="#1E2530" strokeWidth="1" />
                    <text x="32" y={y + 4} textAnchor="end" fill="#64748B" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      {tick}
                    </text>
                  </g>
                );
              })}
              {/* Average dashed line */}
              {(() => {
                const avgY = 165 - (ENGINE_META.avgJailSetupUs / maxSetupUs) * 135;
                return (
                  <g>
                    <line x1="38" y1={avgY} x2="508" y2={avgY} stroke="#3B82F6" strokeWidth="1" strokeDasharray="4 4" />

                  </g>
                );
              })()}
              {ATTACK_VECTORS.map((v, i) => {
                const barW = 36;
                const gap = 21;
                const x = 50 + i * (barW + gap);
                const h = Math.max(8, (v.jailSetupUs / maxSetupUs) * 135);
                const y = 165 - h;
                const isProtected = enabledRuleIds.has(v.policyRuleId);
                return (
                  <g
                    key={v.id}
                    className="cursor-pointer"
                    onClick={() => onLaunchAttack(v.id)}
                  >
                    <rect
                      x={x}
                      y={y}
                      width={barW}
                      height={h}
                      rx="3"
                      fill={isProtected ? "#3B82F6" : "#EF4444"}
                      fillOpacity="0.88"
                    />
                    <text
                      x={x + barW / 2}
                      y={y - 5}
                      textAnchor="middle"
                      fill="#CBD5E1"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {v.jailSetupUs}
                    </text>
                    <text
                      x={x + barW / 2}
                      y="182"
                      textAnchor="middle"
                      fill="#94A3B8"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      #{String(v.id).padStart(2, "0")}
                    </text>
                    <text
                      x={x + barW / 2}
                      y="196"
                      textAnchor="middle"
                      fill="#64748B"
                      fontSize="8.5"
                    >
                      {v.id === 8 ? "open" : v.syscall.split("(")[0].slice(0, 7)}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Chart 2: CoW Fork SPIFFE X.509 Rotation Latency */}
        <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-semibold text-[#F1F5F9]">CoW Fork & Live Move SPIFFE Rotation</h2>
              <p className="text-xs text-[#64748B]">
                Measured live via <code className="text-[#94A3B8]">vise-id-bench --json</code> (10 forks + move, µs)
              </p>
            </div>
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs text-emerald-400">
              p99 {ENGINE_META.p99SpiffeRotationUs} µs · 11/11 zeroized
            </span>
          </div>
          <div className="w-full overflow-hidden">
            <svg viewBox="0 0 520 205" className="h-auto w-full" role="img" aria-label="SPIFFE rotation latency chart">
              {[0, 100, 200, 300, 400].map((tick) => {
                const y = 165 - (tick / maxRotUs) * 135;
                return (
                  <g key={tick}>
                    <line x1="38" y1={y} x2="508" y2={y} stroke="#1E2530" strokeWidth="1" />
                    <text x="32" y={y + 4} textAnchor="end" fill="#64748B" fontSize="10" fontFamily="JetBrains Mono, monospace">
                      {tick}
                    </text>
                  </g>
                );
              })}
              {(() => {
                const p99Y = 165 - (ENGINE_META.p99SpiffeRotationUs / maxRotUs) * 135;
                return (
                  <g>
                    <line x1="38" y1={p99Y} x2="508" y2={p99Y} stroke="#10B981" strokeWidth="1" strokeDasharray="4 4" />

                  </g>
                );
              })()}
              {ID_ROTATION_EVENTS.map((ev, i) => {
                const barW = 28;
                const gap = 14;
                const x = 48 + i * (barW + gap);
                const h = Math.max(8, (ev.rotation_latency_us / maxRotUs) * 135);
                const y = 165 - h;
                const isMove = ev.hook === "HOOK_AFTER_WAKE";
                const label = isMove ? "move" : `f${String(i + 1).padStart(2, "0")}`;
                return (
                  <g
                    key={`rot-${i}`}
                    className="cursor-pointer"
                    onClick={() => onSelectVm(isMove ? "vm-fork-10" : `vm-fork-${String(i + 1).padStart(2, "0")}`)}
                  >
                    <rect
                      x={x}
                      y={y}
                      width={barW}
                      height={h}
                      rx="3"
                      fill={isMove ? "#F59E0B" : "#10B981"}
                      fillOpacity="0.85"
                    />
                    <text
                      x={x + barW / 2}
                      y={y - 5}
                      textAnchor="middle"
                      fill="#CBD5E1"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {ev.rotation_latency_us}
                    </text>
                    <text
                      x={x + barW / 2}
                      y="182"
                      textAnchor="middle"
                      fill="#94A3B8"
                      fontSize="9.5"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      </section>

      {/* Bottom 2-Column Operational Grid */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        {/* 5 Kernel Confinement Layers */}
        <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Lock className="h-4 w-4 text-[#3B82F6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">5-Layer Kernel Confinement Posture</h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("policies")}
              className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD]"
            >
              Manage Policies →
            </button>
          </div>
          <div className="divide-y divide-[#1E2530]">
            {layers.map((layer) => (
              <div key={layer.name} className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    {layer.ok ? (
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                    ) : (
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" />
                    )}
                    <span className="text-sm font-medium text-[#E2E8F0]">{layer.name}</span>
                  </div>
                  <p className="mt-0.5 pl-5 text-xs text-[#64748B]">{layer.detail}</p>
                </div>
                <span
                  className={`shrink-0 rounded border px-2 py-0.5 font-mono text-[11px] ${
                    layer.ok
                      ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                      : "border-amber-500/30 bg-amber-500/10 text-amber-300"
                  }`}
                >
                  {layer.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Recent Security & Identity Events */}
        <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
          <div className="mb-3 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-[#3B82F6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Recent Kernel & Identity Events</h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("events")}
              className="text-xs font-medium text-[#60A5FA] hover:text-[#93C5FD]"
            >
              Full Audit Log ({events.length}) →
            </button>
          </div>
          <div className="divide-y divide-[#1E2530]">
            {events.slice(0, 6).map((ev) => (
              <div key={ev.id} className="flex items-start justify-between gap-3 py-2.5 first:pt-0 last:pb-0">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        ev.severity === "CRITICAL" || ev.severity === "DENY"
                          ? "bg-red-500/15 text-red-400"
                          : ev.severity === "BLOCKED"
                          ? "bg-emerald-500/15 text-emerald-400"
                          : ev.severity === "ROTATION"
                          ? "bg-blue-500/15 text-blue-400"
                          : "bg-emerald-500/15 text-emerald-400"
                      }`}
                    >
                      {ev.severity}
                    </span>
                    <button
                      type="button"
                      onClick={() => onSelectVm(ev.vmId)}
                      className="font-mono text-xs text-[#93C5FD] hover:underline"
                    >
                      {ev.vmId}
                    </button>
                    <span className="text-xs text-[#64748B]">· {ev.category}</span>
                  </div>
                  <p className="mt-0.5 truncate text-xs text-[#CBD5E1]">{ev.summary}</p>
                </div>
                <span className="shrink-0 font-mono text-xs text-[#64748B]">{ev.latencyUs} µs</span>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
};
