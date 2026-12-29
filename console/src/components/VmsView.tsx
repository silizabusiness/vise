import React, { useMemo, useState } from "react";
import {
  Search,
  Server,
  KeyRound,
  ArrowLeft,
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  GitFork,
  ArrowRightLeft,
  Cpu
} from "lucide-react";
import {
  ENGINE_META,
  PROTECTED_VMS,
  type AuditEvent,
  type ProtectedVm
} from "../data/viseModel";

interface VmsViewProps {
  selectedVmId: string | null;
  events: AuditEvent[];
  onSelectVm: (vmId: string | null) => void;
  onTestEscapeOnVm: (vmId: string) => void;
}

export const VmsView: React.FC<VmsViewProps> = ({
  selectedVmId,
  events,
  onSelectVm,
  onTestEscapeOnVm
}) => {
  const [query, setQuery] = useState("");
  const [nodeFilter, setNodeFilter] = useState<string>("all");

  const selectedVm: ProtectedVm | null = useMemo(
    () => (selectedVmId ? PROTECTED_VMS.find((v) => v.id === selectedVmId) ?? null : null),
    [selectedVmId]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return PROTECTED_VMS.filter((vm) => {
      if (nodeFilter !== "all" && vm.node !== nodeFilter) return false;
      if (!q) return true;
      return (
        vm.id.toLowerCase().includes(q) ||
        vm.spiffeId.toLowerCase().includes(q) ||
        vm.tenant.toLowerCase().includes(q) ||
        vm.fingerprint.toLowerCase().includes(q)
      );
    });
  }, [query, nodeFilter]);

  if (selectedVm) {
    const vmEvents = events.filter((e) => e.vmId === selectedVm.id);
    const probe = ENGINE_META.jailerProbe;

    return (
      <div className="space-y-4">
        <button
          type="button"
          onClick={() => onSelectVm(null)}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-[#94A3B8] hover:text-white"
        >
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Protected VMs ({PROTECTED_VMS.length})
        </button>

        {/* VM Detail Header */}
        <div className="flex flex-col gap-3 rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:flex-row sm:items-center sm:justify-between sm:p-5">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-mono text-lg font-semibold text-[#F1F5F9]">{selectedVm.id}</h1>
              <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-400">
                <ShieldCheck className="h-3.5 w-3.5" />
                {selectedVm.role === "live-moved" ? "Confined · Live Moved" : "Confined · 5 Locks"}
              </span>
              <span className="rounded bg-[#151921] px-2 py-0.5 font-mono text-xs text-[#94A3B8]">
                {selectedVm.node}
              </span>
              <span className="rounded bg-[#151921] px-2 py-0.5 font-mono text-xs text-[#94A3B8]">
                {selectedVm.tenant}
              </span>
            </div>
            <p className="break-all font-mono text-xs text-[#93C5FD]">{selectedVm.spiffeId}</p>
          </div>
          <button
            type="button"
            onClick={() => onTestEscapeOnVm(selectedVm.id)}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-[#3B82F6] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#2563EB]"
          >
            <ShieldAlert className="h-4 w-4" />
            Test Escape Against This VM
          </button>
        </div>

        {/* Detail 2-Column Grid */}
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          {/* Fork-Safe SPIFFE Cryptographic Identity */}
          <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
            <div className="mb-3 flex items-center gap-2">
              <KeyRound className="h-4 w-4 text-emerald-400" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Fork-Safe SPIFFE X.509 Identity</h2>
            </div>
            <dl className="space-y-2.5 text-xs">
              <div>
                <dt className="text-[#64748B]">Active X.509 SHA-256 Fingerprint</dt>
                <dd className="mt-0.5 break-all rounded bg-[#090B0E] p-2 font-mono text-[11px] text-emerald-400">
                  {selectedVm.fingerprint}
                </dd>
              </div>
              {selectedVm.parentFingerprint && (
                <div>
                  <dt className="text-[#64748B]">Parent Snapshot Fingerprint (Zeroized on Fork)</dt>
                  <dd className="mt-0.5 break-all rounded bg-[#090B0E] p-2 font-mono text-[11px] text-[#94A3B8]">
                    {selectedVm.parentFingerprint}
                  </dd>
                </div>
              )}
              <div className="grid grid-cols-2 gap-2 pt-1">
                <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                  <div className="text-[11px] text-[#64748B]">Parent RAM Wiped</div>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-[#F1F5F9]">
                    {selectedVm.parentKeyBytesZeroized > 0 ? `${selectedVm.parentKeyBytesZeroized} B (all-zero)` : "Genesis root"}
                  </div>
                </div>
                <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                  <div className="text-[11px] text-[#64748B]">Rotation Latency</div>
                  <div className="mt-0.5 font-mono text-sm font-semibold text-[#F1F5F9]">
                    {selectedVm.rotationLatencyUs > 0 ? `${selectedVm.rotationLatencyUs} µs` : "Boot mint"}
                  </div>
                </div>
              </div>
              <div className="flex items-center justify-between pt-1 text-[#94A3B8]">
                <span>Lifecycle Hook</span>
                <span className="font-mono text-[#E2E8F0]">{selectedVm.hook}</span>
              </div>
            </dl>
          </div>

          {/* Live Kernel Confinement Posture */}
          <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
            <div className="mb-3 flex items-center gap-2">
              <Cpu className="h-4 w-4 text-[#3B82F6]" />
              <h2 className="text-sm font-semibold text-[#F1F5F9]">Kernel Confinement Posture</h2>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs">
              <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                <div className="text-[11px] text-[#64748B]">Seccomp Mode</div>
                <div className="mt-0.5 font-mono font-semibold text-emerald-400">
                  Mode {probe.posture.seccomp_mode} ({probe.seccomp.instruction_count} insns)
                </div>
              </div>
              <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                <div className="text-[11px] text-[#64748B]">Landlock LSM</div>
                <div className="mt-0.5 font-mono font-semibold text-emerald-400">
                  ABI v{probe.landlock.abi_version} · Enforced
                </div>
              </div>
              <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                <div className="text-[11px] text-[#64748B]">CapEff / NoNewPrivs</div>
                <div className="mt-0.5 font-mono font-semibold text-[#F1F5F9]">
                  0x0 / NNP={probe.posture.no_new_privs}
                </div>
              </div>
              <div className="rounded border border-[#1E2530] bg-[#151921] p-2.5">
                <div className="text-[11px] text-[#64748B]">Compute & Fork Depth</div>
                <div className="mt-0.5 font-mono font-semibold text-[#F1F5F9]">
                  {selectedVm.vcpu} vCPU · {selectedVm.ramMib} MiB · d={selectedVm.forkDepth}
                </div>
              </div>
            </div>
            <div className="mt-3">
              <div className="text-[11px] font-medium text-[#64748B]">Permitted Landlock Paths (Default-Deny All Others)</div>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {Array.from(new Set(probe.landlock.allowed_paths)).map((p) => (
                  <span key={p} className="rounded border border-[#1E2530] bg-[#090B0E] px-2 py-0.5 font-mono text-[11px] text-[#CBD5E1]">
                    {p}
                  </span>
                ))}
              </div>
            </div>
          </div>
        </div>

        {/* VM Timeline */}
        <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4">
          <h2 className="mb-3 text-sm font-semibold text-[#F1F5F9]">Security & Lifecycle Timeline ({vmEvents.length})</h2>
          {vmEvents.length === 0 ? (
            <p className="text-xs text-[#64748B]">No events logged for this VM yet.</p>
          ) : (
            <div className="divide-y divide-[#1E2530]">
              {vmEvents.map((ev) => (
                <div key={ev.id} className="flex flex-col gap-1 py-2.5 first:pt-0 last:pb-0 sm:flex-row sm:items-center sm:justify-between">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
                      <span className="text-xs font-medium text-[#F1F5F9]">{ev.summary}</span>
                    </div>
                    <p className="mt-0.5 pl-5 font-mono text-[11px] text-[#94A3B8]">{ev.detail}</p>
                  </div>
                  <span className="shrink-0 pl-5 font-mono text-[11px] text-[#64748B] sm:pl-0">
                    {ev.latencyUs} µs · #{ev.seq}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {/* Fleet Header & Filters */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-base font-semibold text-[#F1F5F9] sm:text-lg">Protected Virtax MicroVMs</h1>
          <p className="text-xs text-[#94A3B8]">
            Real lineage from <code className="text-[#CBD5E1]">vise-id-bench</code>: 1 genesis snapshot, 10 CoW forks, and 1 cross-node live move with unique X.509 SVIDs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative flex-1 sm:flex-none">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#64748B]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search VM, tenant, hash..."
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] py-1.5 pl-8 pr-3 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none sm:w-52"
            />
          </div>
          <select
            value={nodeFilter}
            onChange={(e) => setNodeFilter(e.target.value)}
            className="rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-1.5 text-xs text-[#F1F5F9] focus:border-[#3B82F6] focus:outline-none"
          >
            <option value="all">All Nodes (2)</option>
            <option value="worker-kvm-01">worker-kvm-01</option>
            <option value="worker-kvm-02">worker-kvm-02</option>
          </select>
        </div>
      </div>

      {/* Desktop Table */}
      <div className="hidden overflow-hidden rounded-lg border border-[#1E2530] bg-[#0F1217] md:block">
        <table className="w-full border-collapse text-left text-xs">
          <thead>
            <tr className="border-b border-[#1E2530] bg-[#151921] text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
              <th className="px-4 py-2.5">MicroVM</th>
              <th className="px-4 py-2.5">Node / Tenant</th>
              <th className="px-4 py-2.5">Lineage</th>
              <th className="px-4 py-2.5">X.509 Fingerprint</th>
              <th className="px-4 py-2.5">Key Hygiene</th>
              <th className="px-4 py-2.5 text-right">Rotation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1E2530]">
            {filtered.map((vm) => (
              <tr
                key={vm.id}
                onClick={() => onSelectVm(vm.id)}
                className="cursor-pointer transition hover:bg-[#151921]/70"
              >
                <td className="px-4 py-3">
                  <div className="flex items-center gap-2">
                    <Server className="h-3.5 w-3.5 text-[#3B82F6]" />
                    <span className="font-mono font-semibold text-[#F1F5F9]">{vm.id}</span>
                  </div>
                </td>
                <td className="px-4 py-3">
                  <div className="font-mono text-[#CBD5E1]">{vm.node}</div>
                  <div className="text-[11px] text-[#64748B]">{vm.tenant}</div>
                </td>
                <td className="px-4 py-3">
                  <span
                    className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] font-medium ${
                      vm.role === "live-moved"
                        ? "border-amber-500/30 bg-amber-500/10 text-amber-300"
                        : vm.role === "genesis"
                        ? "border-blue-500/30 bg-blue-500/10 text-blue-300"
                        : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                    }`}
                  >
                    {vm.role === "live-moved" ? (
                      <ArrowRightLeft className="h-3 w-3" />
                    ) : (
                      <GitFork className="h-3 w-3" />
                    )}
                    {vm.role === "live-moved" ? "Live Moved" : vm.role === "genesis" ? "Genesis" : "CoW Fork"}
                  </span>
                </td>
                <td className="px-4 py-3 font-mono text-[11px] text-[#94A3B8]">
                  {vm.fingerprint.slice(0, 18)}...
                </td>
                <td className="px-4 py-3">
                  <span className="inline-flex items-center gap-1 text-emerald-400">
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    {vm.parentKeyBytesZeroized > 0 ? `${vm.parentKeyBytesZeroized} B wiped` : "Unique root"}
                  </span>
                </td>
                <td className="px-4 py-3 text-right font-mono text-[#E2E8F0]">
                  {vm.rotationLatencyUs > 0 ? `${vm.rotationLatencyUs} µs` : "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Mobile Cards */}
      <div className="space-y-2.5 md:hidden">
        {filtered.map((vm) => (
          <button
            key={vm.id}
            type="button"
            onClick={() => onSelectVm(vm.id)}
            className="w-full rounded-lg border border-[#1E2530] bg-[#0F1217] p-3.5 text-left transition hover:border-[#334155]"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Server className="h-4 w-4 text-[#3B82F6]" />
                <span className="font-mono text-sm font-semibold text-[#F1F5F9]">{vm.id}</span>
              </div>
              <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-[11px] text-emerald-400">
                {vm.rotationLatencyUs > 0 ? `${vm.rotationLatencyUs} µs` : "Genesis"}
              </span>
            </div>
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-xs text-[#94A3B8]">
              <span className="font-mono">{vm.node}</span>
              <span>·</span>
              <span>{vm.tenant}</span>
              <span>·</span>
              <span className="text-emerald-400">
                {vm.parentKeyBytesZeroized > 0 ? "83 B parent key wiped" : "Genesis root"}
              </span>
            </div>
            <div className="mt-1.5 truncate font-mono text-[11px] text-[#64748B]">
              fp: {vm.fingerprint.slice(0, 26)}...
            </div>
          </button>
        ))}
      </div>
    </div>
  );
};
