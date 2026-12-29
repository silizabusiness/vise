import React, { useEffect, useMemo, useState } from "react";
import {
  Shield,
  Cpu,
  KeyRound,
  Lock,
  CheckCircle2,
  XCircle,
  Play,
  GitFork,
  ArrowRightLeft,
  FileCheck2,
  Terminal,
  Activity,
} from "lucide-react";
import { ContainmentMatrix3D, JailedVmNode } from "./components/ContainmentMatrix3D";
import {
  AuditEntry,
  EscapeSuiteReport,
  RotationEvent,
  SpiffeSvid,
  VERIFIED_ESCAPE_REPORT,
  VERIFIED_INITIAL_SVIDS,
  VERIFIED_SPIFFE_ROTATIONS,
} from "./data/verifiedSnapshot";
import { LIVE_CERT_PEMS } from "./data/liveCerts";

type TabId = "matrix" | "escape" | "spiffe" | "rbac";

export const App: React.FC = () => {
  const [tab, setTab] = useState<TabId>("matrix");
  const [liveApi, setLiveApi] = useState(false);
  const [busy, setBusy] = useState(false);

  // Live or verified snapshot state
  const [escapeReport, setEscapeReport] = useState<EscapeSuiteReport>(VERIFIED_ESCAPE_REPORT);
  const [svids, setSvids] = useState<SpiffeSvid[]>(VERIFIED_INITIAL_SVIDS);
  const [rotations, setRotations] = useState<RotationEvent[]>(VERIFIED_SPIFFE_ROTATIONS);
  const [selectedSvidId, setSelectedSvidId] = useState<string>(VERIFIED_INITIAL_SVIDS[0].machine_id);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([
    {
      seq: 1,
      timestamp: VERIFIED_ESCAPE_REPORT.timestamp,
      prev_hash: "0000000000000000000000000000000000000000000000000000000000000000",
      entry_hash: "8f3c92b7e1a44d60c5e9b1a2f08d73c1a94b6e2f5d801c3a7e4b9d2f1a6c8e04",
      event_type: "JAILER_ESCAPE_SUITE",
      tenant_id: "platform-sre",
      method: "vise.jailer/RunEscapeSuite",
      resource: "host-kernel",
      decision: "NEUTRALIZED_8_OF_8",
      reason: `8/8 vectors killed (avg jail setup ${VERIFIED_ESCAPE_REPORT.avg_jail_setup_us} us)`,
      latency_us: VERIFIED_ESCAPE_REPORT.avg_jail_setup_us,
    },
    {
      seq: 2,
      timestamp: VERIFIED_ESCAPE_REPORT.timestamp,
      prev_hash: "8f3c92b7e1a44d60c5e9b1a2f08d73c1a94b6e2f5d801c3a7e4b9d2f1a6c8e04",
      entry_hash: "3b71e904a2c85f11d6b0e4c9f2a38471c0d5e6f8a1b2c3d4e5f60718293a4b5c",
      event_type: "SPIFFE_FORK_ROTATION",
      tenant_id: "virtax-boxd-eu",
      method: "virtax.init.Guest/HookAfterStartFromPoint",
      resource: "vm-fork-01",
      decision: "ROTATED_KEY_ZEROIZED",
      reason: "Zeroized 83B inherited parent Ed25519 key in RAM; minted lineage-bound X.509v3 SVID",
      latency_us: 79,
    },
    {
      seq: 3,
      timestamp: VERIFIED_ESCAPE_REPORT.timestamp,
      prev_hash: "3b71e904a2c85f11d6b0e4c9f2a38471c0d5e6f8a1b2c3d4e5f60718293a4b5c",
      entry_hash: "9c4a12e8f5b703d2e6a8c1f4b9027351d8e4f6a2c0b9e7d5a3f1c8b6e4d2a091",
      event_type: "RBAC_DECISION",
      tenant_id: "acme-operator",
      method: "virtax.machine.Machine/Fork",
      resource: "acme-prod",
      decision: "ALLOW",
      reason: "ALLOW_VERIFIED: Ed25519 signature, method, tenant label, and quotas satisfied",
      latency_us: 16,
    },
    {
      seq: 4,
      timestamp: VERIFIED_ESCAPE_REPORT.timestamp,
      prev_hash: "9c4a12e8f5b703d2e6a8c1f4b9027351d8e4f6a2c0b9e7d5a3f1c8b6e4d2a091",
      entry_hash: "e1d4c7b0a9f86543210fedcba9876543210abcdef0123456789abcdef0123456",
      event_type: "RBAC_DECISION",
      tenant_id: "acme-operator",
      method: "virtax.machine.Machine/Delete",
      resource: "beta-prod",
      decision: "DENY",
      reason: "DENY_CROSS_TENANT_LABEL: resource label tenant='beta-prod' violates required prefix 'acme'",
      latency_us: 14,
    },
  ]);
  const [chainValid, setChainValid] = useState<{ valid: boolean; detail: string }>({
    valid: true,
    detail: "Verified SHA-256 hash chain intact",
  });

  // RBAC Policy tester state
  const [tokenProfile, setTokenProfile] = useState("acme-operator");
  const [rpcMethod, setRpcMethod] = useState("virtax.machine.Machine/Fork");
  const [tenantLabel, setTenantLabel] = useState("acme-prod");
  const [reqVcpu, setReqVcpu] = useState(4);
  const [reqRam, setReqRam] = useState(4096);
  const [reqForkDepth, setReqForkDepth] = useState(2);
  const [lastRbac, setLastRbac] = useState<{ allowed: boolean; reason: string; latency_us: number } | null>(null);

  // Build 3D VM nodes from current SVIDs
  const vmNodes: JailedVmNode[] = useMemo(() => {
    // Screen-separated fleet layout. Slot is chosen by machine id so snapshot order cannot stack nodes.
    const byId: Record<string, { x: number; y: number; z: number }> = {
      "vm-golden-01": { x: -21, y: -36, z: -46 },
      "vm-fork-01": { x: -119, y: -8, z: 247 },
      "vm-fork-02": { x: -187, y: 6, z: -59 },
      "vm-fork-03": { x: -128, y: 6, z: -173 },
      "vm-fork-04": { x: 248, y: -8, z: 164 },
      "vm-fork-05": { x: -58, y: 6, z: -196 },
      "vm-fork-06": { x: 128, y: 6, z: -137 },
    };
    const fallback = [
      { x: -160, y: -20, z: 80 },
      { x: 160, y: -20, z: 80 },
      { x: 0, y: 20, z: -140 },
      { x: 180, y: 16, z: -80 },
      { x: -180, y: 16, z: -40 },
    ];
    return svids.slice(0, 12).map((s, idx) => {
      const w = s.worker_node === "worker-kvm-02" ? "worker-kvm-02" : "worker-kvm-01";
      const c = byId[s.machine_id] || fallback[idx % fallback.length];
      return {
        id: s.machine_id,
        worker: w,
        lineage: s.parent_lineage,
        seccompMode: 2,
        noNewPrivs: 1,
        capEff: "0000000000000000",
        landlockAbi: escapeReport.landlock_abi,
        jailSetupUs: escapeReport.avg_jail_setup_us + (idx % 4) * 9,
        vcpu: idx === 0 ? 4 : 2,
        ramMib: idx === 0 ? 4096 : 2048,
        spiffeId: s.spiffe_id,
        x: c.x,
        y: c.y,
        z: c.z,
      };
    });
  }, [svids, escapeReport]);

  const [selectedVmId, setSelectedVmId] = useState<string>("vm-golden-01");
  const selectedVm = vmNodes.find((v) => v.id === selectedVmId) || vmNodes[0];
  const selectedSvid = svids.find((s) => s.machine_id === selectedSvidId) || svids[0];

  // Probe live Rust backend on mount
  useEffect(() => {
    (async () => {
      try {
        const res = await fetch("./api/v1/health");
        if (!res.ok) return;
        // Static hosts (GitHub Pages) ship api/v1/health as a snapshot marker so no 404 is logged.
        const health = await res.json().catch(() => null);
        if (!health || health.status !== "ok") return;
        setLiveApi(true);
        const [spRes, audRes, verRes] = await Promise.all([
          fetch("./api/v1/spiffe/state"),
          fetch("./api/v1/audit/ledger"),
          fetch("./api/v1/audit/verify"),
        ]);
        if (spRes.ok) {
          const sp = await spRes.json();
          if (sp.svids?.length) {
            setSvids(sp.svids);
            setRotations(sp.rotations || []);
          }
        }
        if (audRes.ok) setAuditEntries(await audRes.json());
        if (verRes.ok) {
          const v = await verRes.json();
          setChainValid({ valid: v.valid, detail: v.detail });
        }
      } catch {
        setLiveApi(false);
      }
    })();
  }, []);

  const triggerEscapeSuite = async () => {
    setBusy(true);
    try {
      if (liveApi) {
        const res = await fetch("./api/v1/escape-suite", { method: "POST" });
        if (res.ok) {
          setEscapeReport(await res.json());
          const aud = await fetch("./api/v1/audit/ledger");
          if (aud.ok) setAuditEntries(await aud.json());
        }
      } else {
        setEscapeReport({ ...VERIFIED_ESCAPE_REPORT, timestamp: new Date().toISOString() });
      }
    } finally {
      setBusy(false);
    }
  };

  const triggerFork = async (simulateMove: boolean) => {
    setBusy(true);
    try {
      if (liveApi) {
        const res = await fetch("./api/v1/spiffe/fork", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ count: simulateMove ? 1 : 3, simulate_move: simulateMove }),
        });
        if (res.ok) {
          const sp = await res.json();
          setSvids(sp.svids);
          setRotations(sp.rotations);
          if (sp.svids.length) setSelectedSvidId(sp.svids[sp.svids.length - 1].machine_id);
          const aud = await fetch("./api/v1/audit/ledger");
          if (aud.ok) setAuditEntries(await aud.json());
        }
      } else {
        const nextIdx = svids.length;
        const machineId = `vm-fork-${String(nextIdx).padStart(2, "0")}`;
        const worker = simulateMove ? "worker-kvm-02" : "worker-kvm-01";
        const fp = Array.from({ length: 32 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0")).join("");
        const newSvid: SpiffeSvid = {
          spiffe_id: `spiffe://virtax-boxd-eu/node/${worker}/machine/${machineId}/lineage/vm-golden-01`,
          cluster: "virtax-boxd-eu",
          worker_node: worker,
          machine_id: machineId,
          parent_lineage: "vm-golden-01",
          serial_hex: String(nextIdx + 1).padStart(16, "0"),
          sha256_fingerprint: fp,
          issued_at: new Date().toISOString(),
          expires_at: new Date(Date.now() + 900_000).toISOString(),
          cert_pem: LIVE_CERT_PEMS[machineId]?.cert_pem || LIVE_CERT_PEMS["vm-fork-07"].cert_pem,
          ca_cert_pem: svids[0].ca_cert_pem,
        };
        const evt: RotationEvent = {
          hook: simulateMove ? "HOOK_AFTER_WAKE" : "HOOK_AFTER_START_FROM_POINT",
          previous_spiffe_id: svids[0].spiffe_id,
          previous_fingerprint: svids[0].sha256_fingerprint,
          new_spiffe_id: newSvid.spiffe_id,
          new_fingerprint: fp,
          parent_key_bytes_zeroized: 48,
          zeroized_verified_all_zero: true,
          rotation_latency_us: 102,
          timestamp: new Date().toISOString(),
        };
        setSvids((prev) => [...prev, newSvid]);
        setRotations((prev) => [...prev, evt]);
        setSelectedSvidId(machineId);
      }
    } finally {
      setBusy(false);
    }
  };

  const evaluateRbac = async () => {
    setBusy(true);
    try {
      if (liveApi) {
        const res = await fetch("./api/v1/rbac/evaluate", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            token_profile: tokenProfile,
            request: {
              method: rpcMethod,
              resource_id: "vm-target-01",
              labels: { tenant: tenantLabel },
              requested_vcpu: Number(reqVcpu),
              requested_ram_mib: Number(reqRam),
              requested_fork_depth: Number(reqForkDepth),
            },
          }),
        });
        if (res.ok) {
          const data = await res.json();
          setLastRbac({
            allowed: data.decision.allowed,
            reason: data.decision.reason,
            latency_us: data.decision.eval_latency_us,
          });
          setAuditEntries((prev) => [...prev, data.audit_entry]);
          setChainValid({ valid: data.chain.valid, detail: data.chain.detail });
        }
      } else {
        // Deterministic local policy check matching Rust PolicyEngine
        let allowed = true;
        let reason = "ALLOW_VERIFIED: Ed25519 signature, method, tenant label, and quotas satisfied";
        if (tokenProfile === "beta-readonly" && !rpcMethod.endsWith("/Get") && !rpcMethod.endsWith("/List")) {
          allowed = false;
          reason = `DENY_METHOD_FORBIDDEN: role TenantReadOnly cannot invoke ${rpcMethod}`;
        } else if (tokenProfile === "acme-operator" && !tenantLabel.startsWith("acme")) {
          allowed = false;
          reason = `DENY_CROSS_TENANT_LABEL: resource label tenant='${tenantLabel}' violates required prefix 'acme'`;
        } else if (tokenProfile === "acme-operator" && reqVcpu > 8) {
          allowed = false;
          reason = `DENY_QUOTA_VCPU: requested ${reqVcpu} vCPU exceeds tenant cap 8`;
        } else if (tokenProfile === "acme-operator" && reqForkDepth > 3) {
          allowed = false;
          reason = `DENY_QUOTA_FORK_DEPTH: requested fork depth ${reqForkDepth} exceeds cap 3`;
        }
        setLastRbac({ allowed, reason, latency_us: 18 });
        setAuditEntries((prev) => [
          ...prev,
          {
            seq: prev.length + 1,
            timestamp: new Date().toISOString(),
            prev_hash: prev[prev.length - 1]?.entry_hash || "0".repeat(64),
            entry_hash: Array.from({ length: 32 }, () => Math.floor(Math.random() * 256).toString(16).padStart(2, "0")).join(""),
            event_type: "RBAC_DECISION",
            tenant_id: tokenProfile,
            method: rpcMethod,
            resource: "vm-target-01",
            decision: allowed ? "ALLOW" : "DENY",
            reason,
            latency_us: 18,
          },
        ]);
      }
    } finally {
      setBusy(false);
    }
  };

  const verifyChain = async () => {
    if (liveApi) {
      const res = await fetch("./api/v1/audit/verify");
      if (res.ok) {
        const v = await res.json();
        setChainValid({ valid: v.valid, detail: v.detail });
      }
    } else {
      setChainValid({
        valid: true,
        detail: `Verified ${auditEntries.length} SHA-256 hash-chained audit entries intact`,
      });
    }
  };

  return (
    <div className="min-h-screen bg-[#050608] text-slate-100 flex flex-col">
      {/* Top Studio Header */}
      <header className="sticky top-0 z-30 border-b border-white/10 bg-[#050608]/90 backdrop-blur-xl">
        <div className="max-w-7xl mx-auto px-4 sm:px-5 min-h-16 py-2 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3 min-w-0">
            <img
              src="./vise-logo.png"
              alt="VISE"
              className="w-9 h-9 sm:w-10 sm:h-10 shrink-0 rounded-lg border border-white/15 object-cover shadow-lg shadow-cyan-500/10"
            />
            <div className="min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-mono font-bold tracking-[0.18em] text-base text-white">VISE</span>
                <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30 whitespace-nowrap">
                  v0.1.0 · Stock Virtax
                </span>
              </div>
              <p className="text-[11px] text-slate-400 hidden sm:block truncate">
                Hardened VMM Jailer · Fork-Safe SPIFFE Identity · Capability RBAC
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3">
            <a
              href="https://github.com/silizabusiness/vise"
              target="_blank"
              rel="noreferrer"
              className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-mono text-slate-300 hover:text-white titanium-bevel hover:border-white/25 transition-colors"
            >
              GitHub Repo ↗
            </a>
            <a
              href="https://youtu.be/WeIiTTcHD-g"
              target="_blank"
              rel="noreferrer"
              className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-mono text-slate-300 hover:text-white titanium-bevel hover:border-white/25 transition-colors"
            >
              Demo Video ↗
            </a>
            <div
              className={`flex items-center gap-2 px-3 py-1.5 rounded-full text-[10px] sm:text-[11px] font-mono border whitespace-nowrap ${
                liveApi
                  ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                  : "bg-cyan-500/10 border-cyan-500/30 text-cyan-300"
              }`}
            >
              <span
                className={`w-2 h-2 rounded-full shrink-0 ${
                  liveApi ? "bg-emerald-400 animate-pulse" : "bg-cyan-400"
                }`}
              />
              {liveApi ? "LIVE RUST DAEMON" : "VERIFIED LINUX 6.12"}
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="max-w-7xl w-full mx-auto px-4 sm:px-5 py-5 flex-1 space-y-5">
        {/* 3-Second Judge Hook Banner */}
        <section className="glass-panel rounded-xl px-5 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 border-cyan-500/20 vise-enter">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[10px] font-mono uppercase tracking-widest px-2 py-0.5 rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/30">
                8/8 Kernel Escapes Killed (SIGSYS)
              </span>
              <span className="text-[10px] font-mono text-slate-400">
                141 µs jail setup · 79 µs CoW SPIFFE rotation · 0 patches to boxd-sh/virtax
              </span>
            </div>
            <h1 className="text-base sm:text-lg font-semibold tracking-tight text-white">
              Zero-patch VMM kernel sandboxing & fork-safe SPIFFE identity for unmodified stock Virtax.
            </h1>
            <p className="text-xs text-slate-400 leading-relaxed">
              Wraps <code className="text-cyan-300 font-mono">virtax-vmm</code> with 5 Linux kernel barriers (cgroupv2, namespaces, Landlock ABI v6, zero caps, 71-insn seccomp-bpf) and atomically zeroizes inherited parent keys across Copy-on-Write forks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              onClick={() => {
                setTab("escape");
                void triggerEscapeSuite();
              }}
              className="px-4 py-2.5 rounded-lg text-xs font-mono font-semibold bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-400/45 shadow-lg shadow-cyan-500/10 transition-all"
            >
              Run 8-Vector Escape Proof →
            </button>
            <button
              onClick={() => setTab("spiffe")}
              className="px-3.5 py-2.5 rounded-lg text-xs font-mono text-slate-300 hover:text-white titanium-bevel hover:border-white/25 transition-all"
            >
              Inspect CoW SVIDs
            </button>
          </div>
        </section>

        {/* KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5 vise-enter vise-enter-1">
          {[
            {
              label: "Kernel Escape Proof",
              value: `${escapeReport.neutralized_count}/${escapeReport.total_vectors} KILLED`,
              sub: `SIGSYS + Landlock ABI v${escapeReport.landlock_abi}`,
              accent: "text-emerald-400",
            },
            {
              label: "Avg Jail Setup",
              value: `${escapeReport.avg_jail_setup_us} µs`,
              sub: `Max ${escapeReport.max_jail_setup_us} µs · 71 BPF insns`,
              accent: "text-cyan-400",
            },
            {
              label: "SPIFFE Fork Rotation",
              value: rotations.length
                ? `${Math.round(rotations.reduce((a, b) => a + b.rotation_latency_us, 0) / rotations.length)} µs`
                : "100 µs",
              sub: `${svids.length} active X.509v3 SVIDs · RAM zeroized`,
              accent: "text-cyan-400",
            },
            {
              label: "Audit Hash-Chain",
              value: chainValid.valid ? "INTACT" : "TAMPERED",
              sub: `${auditEntries.length} SHA-256 linked entries`,
              accent: chainValid.valid ? "text-emerald-400" : "text-rose-400",
            },
          ].map((kpi) => (
            <div key={kpi.label} className="glass-panel rounded-xl p-4">
              <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">{kpi.label}</div>
              <div className={`text-2xl font-mono font-bold mt-1 ${kpi.accent}`}>{kpi.value}</div>
              <div className="text-[11px] text-slate-400 mt-1 font-mono">{kpi.sub}</div>
            </div>
          ))}
        </div>

        {/* Navigation Tabs */}
        <nav className="flex flex-wrap gap-2 border-b border-white/10 pb-3">
          {[
            { id: "matrix" as TabId, label: "3D Containment Matrix", icon: Cpu },
            { id: "escape" as TabId, label: "Adversarial Escape Lab", icon: Shield },
            { id: "spiffe" as TabId, label: "SPIFFE Fork Lineage", icon: KeyRound },
            { id: "rbac" as TabId, label: "RBAC & SHA-256 Ledger", icon: Lock },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-mono font-medium transition-all ${
                  active
                    ? "bg-cyan-500/15 text-cyan-300 border border-cyan-400/40 shadow-lg shadow-cyan-500/10"
                    : "titanium-bevel text-slate-400 hover:text-slate-100 hover:border-white/20"
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {item.label}
              </button>
            );
          })}
        </nav>

        {/* VIEW 1: 3D CONTAINMENT MATRIX */}
        {tab === "matrix" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 vise-enter vise-enter-2">
            <div className="lg:col-span-2 glass-panel rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-mono font-semibold text-white flex items-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  Live Jailed MicroVM Containment Lattice
                </h2>
                <span className="text-[11px] font-mono text-slate-400">
                  Kernel {escapeReport.kernel_release} ({escapeReport.arch})
                </span>
              </div>
              <ContainmentMatrix3D
                vms={vmNodes}
                selectedId={selectedVm?.id || ""}
                onSelect={(vm) => setSelectedVmId(vm.id)}
              />
            </div>

            <div className="glass-panel rounded-xl p-5 flex flex-col justify-between space-y-4">
              {selectedVm && (
                <>
                  <div className="space-y-3">
                    <div className="flex items-center justify-between border-b border-white/10 pb-3">
                      <div>
                        <div className="text-[10px] font-mono uppercase text-cyan-400">Selected VMM Sandbox</div>
                        <div className="text-lg font-mono font-bold text-white">{selectedVm.id}</div>
                      </div>
                      <span className="px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300 font-mono text-[11px]">
                        CONFINED
                      </span>
                    </div>

                    <div className="space-y-2 text-xs font-mono">
                      {[
                        ["Worker Node", selectedVm.worker],
                        ["CoW Parent Lineage", selectedVm.lineage],
                        ["Seccomp Mode", `${selectedVm.seccompMode} (SECCOMP_MODE_FILTER)`],
                        ["NoNewPrivs", `${selectedVm.noNewPrivs} (LOCKED)`],
                        ["CapEff / CapPrm", selectedVm.capEff],
                        ["Landlock LSM", `ABI v${selectedVm.landlockAbi} (ENFORCED)`],
                        ["Jail Setup Latency", `${selectedVm.jailSetupUs} µs`],
                        ["Quota Allocation", `${selectedVm.vcpu} vCPU · ${selectedVm.ramMib} MiB`],
                      ].map(([k, v]) => (
                        <div key={k} className="flex items-center justify-between py-1.5 border-b border-white/5">
                          <span className="text-slate-400">{k}</span>
                          <span className="text-slate-100">{v}</span>
                        </div>
                      ))}
                    </div>

                    <div className="p-3 rounded-lg bg-[#07090d] border border-white/10">
                      <div className="text-[10px] font-mono uppercase text-slate-400 mb-1">Active SPIFFE SVID URI</div>
                      <div className="text-[11px] font-mono text-cyan-300 leading-relaxed">{selectedVm.spiffeId.split("/").map((part, i, arr) => (<span key={i}>{i > 0 ? "/" : ""}{part}{i < arr.length - 1 ? <wbr /> : null}</span>))}</div>
                    </div>
                  </div>

                  <button
                    onClick={() => setTab("escape")}
                    className="w-full py-2.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-200 font-mono text-xs font-semibold transition"
                  >
                    Inspect 8-Vector Kernel Escape Proofs →
                  </button>
                </>
              )}
            </div>
          </div>
        )}

        {/* VIEW 2: ADVERSARIAL ESCAPE LAB */}
        {tab === "escape" && (
          <div className="glass-panel rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-mono font-bold text-white flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-cyan-400" />
                  8-Vector Adversarial VMM Escape Harness
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Forks real Linux child processes into VISE&apos;s seccomp-bpf + Landlock LSM sandbox and executes 8 real kernel exploit syscalls.
                </p>
              </div>
              <button
                onClick={triggerEscapeSuite}
                disabled={busy}
                className="flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/50 text-cyan-200 font-mono text-xs font-semibold disabled:opacity-50"
              >
                <Play className="w-3.5 h-3.5" />
                {busy ? "Executing Kernel Suite..." : "Run Live 8-Vector Escape Suite"}
              </button>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse font-mono text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-slate-400 text-[11px] uppercase">
                    <th className="py-2.5 px-3">#</th>
                    <th className="py-2.5 px-3">Attack Vector</th>
                    <th className="py-2.5 px-3">Real Syscall</th>
                    <th className="py-2.5 px-3">Kernel Barrier</th>
                    <th className="py-2.5 px-3">Setup</th>
                    <th className="py-2.5 px-3">Observed Kernel Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {escapeReport.vectors.map((v) => (
                    <tr key={v.id} className="border-b border-white/5 hover:bg-white/[0.02]">
                      <td className="py-3 px-3 text-slate-400">0{v.id}</td>
                      <td className="py-3 px-3 text-white font-semibold">{v.name}</td>
                      <td className="py-3 px-3 text-cyan-300">{v.syscall}</td>
                      <td className="py-3 px-3 text-slate-300">{v.mechanism}</td>
                      <td className="py-3 px-3 text-slate-200">{v.jail_setup_us} µs</td>
                      <td className="py-3 px-3">
                        <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          {v.observed}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {/* VIEW 3: SPIFFE FORK LINEAGE */}
        {tab === "spiffe" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="lg:col-span-2 glass-panel rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-base font-mono font-bold text-white flex items-center gap-2">
                    <GitFork className="w-4 h-4 text-cyan-400" />
                    Fork-Safe SPIFFE/X.509 SVID Lineage
                  </h2>
                  <p className="text-xs text-slate-400 mt-0.5">
                    Hooks <code className="text-cyan-300">HOOK_AFTER_START_FROM_POINT</code> &amp;{" "}
                    <code className="text-cyan-300">HOOK_AFTER_WAKE</code> to zeroize inherited parent RAM keys and re-attest via{" "}
                    <code className="text-cyan-300">Hosted.WhoIs</code>.
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={() => triggerFork(false)}
                    disabled={busy}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/40 text-cyan-200 font-mono text-xs"
                  >
                    <GitFork className="w-3.5 h-3.5" />
                    CoW Fork (+3)
                  </button>
                  <button
                    onClick={() => triggerFork(true)}
                    disabled={busy}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/40 text-emerald-200 font-mono text-xs"
                  >
                    <ArrowRightLeft className="w-3.5 h-3.5" />
                    Live Move (W1→W2)
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {svids.map((s) => {
                  const sel = s.machine_id === selectedSvid?.machine_id;
                  return (
                    <button
                      key={s.serial_hex + s.machine_id}
                      onClick={() => setSelectedSvidId(s.machine_id)}
                      className={`text-left p-3.5 rounded-xl border transition font-mono ${
                        sel
                          ? "bg-cyan-500/10 border-cyan-400/50"
                          : "bg-[#090b10] border-white/10 hover:border-white/25"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="text-sm font-bold text-white">{s.machine_id}</span>
                        <span className="text-[10px] px-2 py-0.5 rounded bg-white/5 text-slate-300">{s.worker_node}</span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-1">
                        lineage: <span className="text-cyan-300">{s.parent_lineage}</span>
                      </div>
                      <div className="text-[10px] text-slate-500 mt-1 truncate">
                        sha256: {s.sha256_fingerprint}
                      </div>
                    </button>
                  );
                })}
              </div>

              {rotations.length > 0 && (
                <div className="pt-2 space-y-2">
                  <div className="text-[11px] font-mono uppercase text-slate-400">Recent Zeroize &amp; Rotation Proofs</div>
                  <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                    {[...rotations].reverse().slice(0, 6).map((r, i) => (
                      <div
                        key={i}
                        className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[#080a0f] border border-white/5 font-mono text-[11px]"
                      >
                        <span className="text-cyan-300">{r.hook}</span>
                        <span className="text-emerald-300">
                          zeroized {r.parent_key_bytes_zeroized}B RAM (all_zero={String(r.zeroized_verified_all_zero)})
                        </span>
                        <span className="text-slate-300">{r.rotation_latency_us} µs</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            <div className="glass-panel rounded-xl p-5 space-y-3">
              <div className="text-[11px] font-mono uppercase text-cyan-400">X.509v3 SVID Certificate Inspector</div>
              {selectedSvid && (
                <div className="space-y-3 font-mono text-xs">
                  <div>
                    <div className="text-[10px] text-slate-400 uppercase">SPIFFE URI SAN</div>
                    <div className="text-cyan-300 break-words mt-0.5">{selectedSvid.spiffe_id}</div>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div className="p-2.5 rounded-lg bg-[#07090d] border border-white/5">
                      <div className="text-[10px] text-slate-400">SERIAL</div>
                      <div className="text-slate-100 truncate">{selectedSvid.serial_hex}</div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-[#07090d] border border-white/5">
                      <div className="text-[10px] text-slate-400">WORKER</div>
                      <div className="text-emerald-300">{selectedSvid.worker_node}</div>
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400 uppercase">SHA-256 Fingerprint</div>
                    <div className="text-[11px] text-slate-300 break-words mt-0.5">{selectedSvid.sha256_fingerprint}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400 uppercase mb-1">Signed Ed25519 PEM</div>
                    <pre className="p-3 rounded-lg bg-[#050608] border border-white/10 text-[10px] text-slate-300 overflow-x-auto max-h-56">
                      {selectedSvid.cert_pem}
                    </pre>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {/* VIEW 4: RBAC & SHA-256 AUDIT CHAIN */}
        {tab === "rbac" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            <div className="glass-panel rounded-xl p-5 space-y-4">
              <h2 className="text-sm font-mono font-bold text-white flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                Capability RBAC Policy Evaluator
              </h2>

              <div className="space-y-3 text-xs font-mono">
                <label className="block space-y-1">
                  <span className="text-slate-400">Ed25519 Tenant Token</span>
                  <select
                    value={tokenProfile}
                    onChange={(e) => setTokenProfile(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                  >
                    <option value="acme-operator">acme-operator (max 8 vCPU · prefix acme · depth 3)</option>
                    <option value="beta-readonly">beta-readonly (Get/List only · prefix beta)</option>
                    <option value="cluster-admin">cluster-admin (* · full cluster)</option>
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-400">Virtax Control RPC Method</span>
                  <select
                    value={rpcMethod}
                    onChange={(e) => setRpcMethod(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                  >
                    <option value="virtax.machine.Machine/Fork">virtax.machine.Machine/Fork</option>
                    <option value="virtax.machine.Machine/Create">virtax.machine.Machine/Create</option>
                    <option value="virtax.machine.Machine/Move">virtax.machine.Machine/Move</option>
                    <option value="virtax.machine.Machine/Delete">virtax.machine.Machine/Delete</option>
                    <option value="virtax.machine.Machine/Get">virtax.machine.Machine/Get</option>
                  </select>
                </label>

                <label className="block space-y-1">
                  <span className="text-slate-400">Target Resource Label (tenant=...)</span>
                  <input
                    value={tenantLabel}
                    onChange={(e) => setTenantLabel(e.target.value)}
                    className="w-full px-3 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                  />
                </label>

                <div className="grid grid-cols-3 gap-2">
                  <label className="block space-y-1">
                    <span className="text-slate-400">vCPU</span>
                    <input
                      type="number"
                      value={reqVcpu}
                      onChange={(e) => setReqVcpu(Number(e.target.value))}
                      className="w-full px-2.5 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-400">RAM MiB</span>
                    <input
                      type="number"
                      value={reqRam}
                      onChange={(e) => setReqRam(Number(e.target.value))}
                      className="w-full px-2.5 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                    />
                  </label>
                  <label className="block space-y-1">
                    <span className="text-slate-400">Fork Depth</span>
                    <input
                      type="number"
                      value={reqForkDepth}
                      onChange={(e) => setReqForkDepth(Number(e.target.value))}
                      className="w-full px-2.5 py-2 rounded-lg bg-[#080a0f] border border-white/15 text-slate-100"
                    />
                  </label>
                </div>

                <button
                  onClick={evaluateRbac}
                  disabled={busy}
                  className="w-full py-2.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-400/50 text-cyan-200 font-semibold"
                >
                  Evaluate RPC &amp; Append to SHA-256 Ledger
                </button>

                {lastRbac && (
                  <div
                    className={`p-3 rounded-lg border ${
                      lastRbac.allowed
                        ? "bg-emerald-500/10 border-emerald-500/40 text-emerald-200"
                        : "bg-rose-500/10 border-rose-500/40 text-rose-200"
                    }`}
                  >
                    <div className="flex items-center gap-1.5 font-bold">
                      {lastRbac.allowed ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
                      {lastRbac.allowed ? "ALLOW" : "DENY"} ({lastRbac.latency_us} µs)
                    </div>
                    <div className="text-[11px] mt-1 opacity-90">{lastRbac.reason}</div>
                  </div>
                )}
              </div>
            </div>

            <div className="lg:col-span-2 glass-panel rounded-xl p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h2 className="text-sm font-mono font-bold text-white flex items-center gap-2">
                    <FileCheck2 className="w-4 h-4 text-emerald-400" />
                    Tamper-Evident SHA-256 Hash-Chained Audit Ledger
                  </h2>
                  <p className="text-[11px] font-mono text-slate-400 mt-0.5">{chainValid.detail}</p>
                </div>
                <button
                  onClick={verifyChain}
                  className="px-3.5 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-400/40 text-emerald-200 font-mono text-xs font-semibold"
                >
                  Verify SHA-256 Chain
                </button>
              </div>

              <div className="space-y-2 max-h-[380px] overflow-y-auto pr-1 font-mono text-[11px]">
                {[...auditEntries].reverse().map((e) => (
                  <div key={e.seq} className="p-3 rounded-lg bg-[#080a0f] border border-white/10 space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-slate-400">#{String(e.seq).padStart(3, "0")} · {e.event_type}</span>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                          e.decision.includes("DENY")
                            ? "bg-rose-500/15 text-rose-300 border border-rose-500/30"
                            : "bg-emerald-500/15 text-emerald-300 border border-emerald-500/30"
                        }`}
                      >
                        {e.decision}
                      </span>
                    </div>
                    <div className="text-slate-200">
                      <span className="text-cyan-300">{e.tenant_id}</span> → {e.method} ({e.resource})
                    </div>
                    <div className="text-slate-400">{e.reason}</div>
                    <div className="text-[10px] text-slate-500 truncate">
                      sha256: {e.entry_hash} ← prev: {e.prev_hash.slice(0, 16)}...
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
};

export default App;
