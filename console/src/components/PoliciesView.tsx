import React, { useState } from "react";
import {
  ShieldCheck,
  AlertTriangle,
  RotateCcw,
  Lock,
  CheckCircle2,
  XCircle,
  SlidersHorizontal
} from "lucide-react";
import {
  ATTACK_VECTORS,
  evaluateRbacPolicy,
  type PolicyRule,
  type RbacInput,
  type RbacResult
} from "../data/viseModel";

interface PoliciesViewProps {
  policies: PolicyRule[];
  onTogglePolicy: (id: string) => void;
  onResetPolicies: () => void;
  onJumpToAttack: (vectorId: number) => void;
  onLogRbacEvent: (req: RbacInput, res: RbacResult) => void;
}

export const PoliciesView: React.FC<PoliciesViewProps> = ({
  policies,
  onTogglePolicy,
  onResetPolicies,
  onJumpToAttack,
  onLogRbacEvent
}) => {
  const [rbacReq, setRbacReq] = useState<RbacInput>({
    tenantId: "tenant-alpha",
    role: "tenant_operator",
    method: "machine.fork",
    resourceLabel: "tenant-beta/vm-fork-09",
    vcpu: 4,
    ramMib: 2048,
    forkDepth: 2
  });
  const [rbacRes, setRbacRes] = useState<RbacResult>(() =>
    evaluateRbacPolicy({
      tenantId: "tenant-alpha",
      role: "tenant_operator",
      method: "machine.fork",
      resourceLabel: "tenant-beta/vm-fork-09",
      vcpu: 4,
      ramMib: 2048,
      forkDepth: 2
    })
  );

  const enabledIds = new Set(policies.filter((p) => p.enabled).map((p) => p.id));
  const blockedVectors = ATTACK_VECTORS.filter((v) => enabledIds.has(v.policyRuleId)).length;
  const relaxedCount = policies.filter((p) => !p.enabled).length;

  const handleRbacTest = (e: React.FormEvent) => {
    e.preventDefault();
    const res = evaluateRbacPolicy(rbacReq);
    setRbacRes(res);
    onLogRbacEvent(rbacReq, res);
  };

  return (
    <div className="space-y-5">
      {/* Header + What-If Enforcement Banner */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h1 className="text-base font-semibold text-[#F1F5F9] sm:text-lg">Kernel Confinement & RBAC Policies</h1>
          <p className="text-xs text-[#94A3B8]">
            Toggle any kernel rule in What-If mode to see exactly which breakout vectors in the Attack Lab become exposed.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <span
            className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-xs font-medium ${
              blockedVectors === 8
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                : "border-amber-500/30 bg-amber-500/10 text-amber-300"
            }`}
          >
            {blockedVectors === 8 ? <ShieldCheck className="h-3.5 w-3.5" /> : <AlertTriangle className="h-3.5 w-3.5" />}
            {blockedVectors}/8 Escape Vectors Blocked
          </span>
          {relaxedCount > 0 && (
            <button
              type="button"
              onClick={onResetPolicies}
              className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-3 py-1 text-xs font-medium text-white hover:bg-[#2563EB]"
            >
              <RotateCcw className="h-3.5 w-3.5" />
              Reset Hardened Defaults
            </button>
          )}
        </div>
      </div>

      {/* Kernel Policy Rules Grid */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
        {policies.map((rule) => (
          <div
            key={rule.id}
            className={`flex flex-col justify-between gap-3 rounded-lg border p-4 transition ${
              rule.enabled
                ? "border-[#1E2530] bg-[#0F1217]"
                : "border-amber-500/40 bg-amber-500/5"
            }`}
          >
            <div className="space-y-1.5">
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="rounded bg-[#151921] px-1.5 py-0.5 font-mono text-[10px] uppercase text-[#94A3B8]">
                      {rule.layer}
                    </span>
                    <span className="font-mono text-[11px] text-[#64748B]">{rule.enforcement}</span>
                  </div>
                  <h2 className="mt-1 text-sm font-semibold text-[#F1F5F9]">{rule.name}</h2>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={rule.enabled}
                  aria-label={`Toggle ${rule.name}`}
                  onClick={() => onTogglePolicy(rule.id)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition ${
                    rule.enabled ? "bg-emerald-500" : "bg-[#334155]"
                  }`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition ${
                      rule.enabled ? "translate-x-4.5" : "translate-x-1"
                    }`}
                    style={{ transform: rule.enabled ? "translateX(18px)" : "translateX(3px)" }}
                  />
                </button>
              </div>
              <p className="text-xs leading-relaxed text-[#CBD5E1]">{rule.summary}</p>
              <p className="rounded bg-[#090B0E] px-2.5 py-1.5 font-mono text-[11px] text-[#94A3B8]">
                {rule.technicalDetail}
              </p>
            </div>

            {rule.protectsVectorIds.length > 0 && (
              <div className="flex items-center justify-between border-t border-[#1E2530] pt-2.5 text-xs">
                <span className={rule.enabled ? "text-emerald-400" : "text-amber-300"}>
                  {rule.enabled
                    ? `Defends Vector #${String(rule.protectsVectorIds[0]).padStart(2, "0")}`
                    : `WARNING: Vector #${String(rule.protectsVectorIds[0]).padStart(2, "0")} exposed`}
                </span>
                <button
                  type="button"
                  onClick={() => onJumpToAttack(rule.protectsVectorIds[0])}
                  className="font-medium text-[#60A5FA] hover:text-[#93C5FD]"
                >
                  Test in Attack Lab →
                </button>
              </div>
            )}
          </div>
        ))}
      </div>

      {/* Interactive Ed25519 RBAC Capability Policy Evaluator */}
      <section className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
        <div className="mb-4 flex items-center gap-2">
          <Lock className="h-4 w-4 text-[#3B82F6]" />
          <div>
            <h2 className="text-sm font-semibold text-[#F1F5F9]">Ed25519 Multi-Tenant RBAC & Quota Evaluator</h2>
            <p className="text-xs text-[#64748B]">
              Mirrors <code className="text-[#94A3B8]">crates/vise-rbac/src/policy.rs</code> — test cross-tenant isolation, role methods, and compute/fork quotas live.
            </p>
          </div>
        </div>

        <form onSubmit={handleRbacTest} className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Caller Tenant</span>
            <select
              value={rbacReq.tenantId}
              onChange={(e) => setRbacReq({ ...rbacReq, tenantId: e.target.value })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            >
              <option value="tenant-alpha">tenant-alpha</option>
              <option value="tenant-beta">tenant-beta</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Ed25519 Token Role</span>
            <select
              value={rbacReq.role}
              onChange={(e) => setRbacReq({ ...rbacReq, role: e.target.value as RbacInput["role"] })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            >
              <option value="tenant_operator">tenant_operator (8 vCPU / 8 GiB / d=4)</option>
              <option value="ci_runner">ci_runner (4 vCPU / 4 GiB / d=2)</option>
              <option value="tenant_read_only">tenant_read_only (inspect only)</option>
              <option value="cluster_admin">cluster_admin (32 vCPU / 64 GiB)</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Virtax RPC Method</span>
            <select
              value={rbacReq.method}
              onChange={(e) => setRbacReq({ ...rbacReq, method: e.target.value as RbacInput["method"] })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            >
              <option value="machine.fork">machine.fork</option>
              <option value="machine.create">machine.create</option>
              <option value="machine.delete">machine.delete</option>
              <option value="machine.inspect">machine.inspect</option>
            </select>
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Target Resource Label</span>
            <input
              type="text"
              value={rbacReq.resourceLabel}
              onChange={(e) => setRbacReq({ ...rbacReq, resourceLabel: e.target.value })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Requested vCPU</span>
            <input
              type="number"
              min={1}
              max={64}
              value={rbacReq.vcpu}
              onChange={(e) => setRbacReq({ ...rbacReq, vcpu: Number(e.target.value) })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Requested RAM (MiB)</span>
            <input
              type="number"
              min={256}
              step={512}
              max={131072}
              value={rbacReq.ramMib}
              onChange={(e) => setRbacReq({ ...rbacReq, ramMib: Number(e.target.value) })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            />
          </label>

          <label className="space-y-1 text-xs">
            <span className="text-[#94A3B8]">Fork Depth</span>
            <input
              type="number"
              min={0}
              max={32}
              value={rbacReq.forkDepth}
              onChange={(e) => setRbacReq({ ...rbacReq, forkDepth: Number(e.target.value) })}
              className="w-full rounded-md border border-[#1E2530] bg-[#090B0E] px-2.5 py-2 font-mono text-xs text-[#F1F5F9]"
            />
          </label>

          <div className="flex items-end">
            <button
              type="submit"
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-md bg-[#3B82F6] px-3 py-2 text-xs font-medium text-white hover:bg-[#2563EB]"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              Evaluate & Log Decision
            </button>
          </div>
        </form>

        <div
          className={`mt-4 flex items-start gap-2.5 rounded-md border p-3 text-xs ${
            rbacRes.allowed
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
              : "border-red-500/30 bg-red-500/10 text-red-200"
          }`}
        >
          {rbacRes.allowed ? (
            <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
          ) : (
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
          )}
          <div className="min-w-0">
            <div className="font-mono font-semibold">
              {rbacRes.allowed ? "DECISION: ALLOW" : "DECISION: DENY"} · {rbacRes.evalUs} us
            </div>
            <p className="mt-0.5 text-[#E2E8F0]">{rbacRes.reason}</p>
          </div>
        </div>
      </section>
    </div>
  );
};
