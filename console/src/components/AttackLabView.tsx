import React, { useEffect, useRef, useState } from "react";
import {
  Play,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
  RotateCcw,
  Terminal,
  CheckCircle2,
  AlertOctagon,
  SlidersHorizontal
} from "lucide-react";
import {
  ATTACK_VECTORS,
  PROTECTED_VMS,
  type AttackVector,
  type PolicyRule
} from "../data/viseModel";

interface AttackLabViewProps {
  policies: PolicyRule[];
  initialVectorId: number;
  initialVmId: string;
  onEnablePolicy: (ruleId: string) => void;
  onLogTestEvent: (vector: AttackVector, vmId: string, blocked: boolean, mode: "with-vise" | "without-vise") => void;
}

export const AttackLabView: React.FC<AttackLabViewProps> = ({
  policies,
  initialVectorId,
  initialVmId,
  onEnablePolicy,
  onLogTestEvent
}) => {
  const [selectedId, setSelectedId] = useState<number>(initialVectorId);
  const [targetVmId, setTargetVmId] = useState<string>(initialVmId);
  const [mode, setMode] = useState<"with-vise" | "without-vise">("with-vise");
  const [activeStep, setActiveStep] = useState<number>(4);
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [runningAll, setRunningAll] = useState<boolean>(false);
  const [completedIds, setCompletedIds] = useState<number[]>(ATTACK_VECTORS.map((v) => v.id));
  const timerRef = useRef<number[]>([]);
  const inspectorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    setSelectedId(initialVectorId);
  }, [initialVectorId]);

  useEffect(() => {
    setTargetVmId(initialVmId);
  }, [initialVmId]);

  useEffect(() => {
    return () => {
      timerRef.current.forEach((t) => window.clearTimeout(t));
    };
  }, []);

  const clearTimers = () => {
    timerRef.current.forEach((t) => window.clearTimeout(t));
    timerRef.current = [];
  };

  const enabledRuleIds = new Set(policies.filter((p) => p.enabled).map((p) => p.id));
  const selected = ATTACK_VECTORS.find((v) => v.id === selectedId) ?? ATTACK_VECTORS[0];
  const ruleEnabled = enabledRuleIds.has(selected.policyRuleId);
  const isBlocked = mode === "with-vise" && ruleEnabled;

  const runVector = (vector: AttackVector) => {
    clearTimers();
    setSelectedId(vector.id);
    setRunningAll(false);
    setIsRunning(true);
    setActiveStep(0);
    if (window.innerWidth < 1024 && inspectorRef.current) {
      inspectorRef.current.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }

    const blockedNow = mode === "with-vise" && enabledRuleIds.has(vector.policyRuleId);
    const delays = [140, 360, 620, 900];
    delays.forEach((ms, idx) => {
      const id = window.setTimeout(() => {
        setActiveStep(idx + 1);
        if (idx === delays.length - 1) {
          setIsRunning(false);
          setCompletedIds((prev) => (prev.includes(vector.id) ? prev : [...prev, vector.id]));
          onLogTestEvent(vector, targetVmId, blockedNow, mode);
        }
      }, ms);
      timerRef.current.push(id);
    });
  };

  const runAllVectors = () => {
    clearTimers();
    setRunningAll(true);
    setIsRunning(true);
    setCompletedIds([]);

    ATTACK_VECTORS.forEach((v, idx) => {
      const base = idx * 420;
      const t1 = window.setTimeout(() => {
        setSelectedId(v.id);
        setActiveStep(2);
      }, base);
      const t2 = window.setTimeout(() => {
        setActiveStep(4);
        setCompletedIds((prev) => [...prev, v.id]);
        const blockedNow = mode === "with-vise" && enabledRuleIds.has(v.policyRuleId);
        onLogTestEvent(v, targetVmId, blockedNow, mode);
        if (idx === ATTACK_VECTORS.length - 1) {
          setRunningAll(false);
          setIsRunning(false);
        }
      }, base + 260);
      timerRef.current.push(t1, t2);
    });
  };

  return (
    <div className="space-y-4">
      {/* Control Bar */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="min-w-0">
          <h1 className="text-base font-semibold text-[#F1F5F9] sm:text-lg">Interactive Kernel Escape Lab</h1>
          <p className="text-xs text-[#94A3B8]">
            Pick any of the 8 real breakout vectors captured from <code className="text-[#CBD5E1]">vise-escape-suite</code> and watch VISE intercept it step by step.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-1.5 rounded-md border border-[#1E2530] bg-[#151921] px-2.5 py-1.5 text-xs text-[#94A3B8]">
            <span>Target VM:</span>
            <select
              value={targetVmId}
              onChange={(e) => setTargetVmId(e.target.value)}
              className="bg-transparent font-mono text-xs text-[#F1F5F9] focus:outline-none"
            >
              {PROTECTED_VMS.map((vm) => (
                <option key={vm.id} value={vm.id} className="bg-[#0F1217]">
                  {vm.id} ({vm.node})
                </option>
              ))}
            </select>
          </label>

          {/* With VISE vs Without VISE toggle */}
          <div className="inline-flex rounded-md border border-[#1E2530] bg-[#090B0E] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setMode("with-vise")}
              className={`rounded px-2.5 py-1 font-medium transition ${
                mode === "with-vise" ? "bg-[#3B82F6] text-white" : "text-[#94A3B8] hover:text-white"
              }`}
            >
              With VISE
            </button>
            <button
              type="button"
              onClick={() => setMode("without-vise")}
              className={`rounded px-2.5 py-1 font-medium transition ${
                mode === "without-vise" ? "bg-red-600 text-white" : "text-[#94A3B8] hover:text-white"
              }`}
            >
              Without VISE
            </button>
          </div>

          <button
            type="button"
            disabled={isRunning}
            onClick={runAllVectors}
            className="inline-flex items-center gap-1.5 rounded-md bg-[#3B82F6] px-3 py-1.5 text-xs font-medium text-white transition hover:bg-[#2563EB] disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5" />
            {runningAll ? "Running 8 Vectors..." : "Run All 8 Vectors"}
          </button>
        </div>
      </div>

      {/* Main Split: 8 Vector Selector + Live Step-by-Step Inspector */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left: 8 Vectors List */}
        <div className="space-y-1.5 lg:col-span-5">
          {ATTACK_VECTORS.map((v) => {
            const vRuleOn = enabledRuleIds.has(v.policyRuleId);
            const vBlocked = mode === "with-vise" && vRuleOn;
            const isSel = v.id === selected.id;
            const done = completedIds.includes(v.id);
            return (
              <button
                key={v.id}
                type="button"
                onClick={() => runVector(v)}
                className={`flex w-full items-center justify-between gap-3 rounded-lg border p-3 text-left transition ${
                  isSel
                    ? "border-[#3B82F6] bg-[#151921]"
                    : "border-[#1E2530] bg-[#0F1217] hover:border-[#334155]"
                }`}
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs text-[#64748B]">#{String(v.id).padStart(2, "0")}</span>
                    <span className="truncate text-sm font-medium text-[#F1F5F9]">{v.shortName}</span>
                  </div>
                  <p className="mt-0.5 truncate font-mono text-xs text-[#94A3B8]">{v.syscall}</p>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-1">
                  <span
                    className={`inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono text-[11px] font-medium ${
                      vBlocked
                        ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                        : "border-red-500/30 bg-red-500/10 text-red-400"
                    }`}
                  >
                    {vBlocked ? (
                      <>
                        <ShieldCheck className="h-3 w-3" />
                        {v.id === 8 ? "EACCES" : "SIGSYS"}
                      </>
                    ) : (
                      <>
                        <ShieldOff className="h-3 w-3" />
                        BREACH
                      </>
                    )}
                  </span>
                  <span className="font-mono text-[11px] text-[#64748B]">
                    {done ? `${v.jailSetupUs} µs` : "queued"}
                  </span>
                </div>
              </button>
            );
          })}
        </div>

        {/* Right: Step-by-Step Interception Inspector */}
        <div ref={inspectorRef} className="space-y-4 scroll-mt-16 lg:col-span-7">
          <div className="rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 sm:p-5">
            {/* Vector Header */}
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-[#1E2530] pb-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs text-[#64748B]">VECTOR #{String(selected.id).padStart(2, "0")}</span>
                  <span className="rounded bg-[#151921] px-2 py-0.5 text-xs text-[#94A3B8]">{selected.attackClass}</span>
                </div>
                <h2 className="mt-1 text-lg font-semibold text-[#F1F5F9]">{selected.name}</h2>
                <p className="mt-1 font-mono text-xs text-[#93C5FD]">{selected.syscall}</p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => runVector(selected)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2530] bg-[#151921] px-3 py-1.5 text-xs font-medium text-[#E2E8F0] hover:border-[#334155] disabled:opacity-50"
                >
                  <RotateCcw className="h-3.5 w-3.5" />
                  Replay Trace
                </button>
              </div>
            </div>

            {/* Plain-Language Box for Non-Technical Judges */}
            <div className="mt-4 rounded-md border border-[#1E2530] bg-[#151921] p-3.5">
              <div className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">In Plain Language</div>
              <p className="mt-1 text-sm leading-relaxed text-[#E2E8F0]">{selected.plainEnglish}</p>
            </div>

            {/* Policy Disabled Alert if user toggled rule off */}
            {mode === "with-vise" && !ruleEnabled && (
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                <div className="flex items-center gap-2">
                  <SlidersHorizontal className="h-4 w-4 shrink-0 text-amber-400" />
                  <span>
                    Policy rule <code className="font-mono font-semibold">{selected.policyRuleId}</code> is currently disabled in What-If mode. This escape would succeed.
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => onEnablePolicy(selected.policyRuleId)}
                  className="rounded bg-amber-500 px-2.5 py-1 font-medium text-[#090B0E] hover:bg-amber-400"
                >
                  Re-enable Lock
                </button>
              </div>
            )}

            {/* Step-by-Step Kernel Execution Trace */}
            <div className="mt-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold uppercase tracking-wider text-[#94A3B8]">
                  Step-by-Step Kernel Trace · {targetVmId}
                </span>
                <span className="font-mono text-xs text-[#64748B]">
                  setup {selected.jailSetupUs} µs · total {selected.totalUs} us
                </span>
              </div>

              {selected.steps.map((step, idx) => {
                const reached = activeStep >= idx + 1;
                const isFinal = idx === selected.steps.length - 1;
                return (
                  <div
                    key={step.stage}
                    className={`rounded-md border p-3 transition-all ${
                      !reached
                        ? "border-[#1E2530] bg-[#090B0E]/60 opacity-40"
                        : isFinal
                        ? isBlocked
                          ? "border-emerald-500/40 bg-emerald-500/5"
                          : "border-red-500/40 bg-red-500/5"
                        : "border-[#1E2530] bg-[#151921]/70"
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        {isFinal && reached ? (
                          isBlocked ? (
                            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                          ) : (
                            <AlertOctagon className="h-4 w-4 text-red-400" />
                          )
                        ) : (
                          <Terminal className="h-3.5 w-3.5 text-[#3B82F6]" />
                        )}
                        <span className="text-xs font-semibold text-[#F1F5F9]">
                          {isFinal && !isBlocked ? "4. Host Compromise (Unconfined)" : step.stage}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] text-[#64748B]">{step.actor}</span>
                    </div>
                    <p className="mt-1 text-xs text-[#CBD5E1]">
                      {isFinal && !isBlocked ? selected.withoutViseOutcome : step.detail}
                    </p>
                    {step.code && (
                      <div className="mt-2 overflow-x-auto rounded bg-[#090B0E] px-2.5 py-1.5 font-mono text-[11px] text-[#93C5FD]">
                        {isFinal && !isBlocked ? "UNCONFINED: syscall succeeded on host kernel" : step.code}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>

            {/* Side-by-side With vs Without VISE Summary */}
            <div className="mt-4 grid grid-cols-1 gap-3 border-t border-[#1E2530] pt-4 sm:grid-cols-2">
              <div className="rounded-md border border-red-500/25 bg-red-500/5 p-3">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-red-400">
                  <ShieldAlert className="h-3.5 w-3.5" />
                  Without VISE (Stock Unconfined VMM)
                </div>
                <p className="mt-1 text-xs leading-relaxed text-[#CBD5E1]">{selected.withoutViseOutcome}</p>
              </div>
              <div className="rounded-md border border-emerald-500/25 bg-emerald-500/5 p-3">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  With VISE ({selected.mechanism.split(" ")[0]})
                </div>
                <p className="mt-1 text-xs leading-relaxed text-[#CBD5E1]">{selected.withViseOutcome}</p>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
