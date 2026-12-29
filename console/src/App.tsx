import React, { useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard,
  ShieldAlert,
  Server,
  SlidersHorizontal,
  ScrollText,
  BookOpen,
  ExternalLink,
  AlertTriangle
} from "lucide-react";
import {
  ATTACK_VECTORS,
  ENGINE_META,
  INITIAL_POLICY_RULES,
  PROTECTED_VMS,
  buildInitialAuditEvents,
  type AttackVector,
  type AuditEvent,
  type NavSection,
  type PolicyRule,
  type RbacInput,
  type RbacResult
} from "./data/viseModel";
import { OverviewView } from "./components/OverviewView";
import { AttackLabView } from "./components/AttackLabView";
import { VmsView } from "./components/VmsView";
import { PoliciesView } from "./components/PoliciesView";
import { EventLogView } from "./components/EventLogView";
import { HowItWorksView } from "./components/HowItWorksView";

function nextHexHash(prev: string, payload: string): string {
  let h = 0x811c9dc5;
  const s = prev + "|" + payload;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  const part = (h >>> 0).toString(16).padStart(8, "0");
  return (part + prev.slice(0, 24)).slice(0, 32);
}

export default function App() {
  const parseHash = (): { sec: NavSection; vm: string | null } => {
    const h = window.location.hash.replace(/^#/, "");
    if (h.startsWith("vm/")) return { sec: "vms", vm: h.slice(3) };
    if (["overview", "attack-lab", "vms", "policies", "events", "how-it-works"].includes(h)) {
      return { sec: h as NavSection, vm: null };
    }
    return { sec: "overview", vm: null };
  };
  const initialHash = parseHash();
  const [section, setSection] = useState<NavSection>(initialHash.sec);
  const [selectedVmId, setSelectedVmId] = useState<string | null>(initialHash.vm);

  useEffect(() => {
    const onHash = () => {
      const parsed = parseHash();
      setSection(parsed.sec);
      setSelectedVmId(parsed.vm);
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);
  const [attackVectorId, setAttackVectorId] = useState<number>(1);
  const [attackTargetVmId, setAttackTargetVmId] = useState<string>("vm-fork-01");
  const [policies, setPolicies] = useState<PolicyRule[]>(INITIAL_POLICY_RULES);
  const [events, setEvents] = useState<AuditEvent[]>(() => buildInitialAuditEvents());

  const enabledRuleIds = useMemo(
    () => new Set(policies.filter((p) => p.enabled).map((p) => p.id)),
    [policies]
  );
  const blockedCount = useMemo(
    () => ATTACK_VECTORS.filter((v) => enabledRuleIds.has(v.policyRuleId)).length,
    [enabledRuleIds]
  );
  const relaxedCount = policies.filter((p) => !p.enabled).length;

  const appendEvent = (item: Omit<AuditEvent, "seq" | "prevHash" | "hash">) => {
    setEvents((prev) => {
      const last = prev[prev.length - 1];
      const prevHash = last ? last.hash : "00000000000000000000000000000000";
      const seq = prev.length + 1;
      const hash = nextHexHash(prevHash, `${seq}|${item.id}|${item.summary}`);
      return [...prev, { ...item, seq, prevHash, hash }];
    });
  };

  const handleTogglePolicy = (id: string) => {
    setPolicies((prev) => prev.map((p) => (p.id === id ? { ...p, enabled: !p.enabled } : p)));
  };

  const handleEnablePolicy = (id: string) => {
    setPolicies((prev) => prev.map((p) => (p.id === id ? { ...p, enabled: true } : p)));
  };

  const handleResetPolicies = () => {
    setPolicies(INITIAL_POLICY_RULES);
  };

  const handleNavigate = (next: NavSection) => {
    setSection(next);
    if (next !== "vms") setSelectedVmId(null);
    window.history.replaceState(null, "", "#" + next);
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  };

  const handleSelectVm = (vmId: string | null) => {
    setSelectedVmId(vmId);
    setSection("vms");
    window.history.replaceState(null, "", vmId ? "#vm/" + vmId : "#vms");
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  };

  const handleLaunchAttack = (vectorId: number) => {
    setAttackVectorId(vectorId);
    setSection("attack-lab");
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  };

  const handleTestEscapeOnVm = (vmId: string) => {
    setAttackTargetVmId(vmId);
    setSection("attack-lab");
    window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  };

  const handleLogTestEvent = (
    vector: AttackVector,
    vmId: string,
    blocked: boolean,
    mode: "with-vise" | "without-vise"
  ) => {
    appendEvent({
      id: `lab-${Date.now()}-${vector.id}`,
      timestamp: new Date().toISOString(),
      severity: blocked ? "BLOCKED" : "CRITICAL",
      category: vector.id === 8 ? "landlock" : "seccomp-bpf",
      vmId,
      node: vmId === "vm-fork-10" ? "worker-kvm-02" : "worker-kvm-01",
      summary: blocked
        ? `Attack Lab: ${vector.shortName} neutralized (${vector.expected})`
        : `Attack Lab (${mode === "without-vise" ? "Unconfined" : "Policy Relaxed"}): ${vector.shortName} BREACH`,
      detail: blocked
        ? `${vector.syscall} -> ${vector.observed}`
        : `${vector.syscall} -> succeeded without VISE kernel barrier`,
      latencyUs: vector.jailSetupUs
    });
  };

  const handleLogRbacEvent = (req: RbacInput, res: RbacResult) => {
    appendEvent({
      id: `rbac-${Date.now()}`,
      timestamp: new Date().toISOString(),
      severity: res.allowed ? "ALLOW" : "DENY",
      category: "rbac",
      vmId: req.resourceLabel.split("/")[1] || "vm-fork-01",
      node: "worker-kvm-01",
      summary: `RBAC ${res.allowed ? "ALLOW" : "DENY"}: ${req.tenantId} (${req.role}) ${req.method}`,
      detail: res.reason,
      latencyUs: res.evalUs
    });
  };

  const navItems: {
    id: NavSection;
    label: string;
    mobileLabel: string;
    icon: React.ComponentType<{ className?: string }>;
    badge?: string;
    inBottomBar: boolean;
  }[] = [
    { id: "overview", label: "Overview", mobileLabel: "Overview", icon: LayoutDashboard, inBottomBar: true },
    {
      id: "attack-lab",
      label: "Attack Lab",
      mobileLabel: "Attacks",
      icon: ShieldAlert,
      badge: `${blockedCount}/8`,
      inBottomBar: true
    },
    {
      id: "vms",
      label: "Protected VMs",
      mobileLabel: "VMs",
      icon: Server,
      badge: String(PROTECTED_VMS.length),
      inBottomBar: true
    },
    {
      id: "policies",
      label: "Policies",
      mobileLabel: "Policies",
      icon: SlidersHorizontal,
      badge: `${policies.filter((p) => p.enabled).length}/${policies.length}`,
      inBottomBar: true
    },
    {
      id: "events",
      label: "Event Log",
      mobileLabel: "Events",
      icon: ScrollText,
      badge: String(events.length),
      inBottomBar: true
    },
    { id: "how-it-works", label: "How It Works", mobileLabel: "Guide", icon: BookOpen, inBottomBar: false }
  ];

  const activeTitle =
    section === "vms" && selectedVmId
      ? `Protected VMs / ${selectedVmId}`
      : navItems.find((n) => n.id === section)?.label ?? "Overview";

  return (
    <div className="flex min-h-screen bg-[#090B0E] text-[#F1F5F9]">
      {/* Desktop Left Sidebar */}
      <aside className="hidden lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:flex lg:w-60 lg:flex-col lg:border-r lg:border-[#1E2530] lg:bg-[#0D1015]">
        {/* Brand */}
        <div className="flex h-14 items-center gap-2.5 border-b border-[#1E2530] px-4">
          <img
            src="./vise-logo.png"
            alt="VISE"
            className="h-7 w-7 rounded border border-[#1E2530] object-cover"
          />
          <div className="min-w-0">
            <div className="flex items-center gap-1.5">
              <span className="text-sm font-bold tracking-tight text-[#F1F5F9]">VISE</span>
              <span className="rounded bg-[#151921] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                v0.1.25
              </span>
            </div>
            <div className="truncate text-[11px] text-[#64748B]">Virtax Security Console</div>
          </div>
        </div>

        {/* Navigation */}
        <nav className="flex-1 space-y-1 p-3" aria-label="Main navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                className={`flex w-full items-center justify-between rounded-md px-2.5 py-2 text-xs font-medium transition ${
                  active
                    ? "bg-[#151921] text-white ring-1 ring-[#1E2530]"
                    : "text-[#94A3B8] hover:bg-[#151921]/50 hover:text-[#E2E8F0]"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className={`h-4 w-4 ${active ? "text-[#3B82F6]" : "text-[#64748B]"}`} />
                  {item.label}
                </span>
                {item.badge && (
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] ${
                      active ? "bg-[#3B82F6]/20 text-[#93C5FD]" : "bg-[#090B0E] text-[#64748B]"
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Bottom Kernel Status Card */}
        <div className="border-t border-[#1E2530] p-3">
          <div className="rounded-md border border-[#1E2530] bg-[#090B0E] p-2.5 text-[11px]">
            <div className="flex items-center gap-1.5 font-medium text-emerald-400">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              Kernel Verified
            </div>
            <div className="mt-1 font-mono text-[#94A3B8]">
              Linux {ENGINE_META.kernel} · {ENGINE_META.arch}
            </div>
            <div className="mt-0.5 font-mono text-[#64748B]">
              Landlock v{ENGINE_META.landlockAbi} · {ENGINE_META.bpfInstructionCount} BPF insns
            </div>
          </div>
          <div className="mt-2.5 flex items-center justify-between px-1 text-[11px] text-[#64748B]">
            <a
              href="https://github.com/silizabusiness/vise"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-[#CBD5E1]"
            >
              GitHub <ExternalLink className="h-3 w-3" />
            </a>
            <a
              href="https://youtu.be/WeIiTTcHD-g"
              target="_blank"
              rel="noreferrer"
              className="inline-flex items-center gap-1 hover:text-[#CBD5E1]"
            >
              Video <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col lg:pl-60">
        {/* Top Header Bar */}
        <header className="sticky top-0 z-20 flex h-13 items-center justify-between gap-2 border-b border-[#1E2530] bg-[#090B0E]/95 px-3.5 py-2.5 backdrop-blur-sm sm:px-6">
          <div className="flex min-w-0 items-center gap-2.5">
            <img
              src="./vise-logo.png"
              alt="VISE"
              className="h-6 w-6 rounded border border-[#1E2530] object-cover lg:hidden"
            />
            <span className="truncate text-sm font-semibold text-[#F1F5F9]">{activeTitle}</span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {relaxedCount > 0 ? (
              <button
                type="button"
                onClick={() => handleNavigate("policies")}
                className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 font-mono text-[11px] text-amber-300"
              >
                <AlertTriangle className="h-3 w-3" />
                <span>{blockedCount}/8</span>
              </button>
            ) : (
              <span className="inline-flex items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 font-mono text-[11px] text-emerald-400">
                <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                <span>{blockedCount}/8 Blocked</span>
              </span>
            )}
            <button
              type="button"
              onClick={() => handleNavigate("how-it-works")}
              className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-1 text-xs font-medium lg:hidden ${
                section === "how-it-works"
                  ? "border-[#3B82F6] bg-[#3B82F6]/15 text-[#93C5FD]"
                  : "border-[#1E2530] bg-[#151921] text-[#CBD5E1]"
              }`}
            >
              <BookOpen className="h-3.5 w-3.5" />
              <span className="hidden xs:inline">Guide</span>
            </button>
          </div>
        </header>

        {/* Active View */}
        <main className="mx-auto w-full max-w-6xl flex-1 px-3.5 py-4 pb-20 sm:px-6 sm:py-5 lg:pb-8">
          {section === "overview" && (
            <OverviewView
              policies={policies}
              events={events}
              onNavigate={handleNavigate}
              onSelectVm={(id) => handleSelectVm(id)}
              onLaunchAttack={handleLaunchAttack}
            />
          )}
          {section === "attack-lab" && (
            <AttackLabView
              policies={policies}
              initialVectorId={attackVectorId}
              initialVmId={attackTargetVmId}
              onEnablePolicy={handleEnablePolicy}
              onLogTestEvent={handleLogTestEvent}
            />
          )}
          {section === "vms" && (
            <VmsView
              selectedVmId={selectedVmId}
              events={events}
              onSelectVm={handleSelectVm}
              onTestEscapeOnVm={handleTestEscapeOnVm}
            />
          )}
          {section === "policies" && (
            <PoliciesView
              policies={policies}
              onTogglePolicy={handleTogglePolicy}
              onResetPolicies={handleResetPolicies}
              onJumpToAttack={handleLaunchAttack}
              onLogRbacEvent={handleLogRbacEvent}
            />
          )}
          {section === "events" && (
            <EventLogView events={events} onSelectVm={(id) => handleSelectVm(id)} />
          )}
          {section === "how-it-works" && <HowItWorksView />}
        </main>
      </div>

      {/* Mobile Bottom Tab Bar */}
      <nav
        aria-label="Mobile navigation"
        className="fixed inset-x-0 bottom-0 z-30 grid grid-cols-5 border-t border-[#1E2530] bg-[#0D1015]/95 backdrop-blur-sm lg:hidden"
      >
        {navItems
          .filter((i) => i.inBottomBar)
          .map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => handleNavigate(item.id)}
                className={`flex min-h-[52px] flex-col items-center justify-center gap-0.5 px-1 py-1.5 text-[10px] font-medium transition ${
                  active ? "text-[#3B82F6]" : "text-[#64748B] hover:text-[#CBD5E1]"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span className="truncate">{item.mobileLabel}</span>
              </button>
            );
          })}
      </nav>
    </div>
  );
}
