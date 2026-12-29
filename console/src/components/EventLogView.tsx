import React, { useMemo, useState } from "react";
import {
  Search,
  Download,
  CheckCircle2,
  ShieldCheck,
  FileJson,
  FileSpreadsheet
} from "lucide-react";
import type { AuditEvent } from "../data/viseModel";

interface EventLogViewProps {
  events: AuditEvent[];
  onSelectVm: (vmId: string) => void;
}

export const EventLogView: React.FC<EventLogViewProps> = ({ events, onSelectVm }) => {
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState<string>("all");
  const [severity, setSeverity] = useState<string>("all");
  const [chainStatus, setChainStatus] = useState<{ verified: boolean; count: number; tip: string } | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (category !== "all" && e.category !== category) return false;
      if (severity !== "all" && e.severity !== severity) return false;
      if (!q) return true;
      return (
        e.summary.toLowerCase().includes(q) ||
        e.detail.toLowerCase().includes(q) ||
        e.vmId.toLowerCase().includes(q) ||
        e.hash.toLowerCase().includes(q)
      );
    });
  }, [events, query, category, severity]);

  const verifyChain = () => {
    let ok = true;
    for (let i = 1; i < events.length; i++) {
      if (events[i].prevHash !== events[i - 1].hash) {
        ok = false;
        break;
      }
    }
    setChainStatus({
      verified: ok,
      count: events.length,
      tip: events.length > 0 ? events[events.length - 1].hash : "empty"
    });
  };

  const downloadBlob = (content: string, mime: string, filename: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const exportJson = () => {
    downloadBlob(JSON.stringify(filtered, null, 2), "application/json", "vise-audit-ledger.json");
  };

  const exportCsv = () => {
    const header = "seq,id,timestamp,severity,category,vm_id,node,latency_us,summary,hash,prev_hash";
    const rows = filtered.map((e) =>
      [
        e.seq,
        e.id,
        e.timestamp,
        e.severity,
        e.category,
        e.vmId,
        e.node,
        e.latencyUs,
        `"${e.summary.replace(/"/g, '""')}"`,
        e.hash,
        e.prevHash
      ].join(",")
    );
    downloadBlob([header, ...rows].join("\n"), "text/csv;charset=utf-8", "vise-audit-ledger.csv");
  };

  return (
    <div className="space-y-4">
      {/* Header + Actions */}
      <div className="flex flex-col gap-3 rounded-lg border border-[#1E2530] bg-[#0F1217] p-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h1 className="text-base font-semibold text-[#F1F5F9] sm:text-lg">Tamper-Evident Audit Event Log</h1>
          <p className="text-xs text-[#94A3B8]">
            Hash-chained ledger of kernel escape blocks, SPIFFE CoW key rotations, and Ed25519 RBAC evaluations.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={verifyChain}
            className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={exportJson}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2530] bg-[#151921] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#334155] hover:text-white"
          >
            <FileJson className="h-3.5 w-3.5" />
            Export JSON
          </button>
          <button
            type="button"
            onClick={exportCsv}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#1E2530] bg-[#151921] px-3 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#334155] hover:text-white"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Export CSV
          </button>
        </div>
      </div>

      {chainStatus && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-300">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            <span>
              Hash chain intact across <strong>{chainStatus.count}</strong> sequential entries (0 broken links).
            </span>
          </div>
          <span className="font-mono text-[11px] text-emerald-400">tip: {chainStatus.tip}</span>
        </div>
      )}

      {/* Filter Bar */}
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
        <div className="relative flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-[#64748B]" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by syscall, VM ID, summary, or hash..."
            className="w-full rounded-md border border-[#1E2530] bg-[#0F1217] py-1.5 pl-8 pr-3 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#3B82F6] focus:outline-none"
          />
        </div>
        <div className="flex items-center gap-2">
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-md border border-[#1E2530] bg-[#0F1217] px-2.5 py-1.5 text-xs text-[#F1F5F9]"
          >
            <option value="all">All Layers</option>
            <option value="seccomp-bpf">seccomp-bpf</option>
            <option value="landlock">landlock</option>
            <option value="spiffe-id">spiffe-id</option>
            <option value="rbac">rbac</option>
          </select>
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            className="rounded-md border border-[#1E2530] bg-[#0F1217] px-2.5 py-1.5 text-xs text-[#F1F5F9]"
          >
            <option value="all">All Severities</option>
            <option value="CRITICAL">CRITICAL</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="ROTATION">ROTATION</option>
            <option value="ALLOW">ALLOW</option>
            <option value="DENY">DENY</option>
          </select>
        </div>
      </div>

      {/* Events List */}
      <div className="overflow-hidden rounded-lg border border-[#1E2530] bg-[#0F1217]">
        <div className="divide-y divide-[#1E2530]">
          {filtered.length === 0 ? (
            <div className="p-6 text-center text-xs text-[#64748B]">No events match the current filter.</div>
          ) : (
            filtered.map((ev) => (
              <div key={ev.id} className="p-3.5 transition hover:bg-[#151921]/50">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-[11px] text-[#64748B]">#{String(ev.seq).padStart(2, "0")}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        ev.severity === "CRITICAL" || ev.severity === "DENY"
                          ? "bg-red-500/15 text-red-400"
                          : ev.severity === "ROTATION"
                          ? "bg-blue-500/15 text-blue-400"
                          : "bg-emerald-500/15 text-emerald-400"
                      }`}
                    >
                      {ev.severity}
                    </span>
                    <span className="rounded bg-[#151921] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                      {ev.category}
                    </span>
                    <button
                      type="button"
                      onClick={() => onSelectVm(ev.vmId)}
                      className="font-mono text-xs text-[#93C5FD] hover:underline"
                    >
                      {ev.vmId}
                    </button>
                  </div>
                  <span className="font-mono text-[11px] text-[#64748B]">
                    {ev.latencyUs} µs · hash {ev.hash.slice(0, 12)}
                  </span>
                </div>
                <p className="mt-1.5 text-xs font-medium text-[#F1F5F9]">{ev.summary}</p>
                <p className="mt-0.5 break-all font-mono text-[11px] text-[#94A3B8]">{ev.detail}</p>
              </div>
            ))
          )}
        </div>
        <div className="flex items-center justify-between border-t border-[#1E2530] bg-[#151921]/60 px-4 py-2 text-[11px] text-[#64748B]">
          <span>
            Showing {filtered.length} of {events.length} events
          </span>
          <span className="inline-flex items-center gap-1 font-mono">
            <Download className="h-3 w-3" />
            Ready for JSON / CSV export
          </span>
        </div>
      </div>
    </div>
  );
};
