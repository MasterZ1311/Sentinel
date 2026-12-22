import { useState } from "react";
import {
  ArrowDownUp,
  Check,
  Copy,
  Download,
  Link2,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type { LedgerVerifyResult, PoEMLedgerEntry, RuntimeCapabilities } from "../types";
import { formatUtcTime, getVerdictMeta, shortHash, triggerTextDownload } from "../utils";

interface PoemLedgerPanelProps {
  entries: PoEMLedgerEntry[];
  verifyResult: LedgerVerifyResult;
  capabilities?: RuntimeCapabilities;
  selectedIncidentId: string | null;
  onExportChain?: () => void;
}

export function PoemLedgerPanel({
  entries,
  verifyResult,
  capabilities,
  selectedIncidentId,
  onExportChain,
}: PoemLedgerPanelProps) {
  const [filterSelected, setFilterSelected] = useState(false);
  const [chronologicalAsc, setChronologicalAsc] = useState(true);
  const [searchQuery, setSearchQuery] = useState("");
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const byIncident =
    filterSelected && selectedIncidentId
      ? entries.filter((e) => e.incident_id === selectedIncidentId)
      : entries;

  const q = searchQuery.trim().toLowerCase();
  const filtered = q
    ? byIncident.filter(
        (e) =>
          e.incident_id.toLowerCase().includes(q) ||
          e.event_type.toLowerCase().includes(q) ||
          e.verdict_status.toLowerCase().includes(q) ||
          e.entry_hmac.toLowerCase().includes(q)
      )
    : byIncident;

  const ordered = [...filtered].sort((a, b) =>
    chronologicalAsc ? a.seq - b.seq : b.seq - a.seq
  );

  const copyHash = (key: string, value: string) => {
    navigator.clipboard?.writeText(value).catch(() => undefined);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((cur) => (cur === key ? null : cur)), 1500);
  };

  return (
    <section className="panel-surface flex h-full flex-col p-4">
      <div className="mb-3 flex flex-col gap-2.5 xl:flex-row xl:items-start xl:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Link2 className="h-4 w-4 text-[#FF9900]" aria-hidden="true" />
            <h2 className="text-sm font-semibold text-white">Audit Log</h2>
            <span
              className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold ${
                verifyResult.chain_valid
                  ? "border border-emerald-500/35 bg-emerald-500/10 text-emerald-300"
                  : "border border-red-500/50 bg-red-500/15 text-red-300"
              }`}
            >
              {verifyResult.chain_valid ? (
                <ShieldCheck className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              ) : (
                <ShieldAlert className="h-3 w-3 text-red-400" aria-hidden="true" />
              )}
              {verifyResult.chain_valid ? "Chain Verified" : "Tamper Alert"}
            </span>
            {capabilities && (
              <span className="rounded border border-[#2A3441] bg-[#0F1B2A] px-2 py-0.5 font-mono text-[10px] text-[#94A3B8]">
                {capabilities.worm_checkpoint_active
                  ? `External WORM: ${capabilities.worm_checkpoint_mode}`
                  : "Storage: Local SQLite WAL HMAC"}
              </span>
            )}
          </div>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            {capabilities?.worm_checkpoint_active
              ? "Tamper-evident HMAC-SHA256 SQLite WAL chain paired with external WORM/KMS checkpoints."
              : "Tamper-evident SQLite WAL HMAC-SHA256 chain (local persistence; external WORM/KMS unconfigured)."}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {entries.length > 0 && (
            <div className="inline-flex min-h-[34px] items-center gap-1.5 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-2.5 text-xs">
              <Search className="h-3.5 w-3.5 text-[#94A3B8]" aria-hidden="true" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label="Filter audit log entries"
                placeholder="Filter ledger..."
                className="w-28 sm:w-36 min-w-0 bg-transparent text-xs text-white placeholder:text-[#94A3B8] focus:outline-none"
              />
            </div>
          )}

          {selectedIncidentId && (
            <button
              type="button"
              aria-pressed={filterSelected}
              onClick={() => setFilterSelected((prev) => !prev)}
              className={`btn-press min-h-[34px] rounded-md border px-2.5 py-1 text-xs font-medium ${
                filterSelected
                  ? "border-[#539FE5]/50 bg-[#539FE5]/15 text-[#7AB8F5]"
                  : "border-[#2A3441] bg-[#0F1B2A] text-slate-300 hover:border-[#414D5C]"
              }`}
            >
              {filterSelected ? "Selected Incident Only" : "All Incidents"}
            </button>
          )}

          <button
            type="button"
            aria-pressed={!chronologicalAsc}
            onClick={() => setChronologicalAsc((prev) => !prev)}
            className="btn-press inline-flex min-h-[34px] items-center gap-1 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-1 text-xs font-medium text-slate-300 hover:border-[#414D5C]"
          >
            <ArrowDownUp className="h-3 w-3" aria-hidden="true" />
            <span>{chronologicalAsc ? "Oldest First" : "Newest First"}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              if (onExportChain) {
                onExportChain();
              } else {
                triggerTextDownload(
                  "sentinel-poem-ledger.json",
                  JSON.stringify({ ledger_verify: verifyResult, entries: ordered }, null, 2),
                  "application/json;charset=utf-8"
                );
              }
            }}
            title="Download tamper-evident PoEM audit log & verification proof as JSON"
            className="btn-press inline-flex min-h-[34px] items-center gap-1 rounded-md border border-[#2A3441] bg-[#0F1B2A] px-2.5 py-1 text-xs font-medium text-[#7AB8F5] hover:border-[#539FE5]/50"
          >
            <Download className="h-3 w-3" aria-hidden="true" />
            <span>Export Chain</span>
          </button>
        </div>
      </div>

      {!verifyResult.chain_valid && verifyResult.errors.length > 0 && (
        <div className="mb-3 rounded-md border border-red-500/50 bg-red-500/15 px-3 py-2 font-mono text-xs text-red-200">
          Chain Verification Errors: {verifyResult.errors.join(", ")}
        </div>
      )}

      <div className="inset-surface max-h-[380px] flex-1 overflow-auto overscroll-contain">
        {ordered.length === 0 ? (
          <div className="flex h-44 flex-col items-center justify-center p-6 text-center">
            <p className="text-xs font-medium text-slate-200">
              {entries.length > 0 ? "No Matching Audit Records" : "No Audit Records Yet"}
            </p>
            <p className="mt-1.5 max-w-md text-xs text-slate-400">
              {entries.length > 0
                ? "Clear the search filter or incident toggle to view all chained entries."
                : "Every safety check, approval, decline, and rollback is cryptographically chained into this tamper-evident log."}
            </p>
          </div>
        ) : (
          <table className="w-full border-collapse text-left font-mono text-[11px]">
            <thead className="sticky top-0 border-b border-[#2A3441] bg-[#161E2D] font-sans text-[11px] font-medium text-slate-300">
              <tr>
                <th className="px-2.5 py-2">#</th>
                <th className="px-2 py-2">Time (UTC)</th>
                <th className="px-2 py-2">Incident</th>
                <th className="px-2 py-2">Action</th>
                <th className="px-2 py-2">Outcome</th>
                <th className="px-2 py-2">Input Hash</th>
                <th className="px-2.5 py-2">Tamper Chain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#2A3441] tabular-nums">
              {ordered.map((row) => {
                const statusMeta = getVerdictMeta(row.verdict_status);
                const isSelectedRow = row.incident_id === selectedIncidentId;
                const copyId = `hmac-${row.seq}`;
                return (
                  <tr
                    key={`${row.seq}-${row.entry_hmac.slice(0, 8)}`}
                    className={
                      isSelectedRow
                        ? "bg-[#539FE5]/10 hover:bg-[#539FE5]/15"
                        : "hover:bg-[#1C2636]"
                    }
                  >
                    <td className="px-2.5 py-2 font-semibold text-slate-200">#{row.seq}</td>
                    <td className="whitespace-nowrap px-2 py-2 text-slate-300">
                      {formatUtcTime(row.timestamp)}
                    </td>
                    <td
                      className="max-w-[148px] truncate whitespace-nowrap px-2 py-2 text-[#7AB8F5]"
                      title={row.incident_id}
                    >
                      {row.incident_id}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 font-sans text-xs text-slate-200">
                      {row.event_type}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2">
                      <span
                        title={row.verdict_status}
                        className={`rounded border px-1.5 py-0.5 font-sans text-[11px] font-semibold ${statusMeta.badgeClass}`}
                      >
                        {statusMeta.humanLabel ?? row.verdict_status}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 text-slate-400" title={row.cpb_hash}>
                      {shortHash(row.cpb_hash, 4, 4)}
                    </td>
                    <td className="whitespace-nowrap px-2.5 py-2 text-slate-300">
                      <button
                        type="button"
                        onClick={() => copyHash(copyId, row.entry_hmac)}
                        title={`Copy entry HMAC (${row.entry_hmac})`}
                        className="inline-flex items-center gap-1 rounded px-1 py-0.5 hover:bg-[#232F3E]"
                      >
                        <span className="text-slate-400">{shortHash(row.prev_hmac, 4, 0)}</span>
                        <span className="text-emerald-400">-&gt;</span>
                        <span className="text-emerald-300">{shortHash(row.entry_hmac, 4, 4)}</span>
                        {copiedKey === copyId ? (
                          <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                        ) : (
                          <Copy className="h-3 w-3 text-slate-400" aria-hidden="true" />
                        )}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      {ordered.length > 0 && (
        <div className="mt-1.5 text-right text-[11px] text-[#8D99A8] sm:hidden">
          Swipe horizontally to view full audit columns
        </div>
      )}
    </section>
  );
}
