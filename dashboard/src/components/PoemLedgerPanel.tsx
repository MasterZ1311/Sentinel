import { useState } from "react";
import { ArrowDownUp, Link2, ShieldAlert, ShieldCheck } from "lucide-react";
import type { LedgerVerifyResult, PoEMLedgerEntry } from "../types";
import { formatUtcTime, getVerdictMeta, shortHash } from "../utils";

interface PoemLedgerPanelProps {
  entries: PoEMLedgerEntry[];
  verifyResult: LedgerVerifyResult;
  selectedIncidentId: string | null;
}

export function PoemLedgerPanel({
  entries,
  verifyResult,
  selectedIncidentId,
}: PoemLedgerPanelProps) {
  const [filterSelected, setFilterSelected] = useState(false);
  const [chronologicalAsc, setChronologicalAsc] = useState(true);

  const filtered =
    filterSelected && selectedIncidentId
      ? entries.filter((e) => e.incident_id === selectedIncidentId)
      : entries;

  const ordered = [...filtered].sort((a, b) =>
    chronologicalAsc ? a.seq - b.seq : b.seq - a.seq
  );

  return (
    <section className="flex h-full flex-col rounded-lg border border-[#1E2634] bg-[#10151E] p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Link2 className="h-4 w-4 text-emerald-400" />
          <h2 className="text-sm font-semibold text-slate-100">
            PoEM Hash-Chained Audit Ledger
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {selectedIncidentId && (
            <button
              type="button"
              aria-pressed={filterSelected}
              onClick={() => setFilterSelected((prev) => !prev)}
              className={`rounded border px-2 py-1 font-mono text-[11px] transition-colors duration-150 ${
                filterSelected
                  ? "border-sky-400/50 bg-sky-500/15 text-sky-200"
                  : "border-[#1E2634] bg-[#0D121A] text-slate-300 hover:border-slate-600"
              }`}
            >
              {filterSelected ? `Incident: ${selectedIncidentId}` : "All Events"}
            </button>
          )}

          <button
            type="button"
            aria-pressed={!chronologicalAsc}
            onClick={() => setChronologicalAsc((prev) => !prev)}
            className="inline-flex items-center gap-1 rounded border border-[#1E2634] bg-[#0D121A] px-2 py-1 text-[11px] font-medium text-slate-300 transition-colors duration-150 hover:border-slate-500"
          >
            <ArrowDownUp className="h-3 w-3" />
            <span>{chronologicalAsc ? "Oldest First" : "Newest First"}</span>
          </button>

          <span
            className={`inline-flex items-center gap-1 rounded border px-2 py-1 font-mono text-[11px] font-semibold ${
              verifyResult.chain_valid
                ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
                : "border-red-500/50 bg-red-500/15 text-red-300"
            }`}
          >
            {verifyResult.chain_valid ? (
              <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
            ) : (
              <ShieldAlert className="h-3.5 w-3.5 text-red-400" />
            )}
            {verifyResult.chain_valid ? "Chain Verified" : "Tamper Alert"}
          </span>
        </div>
      </div>

      {!verifyResult.chain_valid && verifyResult.errors.length > 0 && (
        <div className="mb-3 rounded-md border border-red-500/50 bg-red-500/15 px-3 py-2 font-mono text-xs text-red-200">
          HMAC Chain Errors: {verifyResult.errors.join(", ")}
        </div>
      )}

      <div className="flex-1 overflow-auto rounded-md border border-[#1E2634] bg-[#0D121A]">
        {ordered.length === 0 ? (
          <div className="flex h-44 flex-col items-center justify-center p-6 text-center">
            <p className="font-mono text-xs text-slate-300">
              Genesis Anchor {"0".repeat(12)}...
            </p>
            <p className="mt-1.5 max-w-md text-xs text-slate-400">
              Verified verdicts, dry runs, HITL decisions, and rollbacks append HMAC-chained entries to SQLite WAL here.
            </p>
          </div>
        ) : (
          <table className="w-full border-collapse text-left font-mono text-[11px]">
            <thead className="sticky top-0 border-b border-[#1E2634] bg-[#161D29] text-[11px] font-sans font-medium text-slate-300">
              <tr>
                <th className="px-2 py-2">Seq</th>
                <th className="px-2 py-2">UTC Time</th>
                <th className="px-2 py-2">Incident</th>
                <th className="px-2 py-2">Event</th>
                <th className="px-2 py-2">Status</th>
                <th className="px-2 py-2">CPB Hash</th>
                <th className="px-2 py-2">HMAC Chain</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E2634] tabular-nums">
              {ordered.map((row) => {
                const statusMeta = getVerdictMeta(row.verdict_status);
                const isSelectedRow = row.incident_id === selectedIncidentId;
                return (
                  <tr
                    key={`${row.seq}-${row.entry_hmac.slice(0, 8)}`}
                    className={
                      isSelectedRow
                        ? "bg-sky-500/[0.08] hover:bg-sky-500/15"
                        : "hover:bg-[#161D29]"
                    }
                  >
                    <td className="px-2 py-2 font-semibold text-slate-200">#{row.seq}</td>
                    <td className="whitespace-nowrap px-2 py-2 text-slate-300">
                      {formatUtcTime(row.timestamp)}
                    </td>
                    <td
                      className="max-w-[148px] truncate whitespace-nowrap px-2 py-2 text-sky-300"
                      title={row.incident_id}
                    >
                      {row.incident_id}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 text-slate-200">
                      {row.event_type}
                    </td>
                    <td className="whitespace-nowrap px-2 py-2">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[11px] font-semibold ${statusMeta.badgeClass}`}
                      >
                        {row.verdict_status}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-2 py-2 text-slate-400" title={row.cpb_hash}>
                      {shortHash(row.cpb_hash, 4, 4)}
                    </td>
                    <td
                      className="whitespace-nowrap px-2 py-2 text-slate-300"
                      title={`prev=${row.prev_hmac}\nentry=${row.entry_hmac}`}
                    >
                      <span className="text-slate-400">{shortHash(row.prev_hmac, 4, 0)}</span>
                      <span className="mx-1 text-emerald-400">-&gt;</span>
                      <span className="text-emerald-300">{shortHash(row.entry_hmac, 4, 4)}</span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
