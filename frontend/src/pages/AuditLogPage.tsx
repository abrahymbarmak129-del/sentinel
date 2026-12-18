import { useMemo, useState } from 'react';
import { ScrollText, Download, Search, ShieldBan, ShieldAlert, Globe, Filter } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { LoadingState, EmptyState } from '@/components/States';
import { SeverityBadge } from '@/components/Badges';
import { useWafEvents } from '@/hooks/useData';
import { formatDateTime, timeAgo } from '@/lib/format';
import type { WafEvent } from '@/types';

/**
 * Audit log.
 *
 * One row per request the WAF made a decision about, straight from waf_events: when it
 * happened, where it came from, which rule fired, what was asked for, and the verdict.
 * The table is append-only at the database level (see the audit migration), so what the
 * console shows is what the gateway recorded, not a page that can be edited after the fact.
 *
 * Everything here is client-side filtering over the newest rows, which is honest about what
 * it is: a forensic view of recent traffic, not a full-table export.
 */

const WINDOWS = [
  { id: '1h', label: 'Last hour', ms: 60 * 60 * 1000 },
  { id: '24h', label: 'Last 24h', ms: 24 * 60 * 60 * 1000 },
  { id: '7d', label: 'Last 7 days', ms: 7 * 24 * 60 * 60 * 1000 },
  { id: 'all', label: 'All', ms: Infinity },
] as const;

function csvCell(value: unknown): string {
  const s = value === null || value === undefined ? '' : String(value);
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv(rows: WafEvent[]): string {
  const header = ['timestamp_utc', 'verdict', 'rule', 'severity', 'method', 'path', 'source_ip', 'payload_sample'];
  const lines = rows.map((e) =>
    [e.created_at, e.action_taken, e.rule_name, e.severity, e.request_method, e.request_path, e.source_ip, e.payload_sample]
      .map(csvCell)
      .join(',')
  );
  return [header.join(','), ...lines].join('\n');
}

export function AuditLogPage() {
  const { data: events, loading, error } = useWafEvents(500);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState('all');
  const [verdict, setVerdict] = useState('all');
  const [rule, setRule] = useState('all');
  const [windowId, setWindowId] = useState<(typeof WINDOWS)[number]['id']>('all');

  const rules = useMemo(
    () => [...new Set(events.map((e) => e.rule_name).filter((r): r is string => Boolean(r)))].sort(),
    [events]
  );

  const rows = useMemo(() => {
    const cutoff = Date.now() - (WINDOWS.find((w) => w.id === windowId)?.ms ?? Infinity);
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (new Date(e.created_at).getTime() < cutoff) return false;
      if (severity !== 'all' && e.severity !== severity) return false;
      if (verdict !== 'all' && e.action_taken !== verdict) return false;
      if (rule !== 'all' && e.rule_name !== rule) return false;
      if (!q) return true;
      return [e.request_path, e.source_ip, e.rule_name, e.payload_sample, e.request_method]
        .filter(Boolean)
        .some((field) => String(field).toLowerCase().includes(q));
    });
  }, [events, query, severity, verdict, rule, windowId]);

  const blocked = rows.filter((r) => r.action_taken === 'blocked').length;
  const distinctIps = new Set(rows.map((r) => r.source_ip).filter(Boolean)).size;
  const distinctRules = new Set(rows.map((r) => r.rule_name).filter(Boolean)).size;

  function download() {
    const blob = new Blob([toCsv(rows)], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinel-audit-${new Date().toISOString().replace(/[:.]/g, '-')}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Audit Log"
        description="Every request the WAF decided on, in order: time, source, rule, path and verdict"
        icon={<ScrollText size={20} />}
      />

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard label="Decisions in view" value={rows.length} icon={<Filter size={20} />} accentColor="#00d4ff" />
        <StatCard label="Blocked" value={blocked} icon={<ShieldBan size={20} />} accentColor="#ef4444" />
        <StatCard label="Distinct sources" value={distinctIps} icon={<Globe size={20} />} accentColor="#f59e0b" />
        <StatCard label="Rules fired" value={distinctRules} icon={<ShieldAlert size={20} />} accentColor="#14b8a6" />
      </div>

      <div className="card p-5">
        <div className="flex flex-wrap items-center gap-3 mb-4">
          <div className="relative flex-1 min-w-[220px]">
            <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#5a6a82]" />
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search path, IP, rule or payload"
              className="input-field pl-10"
            />
          </div>
          <select value={windowId} onChange={(e) => setWindowId(e.target.value as typeof windowId)} className="input-field w-auto">
            {WINDOWS.map((w) => (
              <option key={w.id} value={w.id}>{w.label}</option>
            ))}
          </select>
          <select value={verdict} onChange={(e) => setVerdict(e.target.value)} className="input-field w-auto">
            <option value="all">Any verdict</option>
            <option value="blocked">Blocked</option>
            <option value="monitored">Monitored</option>
            <option value="logged">Logged</option>
          </select>
          <select value={severity} onChange={(e) => setSeverity(e.target.value)} className="input-field w-auto">
            <option value="all">Any severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <select value={rule} onChange={(e) => setRule(e.target.value)} className="input-field w-auto">
            <option value="all">Any rule</option>
            {rules.map((r) => (
              <option key={r} value={r}>{r}</option>
            ))}
          </select>
          <button
            onClick={download}
            disabled={rows.length === 0}
            className="flex items-center gap-2 px-3 py-2 rounded-lg text-sm border border-border-subtle text-[#8b9bb4] hover:text-[#e6edf5] hover:bg-white/5 transition-colors disabled:opacity-40"
          >
            <Download size={16} />
            CSV
          </button>
        </div>

        {loading ? (
          <LoadingState message="Loading audit trail..." />
        ) : error ? (
          <EmptyState icon={<ScrollText size={24} />} title="Audit trail unavailable" description={error} />
        ) : rows.length === 0 ? (
          <EmptyState
            icon={<ScrollText size={24} />}
            title="No decisions in this view"
            description="Widen the time window or clear the filters. Every blocked or monitored request the gateway mirrors to the database appears here."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border-subtle text-left">
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Time</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Verdict</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Rule</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Severity</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Method</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Path</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Source IP</th>
                  <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Payload</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, 200).map((e) => (
                  <tr key={e.id} className="border-b border-border-subtle hover:bg-white/5">
                    <td className="px-3 py-2 text-xs font-mono text-[#8b9bb4] whitespace-nowrap">
                      <span title={formatDateTime(e.created_at)}>{timeAgo(e.created_at)}</span>
                    </td>
                    <td className="px-3 py-2">
                      <span className={`badge ${
                        e.action_taken === 'blocked'
                          ? 'bg-error/15 text-error border border-error/30'
                          : 'bg-warning/15 text-warning border border-warning/30'
                      }`}>
                        {e.action_taken}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-xs text-[#8b9bb4]">{e.rule_name || '—'}</td>
                    <td className="px-3 py-2"><SeverityBadge severity={e.severity} /></td>
                    <td className="px-3 py-2">
                      <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-primary/10 text-primary">
                        {e.request_method || '—'}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-[#8b9bb4] max-w-[220px] truncate" title={e.request_path ?? ''}>
                      {e.request_path || '—'}
                    </td>
                    <td className="px-3 py-2 font-mono text-xs text-[#8b9bb4]">{e.source_ip || '—'}</td>
                    <td className="px-3 py-2 font-mono text-[10px] text-[#5a6a82] max-w-[220px] truncate" title={e.payload_sample ?? ''}>
                      {e.payload_sample || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length > 200 && (
              <p className="text-xs text-[#5a6a82] mt-3">
                Showing the newest 200 of {rows.length} matching decisions. Narrow the window to see older ones, or export the CSV.
              </p>
            )}
          </div>
        )}
      </div>

      <p className="text-xs text-[#5a6a82]">
        The log is append-only: the console has no update or delete path, and the database refuses
        edits to recorded entries, so a row that appears here is a row the gateway wrote.
      </p>
    </div>
  );
}
