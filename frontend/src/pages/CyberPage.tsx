import { useState, useMemo } from 'react';
import { ShieldAlert, Filter, Search, Globe, Clock, Download } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { LoadingState, EmptyState } from '@/components/States';
import { SeverityBadge, StatusBadge, CategoryBadge } from '@/components/Badges';
import { useSecurityEvents, useBlockedIps } from '@/hooks/useData';
import { categoryLabel, formatDateTime, timeAgo } from '@/lib/format';
import type { AttackCategory, EventSeverity, EventStatus } from '@/types';

const CATEGORIES: (AttackCategory | 'all')[] = [
  'all', 'brute_force', 'sql_injection', 'ddos', 'port_scanning', 'suspicious_login', 'unauthorized_access', 'other',
];
const SEVERITIES: (EventSeverity | 'all')[] = ['all', 'critical', 'high', 'medium', 'low'];
const STATUSES: (EventStatus | 'all')[] = ['all', 'open', 'investigating', 'resolved', 'false_positive'];

export function CyberPage() {
  const { data: events, loading, error } = useSecurityEvents(100);
  const { data: blockedIps } = useBlockedIps();
  const [search, setSearch] = useState('');
  const [catFilter, setCatFilter] = useState<AttackCategory | 'all'>('all');
  const [sevFilter, setSevFilter] = useState<EventSeverity | 'all'>('all');
  const [statusFilter, setStatusFilter] = useState<EventStatus | 'all'>('all');
  const [selected, setSelected] = useState<string | null>(null);

  const filtered = useMemo(() => {
    return events.filter((e) => {
      if (catFilter !== 'all' && e.attack_category !== catFilter) return false;
      if (sevFilter !== 'all' && e.severity !== sevFilter) return false;
      if (statusFilter !== 'all' && e.status !== statusFilter) return false;
      if (search) {
        const s = search.toLowerCase();
        return (
          e.description?.toLowerCase().includes(s) ||
          e.source_ip?.toLowerCase().includes(s) ||
          e.target_resource?.toLowerCase().includes(s) ||
          e.source.toLowerCase().includes(s)
        );
      }
      return true;
    });
  }, [events, catFilter, sevFilter, statusFilter, search]);

  const selectedEvent = events.find((e) => e.id === selected);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Cybersecurity Monitoring"
        description="Live security events, attack detection, and threat history"
        icon={<ShieldAlert size={20} />}
        actions={
          <div className="flex items-center gap-2 text-xs text-[#5a6a82]">
            <Clock size={14} />
            <span>Auto-refreshing</span>
          </div>
        }
      />

      {/* Quick stats */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="card p-4">
          <span className="text-xs text-[#8b9bb4] uppercase tracking-wider">Total Events</span>
          <p className="text-xl font-bold font-mono text-[#e6edf5] mt-1">{events.length}</p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-[#8b9bb4] uppercase tracking-wider">Open</span>
          <p className="text-xl font-bold font-mono text-error mt-1">
            {events.filter((e) => e.status === 'open').length}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-[#8b9bb4] uppercase tracking-wider">Critical</span>
          <p className="text-xl font-bold font-mono text-critical mt-1">
            {events.filter((e) => e.severity === 'critical').length}
          </p>
        </div>
        <div className="card p-4">
          <span className="text-xs text-[#8b9bb4] uppercase tracking-wider">Blocked IPs</span>
          <p className="text-xl font-bold font-mono text-warning mt-1">
            {blockedIps.filter((b) => b.is_active).length}
          </p>
        </div>
      </div>

      {/* Filters */}
      <div className="card p-4">
        <div className="flex flex-col gap-3">
          <div className="flex items-center gap-2 text-sm text-[#8b9bb4]">
            <Filter size={16} />
            <span>Filter events</span>
          </div>
          <div className="flex flex-col lg:flex-row gap-3">
            <div className="relative flex-1">
              <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#5a6a82]" />
              <input
                type="text"
                placeholder="Search description, IP, resource..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="input-field pl-10"
              />
            </div>
            <select value={catFilter} onChange={(e) => setCatFilter(e.target.value as AttackCategory | 'all')} className="input-field lg:w-44">
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>{c === 'all' ? 'All categories' : categoryLabel(c)}</option>
              ))}
            </select>
            <select value={sevFilter} onChange={(e) => setSevFilter(e.target.value as EventSeverity | 'all')} className="input-field lg:w-32">
              {SEVERITIES.map((s) => (
                <option key={s} value={s}>{s === 'all' ? 'All severities' : s}</option>
              ))}
            </select>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as EventStatus | 'all')} className="input-field lg:w-36">
              {STATUSES.map((s) => (
                <option key={s} value={s}>{s === 'all' ? 'All statuses' : s.replace('_', ' ')}</option>
              ))}
            </select>
          </div>
        </div>
      </div>

      {/* Events table */}
      <div className="card overflow-hidden">
        {loading ? (
          <LoadingState message="Loading security events..." />
        ) : error ? (
          <EmptyState icon={<ShieldAlert size={24} />} title="Failed to load" description={error} />
        ) : filtered.length === 0 ? (
          <EmptyState
            icon={<ShieldAlert size={24} />}
            title="No security events"
            description="No events match your filters, or no security events have been recorded yet. Events will appear here when the AI model or WAF feeds detection data into the platform."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border-subtle text-left">
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Category</th>
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Severity</th>
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Status</th>
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Source IP</th>
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Description</th>
                  <th className="px-4 py-3 text-xs font-semibold text-[#5a6a82] uppercase tracking-wider">Detected</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((event) => (
                  <tr
                    key={event.id}
                    onClick={() => setSelected(selected === event.id ? null : event.id)}
                    className="border-b border-border-subtle hover:bg-white/5 cursor-pointer transition-colors"
                  >
                    <td className="px-4 py-3"><CategoryBadge category={event.attack_category} /></td>
                    <td className="px-4 py-3"><SeverityBadge severity={event.severity} /></td>
                    <td className="px-4 py-3"><StatusBadge status={event.status} /></td>
                    <td className="px-4 py-3 font-mono text-xs text-[#8b9bb4]">{event.source_ip || '—'}</td>
                    <td className="px-4 py-3 text-xs text-[#8b9bb4] max-w-xs truncate">
                      {event.description || event.target_resource || '—'}
                    </td>
                    <td className="px-4 py-3 text-xs text-[#5a6a82] font-mono whitespace-nowrap">{timeAgo(event.detected_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Event detail drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <div className="absolute inset-0 bg-black/60 backdrop-blur-sm" onClick={() => setSelected(null)} />
          <div className="relative w-full max-w-lg bg-surface border-l border-border-subtle overflow-y-auto animate-slide-right">
            <div className="sticky top-0 bg-surface border-b border-border-subtle p-5 flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold text-[#e6edf5]">Event Details</h3>
                <p className="text-xs text-[#5a6a82] font-mono">{selectedEvent.id}</p>
              </div>
              <button onClick={() => setSelected(null)} className="text-[#8b9bb4] hover:text-[#e6edf5]">
                <Download size={18} />
              </button>
            </div>
            <div className="p-5 space-y-4">
              <div className="flex flex-wrap gap-2">
                <CategoryBadge category={selectedEvent.attack_category} />
                <SeverityBadge severity={selectedEvent.severity} />
                <StatusBadge status={selectedEvent.status} />
              </div>

              <DetailRow label="Source" value={selectedEvent.source} />
              <DetailRow label="Source IP" value={selectedEvent.source_ip || '—'} mono />
              <DetailRow label="Target Resource" value={selectedEvent.target_resource || '—'} mono />
              <DetailRow label="Description" value={selectedEvent.description || '—'} />
              <DetailRow label="Detected at" value={formatDateTime(selectedEvent.detected_at)} />
              <DetailRow label="Recorded at" value={formatDateTime(selectedEvent.created_at)} />

              {selectedEvent.raw_payload && (
                <div>
                  <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Raw Payload</label>
                  <pre className="mt-2 p-3 rounded-lg bg-base border border-border-subtle text-xs font-mono text-[#8b9bb4] overflow-x-auto">
                    {JSON.stringify(selectedEvent.raw_payload, null, 2)}
                  </pre>
                </div>
              )}

              <div className="pt-4 border-t border-border-subtle">
                <div className="flex items-center gap-2 text-xs text-[#5a6a82]">
                  <Globe size={14} />
                  <span>This event was received from: {selectedEvent.source}</span>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function DetailRow({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div>
      <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">{label}</label>
      <p className={`text-sm text-[#e6edf5] mt-0.5 ${mono ? 'font-mono' : ''}`}>{value}</p>
    </div>
  );
}
