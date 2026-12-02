import { Flame, ShieldCheck, Ban, Activity, Globe, FileText } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { LoadingState, EmptyState } from '@/components/States';
import { SeverityBadge } from '@/components/Badges';
import { BarChart } from '@/components/Charts';
import { useWafEvents, useWafRules } from '@/hooks/useData';
import { formatDateTime, timeAgo } from '@/lib/format';

export function WafPage() {
  const { data: events, loading: eventsLoading } = useWafEvents(100);
  const { data: rules, loading: rulesLoading } = useWafRules();

  const blockedCount = events.filter((e) => e.action_taken === 'blocked').length;
  const monitoredCount = events.filter((e) => e.action_taken === 'monitored' || e.action_taken === 'logged').length;
  const criticalCount = events.filter((e) => e.severity === 'critical' || e.severity === 'high').length;
  const activeRules = rules.filter((r) => r.is_enabled).length;

  const topIps = events.reduce<Record<string, number>>((acc, e) => {
    if (e.source_ip) acc[e.source_ip] = (acc[e.source_ip] ?? 0) + 1;
    return acc;
  }, {});
  const ipChartData = Object.entries(topIps)
    .slice(0, 8)
    .map(([label, value]) => ({ label, value, color: '#ef4444' }));

  const actionCounts = events.reduce<Record<string, number>>((acc, e) => {
    acc[e.action_taken] = (acc[e.action_taken] ?? 0) + 1;
    return acc;
  }, {});

  return (
    <div className="space-y-6">
      <SectionHeader
        title="WAF & Protection"
        description="Web Application Firewall status, blocked requests, and enforcement rules"
        icon={<Flame size={20} />}
      />

      {/* WAF status banner */}
      <div className="card p-5 border-success/20 flex items-center justify-between flex-wrap gap-4">
        <div className="flex items-center gap-3">
          <div className="p-3 rounded-lg bg-success/10 text-success">
            <ShieldCheck size={24} />
          </div>
          <div>
            <h3 className="text-sm font-semibold text-[#e6edf5]">WAF Protection Active</h3>
            <p className="text-xs text-[#8b9bb4] mt-0.5">
              {activeRules} rule{activeRules !== 1 ? 's' : ''} enabled • Monitoring incoming traffic
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-success/10 border border-success/20">
          <span className="w-2 h-2 rounded-full bg-success glow-dot animate-pulse-slow" />
          <span className="text-xs font-medium text-success">Enforcing</span>
        </div>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          label="Total WAF Events"
          value={events.length}
          icon={<Activity size={20} />}
          accentColor="#00d4ff"
        />
        <StatCard
          label="Blocked Requests"
          value={blockedCount}
          icon={<Ban size={20} />}
          accentColor="#ef4444"
        />
        <StatCard
          label="High/Critical"
          value={criticalCount}
          icon={<Flame size={20} />}
          accentColor="#dc2626"
        />
        <StatCard
          label="Active Rules"
          value={activeRules}
          icon={<FileText size={20} />}
          accentColor="#14b8a6"
          subtitle={`${rules.length} total`}
        />
      </div>

      {/* Top attacker IPs chart */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#e6edf5]">Top Source IPs</h3>
            <p className="text-xs text-[#5a6a82]">IPs with most WAF events</p>
          </div>
          <Globe size={16} className="text-[#5a6a82]" />
        </div>
        {eventsLoading ? (
          <LoadingState message="Loading..." />
        ) : ipChartData.length === 0 ? (
          <EmptyState
            icon={<Globe size={24} />}
            title="No WAF events yet"
            description="When the WAF component detects and blocks malicious requests, source IPs will be charted here."
          />
        ) : (
          <BarChart data={ipChartData} height={180} />
        )}
      </div>

      {/* Recent events + rules */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="card p-5 lg:col-span-2">
          <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Recent WAF Events</h3>
          {eventsLoading ? (
            <LoadingState message="Loading WAF events..." />
          ) : events.length === 0 ? (
            <EmptyState
              icon={<Flame size={24} />}
              title="No WAF events recorded"
              description="Malicious request detections from the WAF component will appear here. This is an integration point — the WAF writes events to the waf_events table via the documented API."
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-border-subtle text-left">
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Method</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Path</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Source IP</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Rule</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Action</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Severity</th>
                    <th className="px-3 py-2 text-xs font-semibold text-[#5a6a82] uppercase">Time</th>
                  </tr>
                </thead>
                <tbody>
                  {events.slice(0, 30).map((e) => (
                    <tr key={e.id} className="border-b border-border-subtle hover:bg-white/5">
                      <td className="px-3 py-2">
                        <span className="text-xs font-mono px-1.5 py-0.5 rounded bg-primary/10 text-primary">
                          {e.request_method || '—'}
                        </span>
                      </td>
                      <td className="px-3 py-2 font-mono text-xs text-[#8b9bb4] max-w-[180px] truncate">
                        {e.request_path || '—'}
                      </td>
                      <td className="px-3 py-2 font-mono text-xs text-[#8b9bb4]">{e.source_ip || '—'}</td>
                      <td className="px-3 py-2 text-xs text-[#8b9bb4]">{e.rule_name || '—'}</td>
                      <td className="px-3 py-2">
                        <span className={`badge ${
                          e.action_taken === 'blocked'
                            ? 'bg-error/15 text-error border border-error/30'
                            : 'bg-warning/15 text-warning border border-warning/30'
                        }`}>
                          {e.action_taken}
                        </span>
                      </td>
                      <td className="px-3 py-2"><SeverityBadge severity={e.severity} /></td>
                      <td className="px-3 py-2 text-xs text-[#5a6a82] font-mono whitespace-nowrap">{timeAgo(e.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card p-5">
          <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Protection Rules</h3>
          {rulesLoading ? (
            <LoadingState message="Loading rules..." />
          ) : rules.length === 0 ? (
            <EmptyState
              icon={<FileText size={24} />}
              title="No WAF rules configured"
              description="WAF enforcement rules will appear here once they are added. Rules define patterns to match and actions to take on malicious requests."
            />
          ) : (
            <div className="flex flex-col gap-2 max-h-[500px] overflow-y-auto">
              {rules.map((r) => (
                <div key={r.id} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-sm font-medium text-[#e6edf5]">{r.name}</span>
                    <span className={`badge ${
                      r.is_enabled
                        ? 'bg-success/15 text-success border border-success/30'
                        : 'bg-white/5 text-[#5a6a82] border border-white/10'
                    }`}>
                      {r.is_enabled ? 'enabled' : 'disabled'}
                    </span>
                  </div>
                  {r.description && <p className="text-xs text-[#8b9bb4] mb-1">{r.description}</p>}
                  {r.pattern && (
                    <p className="text-[10px] font-mono text-[#5a6a82] truncate">Pattern: {r.pattern}</p>
                  )}
                  <div className="flex items-center gap-2 mt-1 text-[10px] text-[#5a6a82]">
                    <span>Action: {r.action}</span>
                    <span>• Priority: {r.priority}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Action distribution */}
      {Object.keys(actionCounts).length > 0 && (
        <div className="card p-5">
          <h3 className="text-sm font-semibold text-[#e6edf5] mb-4">Action Distribution</h3>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {Object.entries(actionCounts).map(([action, count]) => (
              <div key={action} className="p-3 rounded-lg bg-base/40 border border-border-subtle text-center">
                <p className="text-xl font-bold font-mono text-[#e6edf5]">{count}</p>
                <p className="text-xs text-[#8b9bb4] capitalize mt-1">{action}</p>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
