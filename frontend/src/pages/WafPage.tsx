import { Flame, ShieldCheck, Ban, Activity, Globe, FileText } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { LoadingState, EmptyState } from '@/components/States';
import { SeverityBadge } from '@/components/Badges';
import { BarChart } from '@/components/Charts';
import { useWafEvents, useWafCounts } from '@/hooks/useData';
import { WAF_RULE_SET } from '@/lib/wafRules';
import { formatDateTime, timeAgo } from '@/lib/format';

export function WafPage() {
  const { data: events, loading: eventsLoading } = useWafEvents(100);
  const { counts } = useWafCounts();
  // The rule list is generated from gateway/defense/waf.js, the engine that actually runs, so
  // this number cannot drift from what the gateway enforces. It used to come from the
  // waf_rules table, which was empty: the page said "0 rules" while XSS-001 was blocking.
  const rules = WAF_RULE_SET.rules;
  const coverage = WAF_RULE_SET.coverage;
  const rulesLoading = false;

  // The table and the action chart below work from the newest 100 rows; the cards
  // above use `counts`, which is the database's own exact count for the whole table.
  const actionCounts = events.reduce<Record<string, number>>((acc, e) => {
    acc[e.action_taken] = (acc[e.action_taken] ?? 0) + 1;
    return acc;
  }, {});

  const topIps = events.reduce<Record<string, number>>((acc, e) => {
    if (e.source_ip) acc[e.source_ip] = (acc[e.source_ip] ?? 0) + 1;
    return acc;
  }, {});
  const ipChartData = Object.entries(topIps)
    .slice(0, 8)
    .map(([label, value]) => ({ label, value, color: '#ef4444' }));

  const activeRules = rules.filter((r) => r.mode === 'enforcing').length;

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
              {activeRules} enforcing rule{activeRules !== 1 ? 's' : ''} in normal mode
              {rules.length > activeRules ? ` • ${rules.length - activeRules} more in Maximum Protection` : ''}
              {' '}• Monitoring incoming traffic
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
          value={counts.total}
          icon={<Activity size={20} />}
          accentColor="#00d4ff"
        />
        <StatCard
          label="Blocked Requests"
          value={counts.blocked}
          icon={<Ban size={20} />}
          accentColor="#ef4444"
        />
        <StatCard
          label="High/Critical"
          value={counts.highCritical}
          icon={<Flame size={20} />}
          accentColor="#dc2626"
        />
        <StatCard
          label="Active Rules"
          value={activeRules}
          icon={<FileText size={20} />}
          accentColor="#14b8a6"
          subtitle={`${rules.length} defined`}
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
          <h3 className="text-sm font-semibold text-[#e6edf5] mb-1">Protection Rules</h3>
          <p className="text-xs text-[#5a6a82] mb-3">
            Generated from the gateway's rule engine, which is what runs in front of the app.
          </p>
          {coverage && (
            <div className="mb-3 rounded-lg border border-success/25 bg-success/10 p-3">
              <p className="text-xs text-success font-medium">
                {coverage.blocked}/{coverage.rules_total} rules proven blocking
                {coverage.live_total ? ` • ${coverage.live_blocked}/${coverage.live_total} confirmed live through the gateway (HTTP 403)` : ''}
              </p>
              <p className="text-[10px] text-[#8b9bb4] mt-1">
                {coverage.owasp_categories.length} OWASP Top 10 categories • {coverage.false_positives} false positives
                on {coverage.benign_requests} ordinary requests
              </p>
            </div>
          )}
          <div className="flex flex-col gap-2 max-h-[500px] overflow-y-auto">
            {rules.map((r) => (
              <div key={r.id} className="p-3 rounded-lg bg-base/40 border border-border-subtle">
                <div className="flex items-center justify-between mb-1 gap-2">
                  <span className="text-sm font-medium text-[#e6edf5] truncate">
                    <span className="font-mono text-[11px] text-primary mr-2">{r.id}</span>
                    {r.name}
                  </span>
                  <span className={`badge shrink-0 ${
                    r.mode === 'enforcing'
                      ? 'bg-success/15 text-success border border-success/30'
                      : 'bg-warning/15 text-warning border border-warning/30'
                  }`}>
                    {r.mode === 'enforcing' ? 'enforcing' : 'max mode'}
                  </span>
                </div>
                <p className="text-[10px] text-[#8b9bb4] mb-1">{r.owasp}</p>
                {r.pattern && (
                  <p className="text-[10px] font-mono text-[#5a6a82] truncate">Pattern: {r.pattern}</p>
                )}
                <div className="flex items-center gap-2 mt-1 text-[10px] text-[#5a6a82]">
                  <span>Action: {r.action}</span>
                  <span>• Score: {r.score}</span>
                  <span>• Category: {r.category}</span>
                </div>
              </div>
            ))}
          </div>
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
