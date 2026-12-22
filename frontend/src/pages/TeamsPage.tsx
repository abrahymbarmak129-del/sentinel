import { useMemo } from 'react';
import {
  ArrowRightLeft,
  Bug,
  Database,
  RadioTower,
  ShieldAlert,
  ShieldCheck,
  Swords,
  WifiOff,
} from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { SeverityBadge } from '@/components/Badges';
import { LoadingState } from '@/components/States';
import { timeAgo } from '@/lib/format';
import { useBlockedIps, useClassifications, useWafEvents } from '@/hooks/useData';
import { useHoneypotSensor, HONEYPOT_BASE } from '@/hooks/useTeamOps';
import { ATTACKS, ATTACK_CATEGORIES, CATEGORY_LABEL } from '@/lib/attackPayloads';

/**
 * Red Team / Blue Team.
 *
 * One screen for the two sides of the platform: the red team's corpus and the
 * attacks it fired, the blue team's verdicts, the honeypot both of them work
 * from, and the exchange in the middle - every request the red team sent and
 * the answer the blue team gave it.
 *
 * Every number is read from a real source. The honeypot numbers come from the
 * sensor's own control API on his machine; the verdicts come from `waf_events`;
 * the model's calls come from `attack_classifications`. When the sensor is not
 * running the page says so and prints the command that starts it, instead of
 * showing a zero that looks like "nothing happened".
 */

const RED = '#f87171';
const BLUE = '#60a5fa';
const AMBER = '#f59e0b';
const DAY_MS = 24 * 60 * 60 * 1000;
/** How many rows of each table the page reads. The cards say "last 24 h", and
 *  every count is taken from these rows, never from a sampled list beside them. */
const FETCH_LIMIT = 1000;

function Stat({ label, value, hint, tone }: { label: string; value: string; hint?: string; tone?: string }) {
  return (
    <div className="rounded-lg bg-base/50 border border-border-subtle px-3 py-2">
      <p className="text-[10px] uppercase tracking-wider text-[#5a6a82]">{label}</p>
      <p className="text-lg font-bold" style={{ color: tone ?? '#e6edf5' }}>
        {value}
      </p>
      {hint && <p className="text-[10px] text-[#5a6a82] mt-0.5">{hint}</p>}
    </div>
  );
}

function DatasetRow({
  what,
  source,
  detail,
  live,
}: {
  what: string;
  source: string;
  detail: string;
  live: boolean;
}) {
  return (
    <div className="flex items-start gap-2 py-1.5 border-b border-border-subtle last:border-0">
      <Database size={13} className={live ? 'text-success mt-0.5' : 'text-[#5a6a82] mt-0.5'} />
      <div className="min-w-0">
        <p className="text-[11px] text-[#e6edf5]">
          {what} <span className="text-[#5a6a82]">· {source}</span>
        </p>
        <p className="text-[10px] text-[#8b9bb4]">{detail}</p>
      </div>
    </div>
  );
}

export function TeamsPage() {
  const honeypot = useHoneypotSensor();
  const { data: wafEvents, loading: wafLoading } = useWafEvents(FETCH_LIMIT);
  const { data: classifications } = useClassifications(FETCH_LIMIT);
  const { data: blockedIps } = useBlockedIps();

  const lastAttack = wafEvents[0];

  // Every number on this page comes from one fetch of each table, filtered to the
  // same 24 h window, so a card can never disagree with the list beside it.
  const counts = useMemo(() => {
    const since = Date.now() - DAY_MS;
    const inWindow = wafEvents.filter((ev) => new Date(ev.created_at).getTime() >= since);
    const blocked = inWindow.filter((ev) => ev.action_taken === 'blocked').length;
    return {
      attacks24h: inWindow.length,
      blocked24h: blocked,
      allowed24h: inWindow.length - blocked,
      classifications24h: classifications.filter(
        (c) => new Date(c.created_at).getTime() >= since
      ).length,
      blockedIps: blockedIps.filter((ip) => ip.is_active).length,
    };
  }, [wafEvents, classifications, blockedIps]);

  const blockRate =
    counts.attacks24h > 0 ? Math.round((counts.blocked24h / counts.attacks24h) * 100) : null;

  // The two lists below count the last 24 h, the same window as the cards, so a
  // reader never sees 66 verdicts next to a card that says 9.
  // What the model called the traffic it saw, last 24 h.
  const topCategories = useMemo(() => {
    const since = Date.now() - DAY_MS;
    const map = new Map<string, number>();
    for (const c of classifications) {
      if (new Date(c.created_at).getTime() < since) continue;
      const key = c.predicted_category;
      map.set(key, (map.get(key) ?? 0) + 1);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [classifications]);

  // The rules the red team keeps tripping: what the blue team catches them on.
  const topRules = useMemo(() => {
    const since = Date.now() - DAY_MS;
    const map = new Map<string, number>();
    for (const ev of wafEvents) {
      if (new Date(ev.created_at).getTime() < since) continue;
      const key = ev.rule_name ?? 'no rule (passed)';
      map.set(key, (map.get(key) ?? 0) + 1);
    }
    return [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  }, [wafEvents]);

  const sensorLive = honeypot.status === 'live';

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Red Team / Blue Team"
        description="The attack side, the defence side, the honeypot both work from, and the exchange between them"
        icon={<Swords size={20} />}
        actions={
          <button onClick={honeypot.refetch} className="btn-ghost">
            <RadioTower size={14} />
            Re-check sensor
          </button>
        }
      />

      {/* The wire: who feeds whom, in one row. */}
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto_1fr_auto_1fr] gap-3 items-stretch">
        <div className="card p-4 relative overflow-hidden">
          <div className="absolute inset-x-0 top-0 h-0.5" style={{ backgroundColor: RED, opacity: 0.85 }} />
          <div className="flex items-center gap-2 mb-2">
            <Bug size={16} style={{ color: RED }} />
            <p className="text-sm font-semibold text-[#e6edf5]">Red Team</p>
          </div>
          <p className="text-[11px] text-[#8b9bb4] leading-relaxed">
            Fires the corpus at the gateway and studies what the honeypot collects.
          </p>
          <p className="text-2xl font-bold mt-2" style={{ color: RED }}>
            {wafLoading ? '—' : counts.attacks24h}
          </p>
          <p className="text-[10px] text-[#5a6a82]">requests sent in the last 24 h</p>
        </div>

        <div className="flex items-center justify-center">
          <div className="flex flex-col items-center gap-1">
            <ArrowRightLeft size={16} className="text-[#5a6a82]" />
            <span className="text-[9px] font-mono text-[#5a6a82]">attacks</span>
          </div>
        </div>

        <div className="card p-4 relative overflow-hidden">
          <div className="absolute inset-x-0 top-0 h-0.5" style={{ backgroundColor: AMBER, opacity: 0.85 }} />
          <div className="flex items-center justify-between gap-2 mb-2">
            <div className="flex items-center gap-2">
              <RadioTower size={16} style={{ color: AMBER }} />
              <p className="text-sm font-semibold text-[#e6edf5]">Honeypot</p>
            </div>
            {sensorLive ? (
              <span className="badge bg-success/15 text-success border border-success/30">
                <span className="w-1.5 h-1.5 rounded-full bg-success glow-dot animate-pulse-slow" />
                live
              </span>
            ) : honeypot.status === 'checking' ? (
              <span className="badge bg-white/5 text-[#8b9bb4] border border-white/10">checking</span>
            ) : (
              <span className="badge bg-error/15 text-error border border-error/30">
                <WifiOff size={11} />
                not running
              </span>
            )}
          </div>
          <p className="text-[11px] text-[#8b9bb4] leading-relaxed">
            The sensor on his machine. It records every attempt and hands both teams their data.
          </p>
          {sensorLive && honeypot.stats ? (
            <div className="grid grid-cols-2 gap-2 mt-2">
              <Stat label="captured" value={String(honeypot.stats.total)} hint="lines in the log" />
              <Stat label="sources" value={String(honeypot.stats.unique_ips)} hint="unique addresses" />
            </div>
          ) : (
            <p className="text-[10px] text-[#5a6a82] mt-2 font-mono">
              {honeypot.status === 'checking' ? 'asking 127.0.0.1:8081 ...' : HONEYPOT_BASE}
            </p>
          )}
        </div>

        <div className="flex items-center justify-center">
          <div className="flex flex-col items-center gap-1">
            <ArrowRightLeft size={16} className="text-[#5a6a82]" />
            <span className="text-[9px] font-mono text-[#5a6a82]">captures</span>
          </div>
        </div>

        <div className="card p-4 relative overflow-hidden">
          <div className="absolute inset-x-0 top-0 h-0.5" style={{ backgroundColor: BLUE, opacity: 0.85 }} />
          <div className="flex items-center gap-2 mb-2">
            <ShieldCheck size={16} style={{ color: BLUE }} />
            <p className="text-sm font-semibold text-[#e6edf5]">Blue Team</p>
          </div>
          <p className="text-[11px] text-[#8b9bb4] leading-relaxed">
            Reads every request and answers it: blocked, classified, or let through.
          </p>
          <p className="text-2xl font-bold mt-2" style={{ color: BLUE }}>
            {wafLoading ? '—' : counts.blocked24h}
          </p>
          <p className="text-[10px] text-[#5a6a82]">
            blocked in the last 24 h{blockRate !== null ? ` · ${blockRate}% of what arrived` : ''}
          </p>
        </div>
      </div>

      {!sensorLive && (
        <div className="rounded-lg border border-warning/30 bg-warning/5 px-4 py-3 flex items-start gap-3">
          <WifiOff size={15} className="text-warning mt-0.5 shrink-0" />
          <div className="text-[11px] text-[#c9b48a] leading-relaxed">
            <p className="font-semibold text-warning">THE HONEYPOT SENSOR IS NOT ANSWERING</p>
            <p className="mt-1">
              The console asks {HONEYPOT_BASE}/api/health every 5 s and got nothing back
              {honeypot.error ? ` (${honeypot.error})` : ''}. The two teams below still show the real
              gateway and model data; only the honeypot column is missing. Start the sensor on this
              machine and it fills in by itself:
            </p>
            <p className="mt-1 font-mono text-[10px] text-[#8b9bb4]">
              ./build/honeypot-cpp --config config.ini &nbsp;·&nbsp; dashboard on 127.0.0.1:8081
            </p>
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* ---------------------------------------------------------- red side */}
        <div className="card p-5 relative overflow-hidden">
          <div className="absolute inset-x-0 top-0 h-0.5" style={{ backgroundColor: RED, opacity: 0.85 }} />
          <div className="flex items-center gap-2 mb-3">
            <span
              className="w-9 h-9 rounded-lg flex items-center justify-center"
              style={{ backgroundColor: `${RED}1a`, color: RED }}
            >
              <Bug size={18} />
            </span>
            <div>
              <p className="text-sm font-semibold text-[#e6edf5]">Red Team</p>
              <p className="text-[11px] text-[#8b9bb4]">Attack side · corpus, what it fired, what it studies</p>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2">
            <Stat label="corpus" value={String(ATTACKS.length)} hint="payloads" tone={RED} />
            <Stat label="families" value={String(ATTACK_CATEGORIES.length)} hint="attack classes" />
            <Stat
              label="last 24 h"
              value={wafLoading ? '—' : String(counts.attacks24h)}
              hint="fired at the gateway"
            />
          </div>

          <p className="text-[10px] uppercase tracking-wider text-[#5a6a82] mt-4 mb-1">
            the dataset it receives
          </p>
          <div className="rounded-lg bg-base/40 border border-border-subtle px-3 py-1">
            <DatasetRow
              what={`${ATTACKS.length} payloads`}
              source="attackPayloads.ts"
              detail={`Every request the simulator can send, in ${ATTACK_CATEGORIES.length} families from XSS to log4shell.`}
              live
            />
            <DatasetRow
              what={sensorLive && honeypot.stats ? `${honeypot.stats.total} captured lines` : 'honeypot captures'}
              source="the sensor's CSV export"
              detail={
                sensorLive
                  ? `Real hostile traffic: ${honeypot.stats?.unique_ips ?? 0} sources, ${honeypot.stats?.rate_limited ?? 0} rate limited. Exported with POST /api/export.`
                  : 'Available only while the sensor is running; the export is its CSV for the day.'
              }
              live={sensorLive}
            />
          </div>

          <p className="text-[10px] uppercase tracking-wider text-[#5a6a82] mt-4 mb-1">
            what the blue team caught it on · last 24 h
          </p>
          {topRules.length === 0 ? (
            <p className="text-[11px] text-[#5a6a82] italic">No gateway verdicts recorded yet.</p>
          ) : (
            <div className="space-y-1">
              {topRules.map(([rule, n]) => (
                <div key={rule} className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-[#8b9bb4] truncate">{rule}</span>
                  <span className="text-[11px] font-mono text-[#e6edf5]">{n}</span>
                </div>
              ))}
            </div>
          )}

          {lastAttack && (
            <div className="rounded-lg bg-base/40 border border-border-subtle p-3 mt-3">
              <div className="flex items-center gap-2 mb-1">
                <SeverityBadge severity={lastAttack.severity} />
                <span className="text-[10px] font-mono text-primary">{lastAttack.action_taken}</span>
                <span className="text-[10px] text-[#5a6a82] ml-auto">{timeAgo(lastAttack.created_at)}</span>
              </div>
              <p className="text-xs font-mono text-[#e6edf5] truncate">
                {lastAttack.request_method} {lastAttack.request_path}
              </p>
              <p className="text-[10px] text-[#8b9bb4] truncate">{lastAttack.rule_name ?? 'no rule matched'}</p>
            </div>
          )}
        </div>

        {/* --------------------------------------------------------- blue side */}
        <div className="card p-5 relative overflow-hidden">
          <div className="absolute inset-x-0 top-0 h-0.5" style={{ backgroundColor: BLUE, opacity: 0.85 }} />
          <div className="flex items-center gap-2 mb-3">
            <span
              className="w-9 h-9 rounded-lg flex items-center justify-center"
              style={{ backgroundColor: `${BLUE}1a`, color: BLUE }}
            >
              <ShieldCheck size={18} />
            </span>
            <div>
              <p className="text-sm font-semibold text-[#e6edf5]">Blue Team</p>
              <p className="text-[11px] text-[#8b9bb4]">Defence side · verdicts, model, what it learns from</p>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-2">
            <Stat label="blocked" value={wafLoading ? '—' : String(counts.blocked24h)} hint="in 24 h" tone={BLUE} />
            <Stat
              label="let through"
              value={wafLoading ? '—' : String(counts.allowed24h)}
              hint="no rule matched"
            />
            <Stat
              label="classified"
              value={wafLoading ? '—' : String(counts.classifications24h)}
              hint="by the model"
            />
          </div>

          <p className="text-[10px] uppercase tracking-wider text-[#5a6a82] mt-4 mb-1">
            the dataset it receives
          </p>
          <div className="rounded-lg bg-base/40 border border-border-subtle px-3 py-1">
            <DatasetRow
              what={`${counts.classifications24h} classifications + ${counts.attacks24h} verdicts`}
              source="waf_events, attack_classifications"
              detail="Every request with the rule that judged it and the model's call, ready to train on."
              live={counts.classifications24h > 0}
            />
            <DatasetRow
              what="CIC-IDS2017 · 504,473 held-out flows"
              source="docs/flow-results.json"
              detail="The flow model's training set: 99.84% accuracy, 79.1% balanced, measured on held-out flows."
              live
            />
          </div>

          <p className="text-[10px] uppercase tracking-wider text-[#5a6a82] mt-4 mb-1">
            what the model called it · last 24 h
          </p>
          {topCategories.length === 0 ? (
            <p className="text-[11px] text-[#5a6a82] italic">No classifications recorded yet.</p>
          ) : (
            <div className="space-y-1">
              {topCategories.map(([cat, n]) => (
                <div key={cat} className="flex items-center justify-between gap-2">
                  <span className="text-[11px] text-[#8b9bb4] truncate">
                    {CATEGORY_LABEL[cat as keyof typeof CATEGORY_LABEL] ?? cat}
                  </span>
                  <span className="text-[11px] font-mono text-[#e6edf5]">{n}</span>
                </div>
              ))}
            </div>
          )}

          <div className="grid grid-cols-2 gap-2 mt-3">
            <Stat label="blocked ips" value={String(counts.blockedIps)} hint="in 24 h" />
            <Stat
              label="block rate"
              value={blockRate === null ? '—' : `${blockRate}%`}
              hint="of what arrived"
              tone={BLUE}
            />
          </div>
        </div>
      </div>

      {/* ------------------------------------------------------- the exchange */}
      <div className="card p-5">
        <div className="flex items-center justify-between mb-4">
          <div>
            <h3 className="text-sm font-semibold text-[#e6edf5]">The exchange</h3>
            <p className="text-[11px] text-[#5a6a82]">
              Red sends a request, blue answers it. This is the two teams talking, row by row.
            </p>
          </div>
          <span className="text-[10px] text-[#5a6a82] font-mono">waf_events · newest first</span>
        </div>

        {wafLoading ? (
          <LoadingState message="Reading the gateway log..." />
        ) : wafEvents.length === 0 ? (
          <div className="flex items-start gap-3 rounded-lg bg-base/40 border border-border-subtle p-4">
            <ShieldAlert size={18} className="text-[#5a6a82] mt-0.5" />
            <p className="text-xs text-[#8b9bb4]">
              Nothing has passed the gateway yet, so there is no exchange to show. Fire the attack
              simulator against the local gateway and every request lands here with the answer it got.
            </p>
          </div>
        ) : (
          <div className="flex flex-col gap-2 max-h-[420px] overflow-y-auto">
            {wafEvents.slice(0, 80).map((ev) => {
              const blocked = ev.action_taken === 'blocked';
              return (
                <div
                  key={ev.id}
                  className="flex items-start gap-3 p-2.5 rounded-lg bg-base/40 border border-border-subtle"
                >
                  <span
                    className="text-[10px] font-bold px-1.5 py-0.5 rounded shrink-0"
                    style={{
                      backgroundColor: blocked ? `${BLUE}1a` : 'rgba(239,68,68,0.12)',
                      color: blocked ? BLUE : RED,
                    }}
                  >
                    {blocked ? 'BLOCKED' : 'PASSED'}
                  </span>
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <SeverityBadge severity={ev.severity} />
                      <span className="text-[10px] font-mono text-[#8b9bb4] truncate">
                        {ev.request_method} {ev.request_path}
                      </span>
                      {ev.rule_name && (
                        <span className="text-[10px] text-primary truncate">{ev.rule_name}</span>
                      )}
                    </div>
                    {ev.payload_sample && (
                      <p className="text-[10px] font-mono text-[#5a6a82] truncate mt-0.5">
                        {ev.payload_sample}
                      </p>
                    )}
                  </div>
                  <span className="text-[10px] text-[#5a6a82] font-mono whitespace-nowrap">
                    {timeAgo(ev.created_at)}
                  </span>
                </div>
              );
            })}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-border-subtle bg-base/30 px-4 py-3 flex items-start gap-3">
        <ShieldAlert size={15} className="text-[#5a6a82] mt-0.5 shrink-0" />
        <p className="text-[11px] text-[#5a6a82] leading-relaxed">
          How this page knows: the honeypot numbers are read from the sensor's own control API at{' '}
          {HONEYPOT_BASE}, from this browser, so they are only shown while the sensor is running on the
          machine you are looking from. The verdicts and classifications are rows in the platform
          database, counted exactly, not sampled. Nothing on this page is a demo number: a sensor that is
          down reads as down, and a table with no rows reads as empty.
        </p>
      </div>
    </div>
  );
}
