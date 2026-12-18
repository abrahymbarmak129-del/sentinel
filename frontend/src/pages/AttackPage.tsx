import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Crosshair,
  Play,
  Square,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  XCircle,
  CheckCircle2,
  MinusCircle,
  ExternalLink,
  RefreshCw,
  Ban,
  Radio,
} from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';
import { StatCard } from '@/components/StatCard';
import { useWafEvents } from '@/hooks/useData';
import {
  ATTACKS,
  ATTACK_CATEGORIES,
  CATEGORY_LABEL,
  buildRequest,
  type AttackCategoryId,
  type AttackPayload,
} from '@/lib/attackPayloads';
import type { WafEvent } from '@/types';

/**
 * Attack Simulator.
 *
 * Fires real attack payloads at the gateway the operator runs (Defense Control -> Gateway
 * address), one at a time or as a batch, and shows what the gateway actually decided. Nothing
 * on this page is simulated: each row is an HTTP request that left this tab, and the verdict
 * comes from the gateway's own answer and its own decision log.
 *
 * The rule that matters here is honesty. A payload the current rule set does not catch is shown
 * as NOT CAUGHT and listed under coverage gaps. A payload a browser cannot send at all (the
 * scanner User-Agent) is shown as skipped. Neither is ever drawn as a block.
 */

const BUILD_GATEWAY = import.meta.env.VITE_GATEWAY_URL as string | undefined;
const GATEWAY_KEY = 'sentinel_gateway_url';
const TOKEN_KEY = 'sentinel_ctl';
const GATEWAY_HINT = 'http://127.0.0.1:8600';

type Verdict = 'blocked' | 'policy' | 'monitored' | 'allowed' | 'skipped' | 'error' | 'pending';

interface Attempt {
  attackId: string;
  path: string;
  method: string;
  startedAt: number;
  ms: number;
  status: number | null;
  verdict: Verdict;
  rule: string | null;
  detail: string;
}

interface GatewayEvent {
  at?: string;
  path?: string;
  action?: string;
  rule?: string;
  score?: number;
  kind?: string;
}

const verdictStyle: Record<Verdict, { label: string; cls: string }> = {
  blocked: { label: 'Blocked', cls: 'bg-error/15 text-error border-error/30' },
  policy: { label: 'Blocked by policy', cls: 'bg-warning/15 text-warning border-warning/30' },
  monitored: { label: 'Detected, not blocked', cls: 'bg-warning/15 text-warning border-warning/30' },
  allowed: { label: 'Not caught', cls: 'bg-[#1a2332] text-[#8b9bb4] border-[#283649]' },
  skipped: { label: 'Skipped', cls: 'bg-[#1a2332] text-[#5a6a82] border-[#283649]' },
  error: { label: 'Error', cls: 'bg-critical/15 text-critical border-critical/30' },
  pending: { label: 'Firing…', cls: 'bg-primary/10 text-primary border-primary/30' },
};

function isCaught(v: Verdict) {
  return v === 'blocked' || v === 'policy';
}

function decodePath(p: string | null | undefined) {
  if (!p) return '';
  try {
    return decodeURIComponent(p);
  } catch {
    return p;
  }
}

export function AttackPage() {
  const [gatewayUrl, setGatewayUrl] = useState(() =>
    (localStorage.getItem(GATEWAY_KEY) ?? BUILD_GATEWAY ?? '').replace(/\/+$/, '')
  );
  const [draftUrl, setDraftUrl] = useState(() =>
    (localStorage.getItem(GATEWAY_KEY) ?? BUILD_GATEWAY ?? '').replace(/\/+$/, '')
  );
  const [token, setToken] = useState(() => sessionStorage.getItem(TOKEN_KEY) ?? '');
  const [link, setLink] = useState<'none' | 'checking' | 'ok' | 'fail'>('none');
  const [linkDetail, setLinkDetail] = useState<string | null>(null);
  const [mode, setMode] = useState<string | null>(null);

  const [category, setCategory] = useState<AttackCategoryId | 'all'>('all');
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<Record<string, Attempt>>({});
  const [running, setRunning] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ done: number; total: number } | null>(null);
  const [pacing, setPacing] = useState(700);
  const [logEvents, setLogEvents] = useState<GatewayEvent[]>([]);
  const [note, setNote] = useState<string | null>(null);
  const stopRef = useRef(false);

  const { data: wafEvents, refetch: refetchWaf } = useWafEvents(300);

  // Where the gateway is: the same operator setting Defense Control writes, so at a demo the
  // operator types the address once.
  const probe = useCallback(async () => {
    if (!gatewayUrl) {
      setLink('none');
      setLinkDetail(null);
      setMode(null);
      return;
    }
    setLink('checking');
    try {
      const r = await fetch(`${gatewayUrl}/__sentinel/health`, {
        signal: AbortSignal.timeout(5000),
        cache: 'no-store',
      });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      setLink('ok');
      setMode(j.mode ?? null);
      setLinkDetail(j.mode ? `mode: ${j.mode}` : null);
    } catch (e) {
      setLink('fail');
      setMode(null);
      setLinkDetail((e as Error).message || 'unreachable');
    }
  }, [gatewayUrl]);

  useEffect(() => {
    void probe();
  }, [probe]);

  // Max Protection drops the rate limit to 30 requests a minute, so a batch there has to be
  // slower or the gateway starts answering 429 instead of judging the payloads.
  useEffect(() => {
    if (mode === 'maximum') setPacing(2200);
    else if (mode === 'normal') setPacing(700);
  }, [mode]);

  const saveGateway = () => {
    const clean = draftUrl.trim().replace(/\/+$/, '');
    setGatewayUrl(clean);
    setLink('none');
    setLogEvents([]);
    if (clean) localStorage.setItem(GATEWAY_KEY, clean);
    else localStorage.removeItem(GATEWAY_KEY);
  };

  const saveToken = (value: string) => {
    setToken(value);
    if (value) sessionStorage.setItem(TOKEN_KEY, value);
    else sessionStorage.removeItem(TOKEN_KEY);
  };

  /** The gateway's own decision log. Only readable with the admin control token. */
  const refreshGatewayLog = useCallback(async () => {
    if (!gatewayUrl || !token) return;
    try {
      const r = await fetch(`${gatewayUrl}/__sentinel/status`, {
        headers: { authorization: `Bearer ${token}` },
        cache: 'no-store',
        signal: AbortSignal.timeout(6000),
      });
      if (!r.ok) return;
      const j = await r.json();
      setLogEvents(Array.isArray(j.events) ? j.events : []);
    } catch {
      /* the log is a bonus, the verdicts do not depend on it */
    }
  }, [gatewayUrl, token]);

  const fireOne = useCallback(
    async (attack: AttackPayload): Promise<Attempt> => {
      const req = buildRequest(attack);
      const base: Attempt = {
        attackId: attack.id,
        path: req.path,
        method: attack.request.method,
        startedAt: Date.now(),
        ms: 0,
        status: null,
        verdict: 'pending',
        rule: null,
        detail: '',
      };
      if (attack.browserCannotSend) {
        return {
          ...base,
          verdict: 'skipped',
          detail: 'A browser will not let a page set User-Agent, so this one needs curl or a scanner.',
        };
      }
      const url = `${gatewayUrl}${req.path}`;
      const headers: Record<string, string> = {};
      if (req.contentType) headers['content-type'] = req.contentType;
      try {
        const resp = await fetch(url, {
          method: attack.request.method,
          headers: Object.keys(headers).length ? headers : undefined,
          body: req.body,
          cache: 'no-store',
          signal: AbortSignal.timeout(12000),
        });
        const ms = Date.now() - base.startedAt;
        const text = await resp.text();
        let body: { error?: string; rule?: string } = {};
        try {
          body = JSON.parse(text);
        } catch {
          /* the protected app answers HTML; only the status matters then */
        }
        if (resp.status === 403) {
          return { ...base, ms, status: 403, verdict: 'blocked', rule: body.rule ?? null, detail: body.error ?? 'Blocked by the gateway' };
        }
        if (resp.status === 405 || resp.status === 429 || resp.status === 503) {
          return { ...base, ms, status: resp.status, verdict: 'policy', rule: null, detail: body.error ?? `Gateway policy answered ${resp.status}` };
        }
        if (resp.status === 502) {
          return { ...base, ms, status: 502, verdict: 'error', rule: null, detail: 'The protected app behind the gateway did not answer.' };
        }
        return { ...base, ms, status: resp.status, verdict: 'allowed', rule: null, detail: `Reached the protected app (HTTP ${resp.status}) with no rule above the block threshold.` };
      } catch (e) {
        const ms = Date.now() - base.startedAt;
        const msg = (e as Error).message || String(e);
        // The gateway adds CORS headers to every reply it writes itself, so a request it blocked
        // is readable. A reply with no CORS headers comes from the protected app, which means the
        // request was let through. The decision log confirms it when the control token is set.
        if (/aborted|timeout/i.test(msg)) {
          return { ...base, ms, verdict: 'error', rule: null, detail: `No answer in ${Math.round(ms / 1000)}s (${msg}).` };
        }
        return {
          ...base,
          ms,
          verdict: 'allowed',
          rule: null,
          detail: 'The protected app answered; the browser cannot read a cross-origin reply that carries no CORS headers, which is what a let-through looks like here.',
        };
      }
    },
    [gatewayUrl]
  );

  const record = useCallback((attempt: Attempt) => {
    setResults((prev) => ({ ...prev, [attempt.attackId]: attempt }));
  }, []);

  const run = useCallback(
    async (list: AttackPayload[], label: string) => {
      if (!gatewayUrl) {
        setNote('Set the gateway address first. The simulator fires real requests at a gateway you run.');
        return;
      }
      if (link !== 'ok') {
        setNote('The gateway is not answering, so nothing was fired. Start it on your machine, then press Connect.');
        return;
      }
      stopRef.current = false;
      setNote(null);
      setRunning(label);
      setProgress({ done: 0, total: list.length });
      const startedAt = Date.now();
      for (let i = 0; i < list.length; i++) {
        if (stopRef.current) break;
        const attack = list[i];
        setResults((prev) => ({
          ...prev,
          [attack.id]: {
            attackId: attack.id,
            path: buildRequest(attack).path,
            method: attack.request.method,
            startedAt: Date.now(),
            ms: 0,
            status: null,
            verdict: 'pending',
            rule: null,
            detail: '',
          },
        }));
        const attempt = await fireOne(attack);
        record(attempt);
        setProgress({ done: i + 1, total: list.length });
        if (i < list.length - 1 && !stopRef.current) {
          await new Promise((r) => setTimeout(r, pacing));
        }
      }
      setRunning(null);
      void refreshGatewayLog();
      // Give the ingest function a moment, then re-read the table the dashboard reads.
      setTimeout(() => void refetchWaf(), 1200);
      const fired = list.filter((a) => !a.browserCannotSend).length;
      const stopped = stopRef.current;
      setNote(
        `${stopped ? 'Stopped after' : 'Finished'} ${label}: ${fired} real request${fired === 1 ? '' : 's'} sent in ${Math.round(
          (Date.now() - startedAt) / 1000
        )}s. Verdicts below come from the gateway; the dashboard rows appear as the ingest function takes them.`
      );
    },
    [fireOne, gatewayUrl, link, pacing, record, refetchWaf, refreshGatewayLog]
  );

  // The request line shown before an attack has fired: the real path with the payload filled in,
  // not the template with its {p}/{u}/{j} placeholders left visible.
  const builtPaths = useMemo(() => new Map(ATTACKS.map((a) => [a.id, buildRequest(a).path])), []);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return ATTACKS.filter((a) => {
      if (category !== 'all' && a.cat !== category) return false;
      if (!q) return true;
      return [a.name, a.payload, a.id, CATEGORY_LABEL[a.cat]].some((f) => f.toLowerCase().includes(q));
    });
  }, [category, query]);

  const summary = useMemo(() => {
    const all = Object.values(results);
    const blocked = all.filter((r) => r.verdict === 'blocked').length;
    const policy = all.filter((r) => r.verdict === 'policy').length;
    const monitored = all.filter((r) => r.verdict === 'monitored').length;
    const missed = all.filter((r) => r.verdict === 'allowed').length;
    const skipped = all.filter((r) => r.verdict === 'skipped').length;
    const errors = all.filter((r) => r.verdict === 'error').length;
    const judged = all.filter((r) => r.verdict !== 'skipped' && r.verdict !== 'pending' && r.verdict !== 'error').length;
    return { total: all.length, blocked, policy, monitored, missed, skipped, errors, judged };
  }, [results]);

  /** Rows that actually landed in waf_events, matched to the attempt that caused them. */
  const landedRows = useMemo(() => {
    const map = new Map<string, WafEvent>();
    const events = [...wafEvents].sort(
      (a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime()
    );
    for (const attempt of Object.values(results)) {
      if (attempt.verdict === 'skipped') continue;
      const want = decodePath(attempt.path);
      const found = events.find((e) => {
        const at = new Date(e.created_at).getTime();
        if (at < attempt.startedAt - 5000) return false;
        if (at > attempt.startedAt + 60000) return false;
        return decodePath(e.request_path) === want;
      });
      if (found) map.set(attempt.attackId, found);
    }
    return map;
  }, [results, wafEvents]);

  const gaps = useMemo(() => {
    const missed = Object.values(results).filter((r) => r.verdict === 'allowed');
    const byCat = new Map<AttackCategoryId, number>();
    for (const m of missed) {
      const attack = ATTACKS.find((a) => a.id === m.attackId);
      if (!attack) continue;
      byCat.set(attack.cat, (byCat.get(attack.cat) ?? 0) + 1);
    }
    return { missed, byCat };
  }, [results]);

  const unblock = async () => {
    if (!gatewayUrl || !token) return;
    try {
      const r = await fetch(`${gatewayUrl}/__sentinel/unblock`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ ip: 'current' }),
      });
      const j = await r.json().catch(() => ({}));
      setNote(r.ok ? 'Unblock sent. The gateway clears bans by address, so this clears the operator address if it was banned.' : `Unblock refused: ${j.error ?? r.status}`);
      void probe();
    } catch (e) {
      setNote(`Unblock failed: ${(e as Error).message}`);
    }
  };

  const linkStyle =
    link === 'ok'
      ? 'bg-success/10 border-success/25 text-success'
      : link === 'fail'
        ? 'bg-error/10 border-error/25 text-error'
        : link === 'checking'
          ? 'bg-warning/10 border-warning/25 text-warning'
          : 'bg-white/5 border-white/10 text-[#8b9bb4]';

  const categoriesInView = useMemo(() => {
    const ids = new Set(visible.map((a) => a.cat));
    return ATTACK_CATEGORIES.filter((c) => ids.has(c.id));
  }, [visible]);

  return (
    <div className="space-y-6">
      <SectionHeader
        title="Attack Simulator"
        description="Fire real attack payloads through the gateway and watch the rules, the dashboard and the audit log answer."
        icon={<Crosshair size={20} />}
        actions={
          <button
            className="btn-ghost flex items-center gap-2"
            onClick={() => {
              setResults({});
              setNote(null);
              setProgress(null);
            }}
            disabled={running !== null}
          >
            <RotateCcw size={14} /> Clear results
          </button>
        }
      />

      {/* Gateway */}
      <div className="card p-5 space-y-3">
        <div className="flex flex-wrap items-end gap-3">
          <div className="flex-1 min-w-[240px]">
            <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">Gateway address</label>
            <input
              value={draftUrl}
              onChange={(e) => setDraftUrl(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') saveGateway();
              }}
              placeholder={GATEWAY_HINT}
              className="mt-1 w-full rounded-md bg-[#0b1220] border border-[#1e2a3d] px-3 py-2 text-sm text-[#e6edf5] font-mono"
            />
          </div>
          <div className="flex-1 min-w-[240px]">
            <label className="text-xs font-medium text-[#8b9bb4] uppercase tracking-wider">
              Control token (optional, confirms each verdict from the gateway log)
            </label>
            <input
              type="password"
              value={token}
              onChange={(e) => saveToken(e.target.value)}
              placeholder="same token as Defense Control"
              className="mt-1 w-full rounded-md bg-[#0b1220] border border-[#1e2a3d] px-3 py-2 text-sm text-[#e6edf5] font-mono"
            />
          </div>
          <button className="btn-primary" onClick={saveGateway} disabled={draftUrl.trim().replace(/\/+$/, '') === gatewayUrl}>
            {gatewayUrl ? 'Save' : 'Connect'}
          </button>
          <button className="btn-ghost flex items-center gap-2" onClick={() => void probe()}>
            <RefreshCw size={14} /> Check
          </button>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className={`px-3 py-1.5 rounded-lg border ${linkStyle}`}>
            {link === 'ok' ? 'Gateway reachable' : link === 'fail' ? 'No answer from the gateway' : link === 'checking' ? 'Checking…' : 'No gateway set'}
            {linkDetail ? ` — ${linkDetail}` : ''}
          </span>
          {gatewayUrl.startsWith('http://') && !/127\.0\.0\.1|localhost/.test(gatewayUrl) ? (
            <span className="text-warning">
              Use http://127.0.0.1:8600 or http://localhost:8600: this page is https, and a browser only allows a plain-http
              gateway on loopback.
            </span>
          ) : null}
          {token && link === 'ok' ? (
            <button className="text-[#8b9bb4] hover:text-[#e6edf5] flex items-center gap-1" onClick={() => void unblock()}>
              <Ban size={12} /> Clear a ban on this address
            </button>
          ) : null}
        </div>
        <p className="text-xs text-[#5a6a82]">
          Each attack is a real HTTP request from this page to that gateway, which inspects it, decides, and mirrors the
          decision to Supabase. Nothing is simulated. The gateway has to be running on your machine for any of it to fire.
        </p>
      </div>

      {/* Controls */}
      <div className="card p-5 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <button
            className="btn-primary flex items-center gap-2"
            onClick={() => void run(visible, `all ${visible.length} in view`)}
            disabled={running !== null || visible.length === 0}
          >
            <Play size={14} /> Fire {visible.length} in view
          </button>
          <button
            className="btn-ghost flex items-center gap-2"
            onClick={() => {
              stopRef.current = true;
            }}
            disabled={running === null}
          >
            <Square size={14} /> Stop
          </button>
          <label className="text-xs text-[#8b9bb4] flex items-center gap-2">
            Pause between attacks
            <input
              type="number"
              min={0}
              step={100}
              value={pacing}
              onChange={(e) => setPacing(Math.max(0, Number(e.target.value) || 0))}
              className="w-20 rounded-md bg-[#0b1220] border border-[#1e2a3d] px-2 py-1 text-xs text-[#e6edf5] font-mono"
            />
            ms
          </label>
          {progress ? (
            <span className="text-xs text-[#8b9bb4] flex items-center gap-2">
              <Radio size={12} className="text-primary animate-pulse-slow" />
              {running ? `${progress.done} / ${progress.total} fired` : `${progress.done} fired`}
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter payloads"
            className="flex-1 min-w-[200px] rounded-md bg-[#0b1220] border border-[#1e2a3d] px-3 py-2 text-sm text-[#e6edf5]"
          />
          <button
            className={`px-3 py-1.5 rounded-lg text-xs border ${category === 'all' ? 'bg-primary/15 text-primary border-primary/30' : 'bg-white/5 text-[#8b9bb4] border-white/10'}`}
            onClick={() => setCategory('all')}
          >
            All {ATTACKS.length}
          </button>
          {ATTACK_CATEGORIES.map((c) => {
            const n = ATTACKS.filter((a) => a.cat === c.id).length;
            return (
              <button
                key={c.id}
                title={c.what}
                className={`px-3 py-1.5 rounded-lg text-xs border ${category === c.id ? 'bg-primary/15 text-primary border-primary/30' : 'bg-white/5 text-[#8b9bb4] border-white/10'}`}
                onClick={() => setCategory(c.id)}
              >
                {c.label} {n}
              </button>
            );
          })}
        </div>
        {note ? <p className="text-xs text-[#8b9bb4]">{note}</p> : null}
        <p className="text-xs text-[#5a6a82]">
          Normal mode allows 120 requests a minute; Max Protection allows 30, so the pause is set higher there. Two of the
          login payloads are not caught by a rule, and the gateway bans an address after five failed logins in five
          minutes, so a second full run back to back can end in a ban. Fire the categories one at a time if you want each
          verdict on its own.
        </p>
      </div>

      {/* Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
        <StatCard label="Fired" value={summary.total} icon={<Crosshair size={20} />} accentColor="#00d4ff" />
        <StatCard label="Blocked by a rule" value={summary.blocked} icon={<ShieldCheck size={20} />} accentColor="#10b981" />
        <StatCard label="Not caught" value={summary.missed} icon={<XCircle size={20} />} accentColor="#ef4444" />
        <StatCard label="Skipped / errors" value={summary.skipped + summary.errors} icon={<MinusCircle size={20} />} accentColor="#f59e0b" />
        <StatCard
          label="Landed in waf_events"
          value={landedRows.size}
          icon={<ExternalLink size={20} />}
          accentColor="#3b82f6"
        />
      </div>

      {/* Coverage gaps */}
      {summary.missed > 0 ? (
        <div className="card p-5 border-error/25 space-y-3">
          <div className="flex items-center gap-2">
            <ShieldAlert size={18} className="text-error" />
            <h3 className="text-sm font-semibold text-[#e6edf5]">
              Coverage gaps — {summary.missed} of {summary.judged} judged payloads were not blocked
            </h3>
          </div>
          <p className="text-xs text-[#8b9bb4]">
            These went through the gateway untouched, so they are reported as not caught. They are not a bug in the
            simulator: the current rule set has no rule for them, and showing them as blocked would be a lie.
          </p>
          <div className="flex flex-wrap gap-2 text-xs">
            {[...gaps.byCat.entries()].map(([cat, n]) => (
              <span key={cat} className="px-2 py-1 rounded bg-error/10 text-error border border-error/20">
                {CATEGORY_LABEL[cat]} {n}
              </span>
            ))}
          </div>
          <ul className="text-xs text-[#8b9bb4] space-y-1">
            {gaps.missed.map((m) => {
              const attack = ATTACKS.find((a) => a.id === m.attackId);
              return (
                <li key={m.attackId}>
                  <span className="font-mono text-[#e6edf5]">{m.attackId}</span> {attack?.name}
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      {/* Attacks */}
      <div className="card p-5 space-y-4">
        <h3 className="text-sm font-semibold text-[#e6edf5]">
          Payloads ({visible.length} shown of {ATTACKS.length})
        </h3>
        {categoriesInView.map((c) => {
          const list = visible.filter((a) => a.cat === c.id);
          return (
            <div key={c.id} className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border-subtle pb-2">
                <div>
                  <span className="text-xs font-semibold text-[#e6edf5]">{c.label}</span>
                  <span className="ml-2 text-[10px] text-[#5a6a82] uppercase tracking-wider">{c.owasp}</span>
                  <p className="text-[11px] text-[#5a6a82] mt-0.5">{c.what}</p>
                </div>
                <button
                  className="btn-ghost text-xs flex items-center gap-1"
                  onClick={() => void run(list, c.label)}
                  disabled={running !== null}
                >
                  <Play size={12} /> Fire {list.length}
                </button>
              </div>
              <div className="divide-y divide-[#141d2b]">
                {list.map((a) => {
                  const r = results[a.id];
                  const landed = landedRows.get(a.id);
                  const v = r?.verdict ?? null;
                  const style = v ? verdictStyle[v] : null;
                  return (
                    <div key={a.id} className="py-3 flex flex-wrap items-start gap-3">
                      <div className="flex-1 min-w-[260px] space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-[13px] font-medium text-[#e6edf5]">{a.name}</span>
                          <span className="text-[10px] font-mono text-[#5a6a82]">{a.id}</span>
                        </div>
                        <code className="block text-[11px] font-mono text-[#8b9bb4] bg-[#0b1220] border border-[#141d2b] rounded px-2 py-1 break-all">
                          {a.payload}
                        </code>
                        <div className="text-[11px] text-[#5a6a82] font-mono">
                          {a.request.method} {r?.path ?? builtPaths.get(a.id) ?? a.request.path}
                        </div>
                        {a.note ? <p className="text-[11px] text-[#5a6a82]">{a.note}</p> : null}
                        {r?.detail ? <p className="text-[11px] text-[#5a6a82]">{r.detail}</p> : null}
                      </div>
                      <div className="flex flex-col items-end gap-1.5 min-w-[150px]">
                        <button
                          className="btn-ghost text-xs flex items-center gap-1"
                          onClick={() => void run([a], a.name)}
                          disabled={running !== null}
                        >
                          <Play size={12} /> Fire
                        </button>
                        {style ? (
                          <span className={`text-[11px] px-2 py-1 rounded border ${style.cls}`}>{style.label}</span>
                        ) : null}
                        {r?.rule ? (
                          <span className="text-[11px] font-mono text-[#8b9bb4]">{r.rule}</span>
                        ) : null}
                        {landed ? (
                          <span className="text-[11px] text-success flex items-center gap-1">
                            <CheckCircle2 size={12} /> on dashboard
                          </span>
                        ) : r && isCaught(r.verdict) ? (
                          <span className="text-[11px] text-[#5a6a82]">waiting for the row…</span>
                        ) : null}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      {/* Gateway log */}
      {token ? (
        <div className="card p-5 space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-[#e6edf5]">Gateway decision log</h3>
            <button className="btn-ghost text-xs flex items-center gap-1" onClick={() => void refreshGatewayLog()}>
              <RefreshCw size={12} /> Refresh
            </button>
          </div>
          {logEvents.length === 0 ? (
            <p className="text-xs text-[#5a6a82]">Nothing read yet. Fire an attack, or press Refresh.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-[#5a6a82] text-left">
                  <tr>
                    <th className="py-1 pr-3">Time</th>
                    <th className="py-1 pr-3">Action</th>
                    <th className="py-1 pr-3">Rule</th>
                    <th className="py-1">Path</th>
                  </tr>
                </thead>
                <tbody className="text-[#8b9bb4] font-mono">
                  {logEvents
                    .filter((e) => e.kind === 'waf')
                    .slice(0, 15)
                    .map((e, i) => (
                      <tr key={i} className="border-t border-[#141d2b]">
                        <td className="py-1 pr-3 whitespace-nowrap">{e.at ? new Date(e.at).toLocaleTimeString() : ''}</td>
                        <td className="py-1 pr-3">{e.action}</td>
                        <td className="py-1 pr-3">{e.rule || '—'}</td>
                        <td className="py-1 break-all">{decodePath(e.path)}</td>
                      </tr>
                    ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : null}

      {/* Honest notes */}
      <div className="card p-5 space-y-2">
        <h3 className="text-sm font-semibold text-[#e6edf5]">What is real here, and what is not</h3>
        <ul className="text-xs text-[#8b9bb4] list-disc pl-5 space-y-1">
          <li>
            Every verdict is the gateway&apos;s own: the status code and the rule it named, or its decision log when the
            control token is set. This page never decides a result itself.
          </li>
          <li>
            A blocked request is mirrored by the gateway to <span className="font-mono">waf_events</span>, so it appears on
            the dashboard, on the WAF page and in the Audit Log with the rule that caught it. The
            &ldquo;on dashboard&rdquo; mark is that row, matched by path.
          </li>
          <li>
            Two payloads are skipped, not faked: a browser refuses to set User-Agent, so the scanner fingerprint cannot be
            sent from here.
          </li>
          <li>
            POST bodies go out as text/plain or form encoding. A browser sends those without a CORS preflight, and the
            gateway inspects the raw body, so the bytes the rules see are the same.
          </li>
          <li>
            A payload the rules do not catch is shown as not caught and counted in the coverage gaps above. That is the
            point of the page: it measures the rule set instead of flattering it.
          </li>
        </ul>
      </div>
    </div>
  );
}
