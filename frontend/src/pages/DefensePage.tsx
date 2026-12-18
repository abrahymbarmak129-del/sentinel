import { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, Power, Shield, ShieldAlert, Ban, RefreshCw } from 'lucide-react';
import { SectionHeader } from '@/components/SectionHeader';

type Mode = 'normal' | 'maximum' | 'emergency';
interface Status {
  mode: Mode; changedAt: string; stats: Record<string, number>;
  blocked_ips: { ip: string; reason: string; source: string; until: number }[];
  pending: { id: string; target: string; attack: string; analysis: string }[];
  events: Record<string, any>[];
}

// A deployed console is opened by someone sitting at their own machine, so the localhost
// fallback is a dead target there. Track whether the build actually named a gateway and say so
// on the page instead of leaving a token box that cannot work.
const CONFIGURED_GATEWAY = import.meta.env.VITE_GATEWAY_URL as string | undefined;
const GATEWAY = CONFIGURED_GATEWAY ?? 'http://127.0.0.1:8600';

const MODES: { id: Mode; label: string; desc: string; color: string; icon: JSX.Element }[] = [
  { id: 'normal', label: 'Normal', desc: 'Standard rules. Restores the protected app after an emergency.', color: '#22c55e', icon: <Shield size={22} /> },
  { id: 'maximum', label: 'Max Protection', desc: 'Strictest rules: low block threshold, tight rate limits, auto IP ban, ML threshold 0.5.', color: '#f59e0b', icon: <ShieldAlert size={22} /> },
  { id: 'emergency', label: 'Emergency', desc: 'Shuts the protected app down completely (all requests get 503).', color: '#ef4444', icon: <Power size={22} /> },
];

export function DefensePage() {
  const [token, setToken] = useState(() => sessionStorage.getItem('sentinel_ctl') ?? '');
  const [status, setStatus] = useState<Status | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const call = useCallback(async (path: string, body?: unknown) => {
    const r = await fetch(`${GATEWAY}/__sentinel/${path}`, {
      method: body ? 'POST' : 'GET',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
    return j;
  }, [token]);

  const refresh = useCallback(async () => {
    if (!token) return;
    try { setStatus(await call('status')); setError(null); } catch (e) { setError((e as Error).message); }
  }, [call, token]);

  useEffect(() => { refresh(); const t = setInterval(refresh, 3000); return () => clearInterval(t); }, [refresh]);

  async function setMode(mode: Mode) {
    if (mode === 'emergency' && !window.confirm('Emergency mode shuts the protected app down completely. Continue?')) return;
    setBusy(true);
    try { await call('mode', { mode }); await refresh(); } catch (e) { setError((e as Error).message); }
    setBusy(false);
  }
  async function act(path: string, body: unknown) { try { await call(path, body); await refresh(); } catch (e) { setError((e as Error).message); } }

  return (
    <div className="space-y-6">
      <SectionHeader title="Defense Control" description={`Gateway: ${GATEWAY}. Switch protection mode, review bans and approve pending responses.`} icon={<ShieldCheck size={20} />}
        actions={<button className="btn-primary flex items-center gap-2" onClick={refresh}><RefreshCw size={14} /> Refresh</button>} />

      {!CONFIGURED_GATEWAY && (
        <div className="card p-5 border-warning/30">
          <p className="text-sm font-semibold text-warning">No gateway is configured in this build</p>
          <p className="text-xs text-[#8b9bb4] mt-1">
            This bundle was built without VITE_GATEWAY_URL, so there is no gateway to control from
            here: the fallback address (127.0.0.1:8600) is the machine of whoever opened the page.
            The WAF page and the audit log still show everything the gateway has already recorded.
            To drive a live gateway, build with VITE_GATEWAY_URL set to its URL.
          </p>
        </div>
      )}

      {!status && (
        <div className="card p-5 space-y-3">
          <p className="text-sm text-[#8b9bb4]">Enter the gateway control token (kept in this browser tab only).</p>
          <input type="password" value={token} onChange={(e) => { setToken(e.target.value); sessionStorage.setItem('sentinel_ctl', e.target.value); }} className="w-full rounded-md bg-[#0b1220] border border-[#1e2a3d] px-3 py-2 text-sm text-[#e6edf5]" placeholder="Control token" />
          {error && <p className="text-sm text-red-400">{error}</p>}
        </div>
      )}

      {status && (
        <>
          <div className="grid gap-4 md:grid-cols-3">
            {MODES.map((m) => {
              const active = status.mode === m.id;
              return (
                <button key={m.id} disabled={busy} onClick={() => setMode(m.id)} className="card p-5 text-left transition" style={{ borderColor: active ? m.color : undefined, boxShadow: active ? `0 0 0 2px ${m.color}66` : undefined }}>
                  <div className="flex items-center gap-3 mb-2" style={{ color: m.color }}>{m.icon}<span className="text-lg font-bold">{m.label}</span>{active && <span className="ml-auto text-xs uppercase tracking-wider">active</span>}</div>
                  <p className="text-sm text-[#8b9bb4]">{m.desc}</p>
                </button>
              );
            })}
          </div>
          {error && <p className="text-sm text-red-400">{error}</p>}

          <div className="grid gap-4 grid-cols-2 md:grid-cols-5">
            {Object.entries(status.stats).map(([k, v]) => (
              <div key={k} className="card p-4"><div className="text-2xl font-bold text-[#e6edf5]">{v}</div><div className="text-xs uppercase tracking-wider text-[#8b9bb4]">{k.replace(/_/g, ' ')}</div></div>
            ))}
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <div className="card p-5">
              <h3 className="font-semibold text-[#e6edf5] mb-3 flex items-center gap-2"><Ban size={16} /> Banned IPs ({status.blocked_ips.length})</h3>
              {status.blocked_ips.length === 0 && <p className="text-sm text-[#8b9bb4]">None.</p>}
              <ul className="space-y-2 max-h-64 overflow-y-auto">
                {status.blocked_ips.map((b) => (
                  <li key={b.ip} className="flex items-center justify-between text-sm"><span className="text-[#e6edf5]">{b.ip} <span className="text-[#8b9bb4]">({b.source}) {b.reason}</span></span>
                    <button className="text-xs text-primary" onClick={() => act('unblock', { ip: b.ip })}>Unblock</button></li>
                ))}
              </ul>
            </div>
            <div className="card p-5">
              <h3 className="font-semibold text-[#e6edf5] mb-3">Pending responses (need approval) ({status.pending.length})</h3>
              {status.pending.length === 0 && <p className="text-sm text-[#8b9bb4]">None.</p>}
              <ul className="space-y-3 max-h-64 overflow-y-auto">
                {status.pending.map((p) => (
                  <li key={p.id} className="text-sm"><div className="text-[#e6edf5]">block_ip {p.target} <span className="text-[#8b9bb4]">({p.attack})</span></div>
                    <div className="text-xs text-[#8b9bb4]">{p.analysis}</div>
                    <button className="text-xs text-primary mt-1" onClick={() => act('approve', { id: p.id })}>Approve ban</button></li>
                ))}
              </ul>
            </div>
          </div>

          <div className="card p-5">
            <h3 className="font-semibold text-[#e6edf5] mb-3">Live decisions</h3>
            <div className="max-h-96 overflow-y-auto text-xs font-mono space-y-1">
              {status.events.map((e) => (
                <div key={e.id} className="text-[#8b9bb4]">
                  <span className="text-[#5f6f89]">{String(e.at).slice(11, 19)}</span>{' '}
                  <span style={{ color: e.action === 'blocked' || e.action === 'banned' ? '#ef4444' : e.kind === 'decision' ? '#60a5fa' : '#8b9bb4' }}>
                    {e.kind === 'waf' && `${e.action} ${e.ip} ${e.method} ${String(e.path).slice(0, 60)} [${e.rule}]`}
                    {e.kind === 'decision' && `analysis(${e.analysis?.source}) ${e.ip} ${e.attack}: ${e.analysis?.recommended_action} via ${e.automation?.via} -> ${e.enforced}`}
                    {e.kind === 'ml' && `ml ${e.ip} ${e.label} (${e.confidence})${e.acted ? ' ACTED' : ''}`}
                    {e.kind === 'mode' && `mode ${e.from} -> ${e.to}`}
                    {['approval', 'unblock'].includes(e.kind) && `${e.kind} ${e.target ?? e.ip ?? ''}`}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
