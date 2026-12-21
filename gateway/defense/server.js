// Sentinel Defense Gateway: WAF + firewall + modes + ML/LLM/automation pipeline, in front of a protected app.
import http from 'node:http';
import fs from 'node:fs';
import { inspect } from './waf.js';
import { analyze } from './analyst.js';
import { submit, newEventId } from './automation.js';
import { labRoute, LAB_ENABLED, labReady } from './lab.js';

const PORT = Number(process.env.PORT || process.env.GATEWAY_PORT || 8600);
const HOST = process.env.PORT ? '0.0.0.0' : '127.0.0.1';
const TARGET = new URL(process.env.TARGET_URL || 'http://127.0.0.1:8700');
const CLASSIFIER_URL = process.env.CLASSIFIER_URL || 'http://127.0.0.1:8601';
const CONTROL_TOKEN = process.env.CONTROL_TOKEN || '';
// Role-tied control auth: CONTROL_TOKENS is a JSON map of token -> role ('admin' | 'analyst' | 'viewer').
// The plain CONTROL_TOKEN still works and counts as 'admin' (local single-operator default).
// Mode changes, approvals and unblocks need the admin role; status and the flow intake need any valid token.
const CONTROL_TOKENS = (() => { try { return JSON.parse(process.env.CONTROL_TOKENS || '{}'); } catch { return {}; } })();
const ALLOW_TEST_IP = process.env.ALLOW_TEST_IP === '1';
const INGEST_URL = process.env.INGEST_URL || '';
const INGEST_TOKEN = process.env.INGEST_TOKEN || '';
const LOG = process.env.EVENT_LOG || '/tmp/sentinel-events.jsonl';
// A hosted instance is a public address, and public addresses get scanned. Mirroring every bot's
// blocked probe into the dashboard would bury the demo's own events, so a hosted build can mirror
// only what came over loopback: the lab's own runs. The blocks still happen and are still logged.
const MIRROR_ONLY_LOOPBACK = process.env.MIRROR_ONLY_LOOPBACK === '1';
const isLoopback = (ip) => /^(::1|::ffff:127\.|127\.)/.test(String(ip ?? ''));
const CORS = { 'access-control-allow-origin': process.env.CORS_ORIGIN || '*', 'access-control-allow-headers': 'content-type, authorization', 'access-control-allow-methods': 'GET, POST, OPTIONS' };

// The Supabase mirror is optional, but a missing setting used to fail in silence: the gateway
// blocked correctly, the events stayed in the local JSONL, and the dashboard kept showing the
// rows it already had. Say the state out loud at boot and on every failure.
if (!INGEST_URL) {
  console.warn('[sentinel] INGEST_URL is not set: WAF events stay in ' + LOG + ' and never reach Supabase.');
  console.warn('[sentinel] Fix: put INGEST_URL=…/functions/v1/ingest and INGEST_TOKEN=<service_role key> in gateway/.env.local, then restart.');
} else if (!INGEST_TOKEN) {
  console.warn('[sentinel] INGEST_URL is set but INGEST_TOKEN is empty: every mirror call will be rejected with 401.');
} else {
  console.log('[sentinel] Mirroring WAF events to ' + INGEST_URL);
}

// Policy per mode. "maximum" = everything at the strictest setting.
export const POLICY = {
  normal:    { blockScore: 70, ratePerMin: 120, loginFails: 5, autoBanDetections: 0, mlConfidence: 0.90, banMinutes: 15, allowedMethods: null },
  maximum:   { blockScore: 30, ratePerMin: 30,  loginFails: 3, autoBanDetections: 1, mlConfidence: 0.50, banMinutes: 60, allowedMethods: ['GET', 'POST', 'HEAD', 'OPTIONS'] },
  emergency: { blockScore: 0 },
};
const state = { mode: 'normal', changedAt: new Date().toISOString(), blocked: new Map(), rate: new Map(), loginFails: new Map(), detections: new Map(), events: [], pending: [], stats: { total: 0, allowed: 0, blocked: 0, monitored: 0, emergency_rejected: 0, ip_bans: 0 } };

const now = () => Date.now();

// A swallowed mirror error is how the counter went quiet for six days. One warning a minute
// is enough to see it without flooding the console during a flood test.
let lastMirrorWarn = 0;
function mirrorFailed(route, detail) {
  const t = Date.now();
  if (t - lastMirrorWarn < 60000) return;
  lastMirrorWarn = t;
  console.warn('[sentinel] Supabase mirror failed on /' + route + ' (' + detail + '). The event is still in ' + LOG + '.');
}
const mirrorOk = (route) => (r) => { if (!r.ok) mirrorFailed(route, 'HTTP ' + r.status); };
const mirrorDown = (route) => (e) => mirrorFailed(route, String(e && e.message ? e.message : e));

function log(ev) {
  const e = { id: newEventId(), at: new Date().toISOString(), mode: state.mode, ...ev };
  state.events.unshift(e); state.events.length = Math.min(state.events.length, 500);
  try { fs.appendFileSync(LOG, JSON.stringify(e) + '\n'); } catch {}
  if (INGEST_URL && ev.kind === 'waf' && ev.action && (!MIRROR_ONLY_LOOPBACK || isLoopback(ev.ip))) {
    const sev = ev.score >= 90 ? 'critical' : ev.score >= 60 ? 'high' : 'medium';
    const hdrs = { 'content-type': 'application/json', authorization: 'Bearer ' + INGEST_TOKEN };
    const path = String(ev.path ?? '').slice(0, 500);
    fetch(INGEST_URL + '/waf-event', { method: 'POST', headers: hdrs, body: JSON.stringify({ request_method: ev.method, request_path: path, source_ip: ev.ip, rule_name: ev.rule, action_taken: ev.action === 'banned' ? 'blocked' : ev.action, severity: sev }) }).then(mirrorOk('waf-event')).catch(mirrorDown('waf-event'));
    const cat = /^SQLI/i.test(ev.rule || '') ? 'sql_injection' : 'other';
    fetch(INGEST_URL + '/security-event', { method: 'POST', headers: hdrs, body: JSON.stringify({ source: 'sentinel_waf', attack_category: cat, severity: sev, source_ip: ev.ip, target_resource: path, description: 'WAF block: ' + (ev.rule || 'unknown rule'), raw_payload: { method: ev.method, action: ev.action, rule: ev.rule } }) }).then(mirrorOk('security-event')).catch(mirrorDown('security-event'));
  }
  return e;
}
function clientIp(req) { const t = req.headers['x-sentinel-test-ip']; if (ALLOW_TEST_IP && t) return String(t); return req.socket.remoteAddress ?? 'unknown'; }
function isBanned(ip) { const b = state.blocked.get(ip); if (!b) return null; if (b.until && b.until < now()) { state.blocked.delete(ip); return null; } return b; }
function ban(ip, reason, source) {
  const p = POLICY[state.mode === 'emergency' ? 'maximum' : state.mode];
  state.blocked.set(ip, { reason, source, at: new Date().toISOString(), until: now() + p.banMinutes * 60000 }); state.stats.ip_bans++;
  if (INGEST_URL) fetch(INGEST_URL + '/blocked-ip', { method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + INGEST_TOKEN }, body: JSON.stringify({ ip_address: ip, reason, blocked_by: 'sentinel_gateway' }) }).catch(() => {});
}
function bump(map, ip, windowMs) { const t = now(); const a = (map.get(ip) ?? []).filter((x) => t - x < windowMs); a.push(t); map.set(ip, a); return a.length; }

// Full pipeline for a detection: analysis (LLM step) -> automation intake -> enforcement decision.
async function pipeline(det) {
  const analysis = await analyze(det);
  const eventId = newEventId();
  let auto;
  try { auto = await submit({ response_type: analysis.recommended_action, event_id: eventId, target: det.source_ip, details: { attack: det.attack, detector: det.detector, rule: det.rule ?? null, confidence: det.confidence ?? null, analysis: analysis.summary } }); }
  catch (e) { auto = { error: String(e.message ?? e) }; }
  const p = POLICY[state.mode] ?? POLICY.maximum;
  const count = bump(state.detections, det.source_ip, 10 * 60000);
  // Enforcement: the request itself is already blocked inline. IP ban is automatic only when policy says so
  // (maximum mode, or high-confidence ML flow); otherwise it stays 'pending' until an admin approves it.
  let enforced = 'none';
  if (analysis.recommended_action === 'block_ip' && (det.detector === 'ml-flow' || (p.autoBanDetections && count >= p.autoBanDetections))) { ban(det.source_ip, `${det.attack} via ${det.detector}`, 'auto'); enforced = 'ip_banned'; }
  else if (analysis.recommended_action === 'block_ip') { state.pending.unshift({ id: eventId, at: new Date().toISOString(), response_type: 'block_ip', target: det.source_ip, attack: det.attack, status: 'pending', analysis: analysis.summary }); state.pending.length = Math.min(state.pending.length, 200); enforced = 'pending_approval'; }
  log({ kind: 'decision', ip: det.source_ip, attack: det.attack, detector: det.detector, analysis, automation: { via: auto.via, id: auto.id ?? null, http: auto.http ?? null, error: auto.error ?? null }, enforced });
}

function send(res, code, obj, extra = {}) { const b = JSON.stringify(obj); res.writeHead(code, { 'content-type': 'application/json', ...CORS, ...extra }); res.end(b); }
function readBody(req, max = 1 << 20) { return new Promise((r) => { let b = ''; req.on('data', (d) => { b += d; if (b.length > max) req.destroy(); }); req.on('end', () => r(b)); }); }
function authRole(req) {
  const h = req.headers.authorization ?? '';
  if (!h.startsWith('Bearer ')) return null;
  const t = h.slice(7);
  if (CONTROL_TOKEN && t === CONTROL_TOKEN) return 'admin';
  return CONTROL_TOKENS[t] ?? null;
}

async function control(req, res, u) {
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  if (u.pathname === '/__sentinel/health') return send(res, 200, { ok: true, mode: state.mode });
  const role = authRole(req);
  if (!role) return send(res, 401, { error: 'control token required' });
  const adminOnly = u.pathname === '/__sentinel/mode' || u.pathname === '/__sentinel/approve' || u.pathname === '/__sentinel/unblock';
  if (adminOnly && role !== 'admin') return send(res, 403, { error: 'admin role required for this action', role });
  if (u.pathname === '/__sentinel/status') return send(res, 200, { mode: state.mode, changedAt: state.changedAt, policy: POLICY[state.mode], stats: state.stats, blocked_ips: [...state.blocked].map(([ip, b]) => ({ ip, ...b })), pending: state.pending.filter((p) => p.status === 'pending'), events: state.events.slice(0, 100) });
  if (u.pathname === '/__sentinel/mode' && req.method === 'POST') {
    let m; try { m = JSON.parse(await readBody(req)).mode; } catch {}
    if (!['normal', 'maximum', 'emergency'].includes(m)) return send(res, 400, { error: 'mode must be normal | maximum | emergency' });
    const prev = state.mode; state.mode = m; state.changedAt = new Date().toISOString();
    log({ kind: 'mode', from: prev, to: m, by_role: role });
    return send(res, 200, { mode: m, changedAt: state.changedAt });
  }
  if (u.pathname === '/__sentinel/approve' && req.method === 'POST') {
    let id; try { id = JSON.parse(await readBody(req)).id; } catch {}
    const p = state.pending.find((x) => x.id === id && x.status === 'pending');
    if (!p) return send(res, 404, { error: 'no such pending response' });
    p.status = 'executed'; ban(p.target, `approved: ${p.attack}`, 'admin'); log({ kind: 'approval', id, target: p.target, by_role: role });
    return send(res, 200, { ok: true, banned: p.target });
  }
  if (u.pathname === '/__sentinel/unblock' && req.method === 'POST') {
    let ip; try { ip = JSON.parse(await readBody(req)).ip; } catch {}
    state.blocked.delete(ip); state.detections.delete(ip); state.rate.delete(ip); state.loginFails.delete(ip); log({ kind: 'unblock', ip });
    return send(res, 200, { ok: true });
  }
  if (u.pathname === '/__sentinel/flow' && req.method === 'POST') {
    // Network-flow detections (e.g. CICFlowMeter output from a sensor) -> trained model -> pipeline.
    let d; try { d = JSON.parse(await readBody(req)); } catch { return send(res, 400, { error: 'bad json' }); }
    const ip = String(d.source_ip ?? 'unknown');
    let cls; try { const r = await fetch(CLASSIFIER_URL + '/classify', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(d.vector ? { vector: d.vector } : { features: d.features ?? {} }), signal: AbortSignal.timeout(8000) }); cls = await r.json(); } catch (e) { return send(res, 502, { error: 'classifier unavailable' }); }
    if (cls.error) return send(res, 400, cls);
    const attack = cls.label === 'BENIGN' ? null : cls.label;
    const need = (POLICY[state.mode] ?? POLICY.maximum).mlConfidence;
    const act = attack && cls.confidence >= need;
    log({ kind: 'ml', ip, label: cls.label, confidence: cls.confidence, top3: cls.top3, acted: !!act, threshold: need });
    if (act) await pipeline({ source_ip: ip, attack: 'ml_flow', ml_label: cls.label, detector: 'ml-flow', confidence: cls.confidence, path: '' });
    return send(res, 200, { ...cls, threshold: need, acted: !!act, banned: !!isBanned(ip) });
  }
  return send(res, 404, { error: 'unknown control route' });
}

function proxy(req, res, bodyBuf, ip, then) {
  const pr = http.request({ host: TARGET.hostname, port: TARGET.port, path: req.url, method: req.method, headers: { ...req.headers, 'x-forwarded-for': ip, host: TARGET.host } }, (r) => { then(r.statusCode); res.writeHead(r.statusCode, r.headers); r.pipe(res); });
  pr.on('error', () => { then(502); send(res, 502, { error: 'protected app unreachable' }); });
  pr.end(bodyBuf);
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname.startsWith('/__sentinel/')) return control(req, res, u);
  // The hosted attack lab, mounted only when LAB_TOKEN is set. Without the token the gateway is
  // exactly what it was before: a WAF in front of the protected app, with no lab routes at all.
  if (LAB_ENABLED && (u.pathname === '/lab' || u.pathname.startsWith('/lab/') || u.pathname === '/api/health' || u.pathname === '/api/run' || u.pathname === '/api/events')) {
    return labRoute(req, res, u);
  }
  const ip = clientIp(req); state.stats.total++;
  const base = { ip, method: req.method, path: req.url };
  if (state.mode === 'emergency') { state.stats.emergency_rejected++; log({ kind: 'waf', ...base, action: 'blocked', rule: 'EMERGENCY', score: 100 }); return send(res, 503, { error: 'Service shut down by Sentinel Emergency mode' }, { 'retry-after': '600' }); }
  const p = POLICY[state.mode];
  if (isBanned(ip)) { state.stats.blocked++; log({ kind: 'waf', ...base, action: 'blocked', rule: 'IP-BANNED', score: 100 }); return send(res, 403, { error: 'Blocked by Sentinel firewall (banned IP)' }); }
  if (p.allowedMethods && !p.allowedMethods.includes(req.method)) { state.stats.blocked++; log({ kind: 'waf', ...base, action: 'blocked', rule: 'METHOD', score: 60 }); return send(res, 405, { error: 'Method not allowed in Max Protection' }); }
  if (bump(state.rate, ip, 60000) > p.ratePerMin) {
    state.stats.blocked++; log({ kind: 'waf', ...base, action: 'blocked', rule: 'RATE-LIMIT', score: 70 });
    pipeline({ source_ip: ip, attack: 'rate_limit', detector: 'rate-limit', rule: 'RATE-LIMIT', path: req.url }); return send(res, 429, { error: 'Too many requests' });
  }
  const bodyBuf = await readBody(req); const body = bodyBuf.toString('utf8');
  const r = inspect({ url: req.url, body, headers: req.headers }, state.mode);
  if (r.score >= p.blockScore && r.score > 0) {
    state.stats.blocked++; const top = r.matches.slice().sort((a, b) => b.score - a.score)[0];
    log({ kind: 'waf', ...base, action: 'blocked', rule: top.id + ' ' + top.name, score: r.score, attack: r.attack });
    pipeline({ source_ip: ip, attack: r.attack, detector: 'waf-rules', rule: top.id, confidence: r.score / 100, path: req.url });
    return send(res, 403, { error: 'Blocked by Sentinel WAF', rule: top.id });
  }
  if (r.score > 0) { state.stats.monitored++; log({ kind: 'waf', ...base, action: 'monitored', rule: r.matches[0].id, score: r.score, attack: r.attack }); }
  proxy(req, res, bodyBuf, ip, (status) => {
    state.stats.allowed++;
    if (req.method === 'POST' && /login/i.test(u.pathname) && status === 401) {
      const n = bump(state.loginFails, ip, 5 * 60000);
      log({ kind: 'waf', ...base, action: 'logged', rule: 'LOGIN-FAIL', score: 20, attack: 'brute_force', fails: n });
      if (n >= p.loginFails) { pipeline({ source_ip: ip, attack: 'brute_force', detector: 'login-failures', rule: `${n} failed logins in 5 min`, confidence: 0.95, path: req.url }); ban(ip, `brute force: ${n} failed logins`, 'auto'); log({ kind: 'waf', ...base, action: 'banned', rule: 'BRUTE-FORCE', score: 95, attack: 'brute_force' }); }
    }
  });
});
server.listen(PORT, HOST, () => {
  console.log('Sentinel gateway on', HOST + ':' + PORT, '-> protected app', TARGET.href);
  if (LAB_ENABLED) {
    const l = labReady();
    console.log('[sentinel] attack lab at /lab/ (token required for /api/run and /api/events), runner ' + l.runner + ', ' + l.runs_per_5min + ' vectors per 5 min');
    if (!l.platform) console.warn('[sentinel] LAB_PLATFORM_DIR is not set: /lab/ has no page to serve.');
  }
});
