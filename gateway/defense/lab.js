// The attack lab, hosted behind the gateway.
//
// The lab page (the same 100-vector catalogue as the published console) is served from here and its
// probes are sent by runner/server.cjs on loopback. Three rules make it safe to put on the internet:
//
//   1. Nothing but this gateway can be the target. The runner only talks to a loopback address on a
//      port it allows, and the browser has no way to pass a target.
//   2. Every control call needs the lab token. The page gets it from one unlock link,
//      /lab/?token=…, which sets a cookie for this site; without it /api/run and /api/events
//      answer 401 and nothing is sent.
//   3. The page itself is served read-only from the attack platform's own docs directory. No part
//      of this file writes anything.
//
// /api/health stays public on purpose: it is how the page learns it is in real mode. It carries no
// secret, and nothing the caller sends can change the target.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import crypto from 'node:crypto';

const TOKEN = process.env.LAB_TOKEN || '';
export const LAB_ENABLED = TOKEN.length > 0;

const PLATFORM = process.env.LAB_PLATFORM_DIR || '';
const DOCS = PLATFORM ? path.join(PLATFORM, 'docs') : '';
const RUNNER_HOST = '127.0.0.1';
const RUNNER_PORT = Number(process.env.LAB_RUNNER_PORT || 8790);
const COOKIE = 'sentinel_lab';

const RUNS_PER_WINDOW = Number(process.env.LAB_RUNS_PER_WINDOW || 120); // per window, whole lab
const RUN_WINDOW_MS = 5 * 60 * 1000;
const REQ_PER_MINUTE = Number(process.env.LAB_REQ_PER_MINUTE || 240); // per address, control API only

const MIME = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml',
  '.json': 'application/json', '.ico': 'image/x-icon',
};

const runLog = [];
const reqLog = new Map();   // ip -> [timestamps]
let running = 0;            // one vector at a time: the lab is a demo, not a load test

function bump(map, key, windowMs) {
  const now = Date.now();
  const list = (map.get(key) || []).filter((t) => now - t < windowMs);
  list.push(now);
  map.set(key, list);
  return list.length;
}

function bumpRuns(windowMs) {
  const now = Date.now();
  const kept = runLog.filter((t) => now - t < windowMs);
  runLog.length = 0;
  runLog.push(...kept, now);
  return runLog.length;
}

function cookies(req) {
  const out = {};
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

function same(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  try { return crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)); } catch { return false; }
}

function tokenOk(req) {
  const header = String(req.headers.authorization || '');
  const bearer = header.startsWith('Bearer ') ? header.slice(7).trim() : header.trim();
  if (same(bearer, TOKEN)) return true;
  return same(cookies(req)[COOKIE], TOKEN);
}

function json(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(b);
}

function serveStatic(res, rel) {
  if (!DOCS) return json(res, 503, { error: 'the lab page is not installed on this instance' });
  const clean = rel.replace(/^\/+/, '');
  const file = path.resolve(DOCS, clean);
  if (!file.startsWith(DOCS + path.sep)) return json(res, 403, { error: 'outside the served directory' });
  fs.readFile(file, (err, buf) => {
    if (err) return json(res, 404, { error: 'not found' });
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(buf);
  });
}

function toRunner(req, res, body, timeoutMs = 120000) {
  // The runner refuses requests that name a foreign Origin. This proxy is the one making the
  // request, so the browser's Origin is dropped rather than forwarded.
  const up = http.request({ host: RUNNER_HOST, port: RUNNER_PORT, path: req.url, method: req.method, headers: { 'content-type': 'application/json' }, timeout: timeoutMs }, (r) => {
    let text = '';
    r.on('data', (d) => { text += d; });
    r.on('end', () => {
      res.writeHead(r.statusCode || 502, { 'content-type': r.headers['content-type'] || 'application/json', 'cache-control': 'no-store' });
      res.end(text);
    });
  });
  up.on('timeout', () => { up.destroy(new Error('the lab runner did not answer in time')); });
  up.on('error', (e) => json(res, 502, { error: 'lab runner unreachable: ' + String(e.message || e) }));
  if (body) up.write(body);
  up.end();
}

export function labRoute(req, res, u) {
  const ip = req.socket.remoteAddress || 'unknown';

  // ---- the page
  if (u.pathname === '/lab' || u.pathname === '/lab/') {
    // One unlock link: /lab/?token=… stores the token in a cookie for this site and drops it from
    // the address bar, so the demo can start from a single link and the token does not stay visible.
    const fromLink = u.searchParams.get('token');
    if (fromLink && same(fromLink.trim(), TOKEN)) {
      res.writeHead(302, {
        location: '/lab/',
        'set-cookie': COOKIE + '=' + encodeURIComponent(fromLink.trim()) + '; Path=/; Max-Age=2592000; SameSite=Lax',
      });
      return res.end();
    }
    return serveStatic(res, 'index.html');
  }
  if (u.pathname.startsWith('/lab/')) return serveStatic(res, u.pathname.slice('/lab/'.length));

  // ---- the control API
  if (bump(reqLog, ip, 60000) > REQ_PER_MINUTE) return json(res, 429, { error: 'too many requests from this address' });

  if (u.pathname === '/api/health') {
    if (req.method !== 'GET') return json(res, 405, { error: 'GET only' });
    return toRunner(req, res, null, 8000);
  }

  if (u.pathname === '/api/events' || u.pathname === '/api/run') {
    if (!tokenOk(req)) {
      return json(res, 401, {
        error: 'this lab is token-gated: open /lab/?token=… once to unlock it in this browser',
        locked: true,
      });
    }
    if (u.pathname === '/api/events') return toRunner(req, res, null, 8000);

    if (req.method !== 'POST') return json(res, 405, { error: 'POST only' });
    if (bumpRuns(RUN_WINDOW_MS) > RUNS_PER_WINDOW) {
      return json(res, 429, { error: 'run limit reached for now (' + RUNS_PER_WINDOW + ' vectors per 5 minutes); wait a moment' });
    }
    if (running >= 1) return json(res, 429, { error: 'a vector is already running; one at a time' });
    let body = '';
    req.on('data', (d) => { body += d; if (body.length > 4096) req.destroy(); });
    return req.on('end', () => {
      running++;
      const done = () => { running = Math.max(0, running - 1); };
      res.on('finish', done);
      res.on('close', done);
      toRunner(req, res, body, 180000);
    });
  }

  return json(res, 404, { error: 'unknown lab route' });
}

export function labReady() {
  return {
    enabled: LAB_ENABLED,
    platform: DOCS || null,
    runner: RUNNER_HOST + ':' + RUNNER_PORT,
    runs_per_5min: RUNS_PER_WINDOW,
  };
}
