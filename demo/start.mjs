#!/usr/bin/env node
// Sentinel - one command that runs the whole real attack demo on this machine.
//
//   node demo/start.mjs          (Windows: double-click demo\start.cmd)
//
// What it brings up, in order, and checks before it does:
//   1. the protected demo app   http://127.0.0.1:8700   (the thing the gateway sits in front of)
//   2. the WAF gateway          http://127.0.0.1:8787   (decides block/allow, writes the event)
//   3. the attack lab page      http://127.0.0.1:8790   (the same 100-vector catalogue, real mode)
// The gateway mirrors every block into Supabase, which is what the dashboard reads.
//
// Design notes, because they are the difference between a demo that works on the day and one that does not:
//   - It never asks you to edit a file or open a second terminal. Missing settings are asked for once,
//     in the window, and saved to gateway/.env.local.
//   - It refuses to start anything twice: if the gateway or the lab is already running it reuses it.
//   - The attack page it opens is the real one (runner/server.cjs). The published GitHub Pages copy
//     stays simulation-only and is never touched from here.
//   - If the attack platform folder is not on disk it downloads the six files it needs, once, and
//     reuses them after that, so this works from a fresh clone with no git installed.
'use strict';

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import readline from 'node:readline';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, '..');
const GW_DIR = path.join(REPO, 'gateway');
const ENV_FILE = path.join(GW_DIR, '.env.local');
const STATE_DIR = path.join(HERE, '.state');
const CACHE_DIR = path.join(REPO, '.demo', 'attack-platform');
const ATTACK_REPO = 'abrahymbarmak129-del/sentinel-attack-platform';
const DASHBOARD = 'https://abrahymbarmak129-del.github.io/sentinel/';

const args = process.argv.slice(2);
const flag = (name) => args.includes('--' + name);
const opt = (name, fallback) => {
  const i = args.indexOf('--' + name);
  return i >= 0 && args[i + 1] && !args[i + 1].startsWith('--') ? args[i + 1] : fallback;
};

const GW_PORT = Number(process.env.GATEWAY_PORT || opt('gateway-port', 8787));
const APP_PORT = Number(process.env.APP_PORT || opt('app-port', 8700));
const RUNNER_PORT = Number(process.env.SENTINEL_RUNNER_PORT || opt('lab-port', 8790));
const NO_OPEN = flag('no-open');
const ATTACK = opt('attack', '');
const TUNNEL = flag('tunnel');
const IS_WIN = process.platform === 'win32';

const say = (s = '') => process.stdout.write(s + '\n');
const rule = (label) => say('\n== ' + label + ' ' + '='.repeat(Math.max(0, 62 - label.length)));
const pad = (n) => String(n).padStart(2, '0');
const stamp = () => { const d = new Date(); return pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds()); };

const children = [];
let shuttingDown = false;

// ---------------------------------------------------------------- env file

function readEnvFile(file) {
  const out = {};
  let text = '';
  try { text = fs.readFileSync(file, 'utf8'); } catch { return out; }
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq < 1) continue;
    const k = line.slice(0, eq).trim();
    let v = line.slice(eq + 1).trim();
    if ((v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"))) v = v.slice(1, -1);
    out[k] = v;
  }
  return out;
}

function writeEnvValue(key, value) {
  let text = '';
  try { text = fs.readFileSync(ENV_FILE, 'utf8'); } catch { /* first run */ }
  const lines = text.split(/\r?\n/).filter((l) => l.trim() !== '');
  const i = lines.findIndex((l) => l.trim().startsWith(key + '='));
  if (i >= 0) lines[i] = key + '=' + value;
  else lines.push(key + '=' + value);
  fs.mkdirSync(GW_DIR, { recursive: true });
  fs.writeFileSync(ENV_FILE, lines.join('\n') + '\n');
}

function ask(question) {
  if (!process.stdin.isTTY) return Promise.resolve('');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (a) => { rl.close(); resolve(a.trim()); }));
}

// ---------------------------------------------------------------- ports and health

function portInUse(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port }, () => { s.destroy(); resolve(true); });
    s.on('error', () => resolve(false));
    s.setTimeout(800, () => { s.destroy(); resolve(false); });
  });
}

async function getJson(url, ms = 1500) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(ms), cache: 'no-store' });
    if (!r.ok) return null;
    return await r.json();
  } catch { return null; }
}

async function waitFor(label, check, timeoutMs = 20000) {
  const started = Date.now();
  while (Date.now() - started < timeoutMs) {
    const v = await check();
    if (v) return v;
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(label + ' did not answer within ' + Math.round(timeoutMs / 1000) + 's');
}

// ---------------------------------------------------------------- the attack platform folder

const PLATFORM_FILES = ['docs/index.html', 'docs/app.js', 'docs/styles.css', 'docs/catalog.js', 'docs/rules.js', 'runner/server.cjs'];

function usable(dir) {
  return !!dir && PLATFORM_FILES.every((f) => fs.existsSync(path.join(dir, f)));
}

async function downloadPlatform(target) {
  say('   downloading the attack platform (6 files, once)...');
  for (const rel of PLATFORM_FILES) {
    const url = 'https://raw.githubusercontent.com/' + ATTACK_REPO + '/main/' + rel;
    const r = await fetch(url, { signal: AbortSignal.timeout(20000) });
    if (!r.ok) throw new Error(rel + ': HTTP ' + r.status);
    const dest = path.join(target, rel);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    fs.writeFileSync(dest, Buffer.from(await r.arrayBuffer()));
  }
  fs.writeFileSync(path.join(target, 'FETCHED'), new Date().toISOString() + '\n');
}

async function findPlatform() {
  const candidates = [
    process.env.SENTINEL_ATTACK_DIR,
    path.join(REPO, '..', 'sentinel-attack-platform'),
    path.join(REPO, '..', 'attack-platform'),
    path.join(REPO, 'attack-platform'),
    CACHE_DIR,
  ].filter(Boolean);
  for (const c of candidates) if (usable(c)) return c;
  // Nothing local: fetch it into the cache. If that fails there is no way to run the lab, so say so plainly.
  try {
    await downloadPlatform(CACHE_DIR);
    return CACHE_DIR;
  } catch (e) {
    say('');
    say('   Could not find or download the attack platform: ' + String(e.message || e));
    say('   Fix, any one of these:');
    say('     - put the sentinel-attack-platform folder next to this repo');
    say('     - set SENTINEL_ATTACK_DIR=C:\\path\\to\\sentinel-attack-platform');
    say('     - connect to the internet once so this can download it');
    process.exit(1);
  }
}

// ---------------------------------------------------------------- process control

function startChild(name, cmd, cmdArgs, env) {
  const child = spawn(cmd, cmdArgs, {
    cwd: REPO,
    env: { ...process.env, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  });
  child.__name = name;
  children.push(child);
  const echo = (stream, tag) => {
    let buf = '';
    stream.on('data', (d) => {
      buf += d.toString('utf8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? '';
      for (const l of lines) if (l.trim()) say('   [' + tag + '] ' + l.replace(/^\[sentinel\] /, ''));
    });
  };
  echo(child.stdout, name);
  echo(child.stderr, name);
  child.on('exit', (code) => {
    if (shuttingDown) return;
    if (code !== 0 && code !== null) {
      say('   [' + name + '] stopped with code ' + code + ' - see the lines above.');
    }
  });
  return child;
}

function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  say('');
  say('   stopping everything...');
  for (const c of children) {
    try {
      if (IS_WIN) spawn('taskkill', ['/pid', String(c.pid), '/T', '/F'], { windowsHide: true, stdio: 'ignore' });
      else c.kill('SIGTERM');
    } catch { /* already gone */ }
  }
  setTimeout(() => process.exit(code), 700);
}

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
process.on('exit', () => { for (const c of children) { try { c.kill(); } catch { /* gone */ } } });

function openBrowser(url) {
  if (NO_OPEN) return;
  try {
    if (IS_WIN) spawn('cmd', ['/c', 'start', '""', url], { windowsHide: true, stdio: 'ignore', detached: true }).unref();
    else if (process.platform === 'darwin') spawn('open', [url], { stdio: 'ignore', detached: true }).unref();
    else spawn('xdg-open', [url], { stdio: 'ignore', detached: true }).unref();
  } catch { /* opening a browser is a convenience, never a failure */ }
}

// ---------------------------------------------------------------- main

async function main() {
  say('');
  say('  SENTINEL - real attack lab');
  say('  one command: protected app + WAF gateway + the 100-vector attack page');

  const nodeMajor = Number(process.versions.node.split('.')[0]);
  if (nodeMajor < 18) {
    say('');
    say('  Node ' + process.versions.node + ' is too old. Install Node 18 or newer from https://nodejs.org and run this again.');
    process.exit(1);
  }

  if (TUNNEL) return tunnelMode();

  // ---- config
  rule('config');
  const env = readEnvFile(ENV_FILE);
  let ingestUrl = process.env.INGEST_URL || env.INGEST_URL || '';
  let ingestToken = process.env.INGEST_TOKEN || env.INGEST_TOKEN || '';

  if (!ingestUrl || !ingestToken) {
    say('   The gateway can block without these, but the block never reaches the dashboard.');
    say('   Both come from Supabase: Project Settings -> Edge Functions secrets / API.');
    const u = await ask('   Ingest URL (' + (ingestUrl ? 'already set, Enter to keep' : 'https://<project>.supabase.co/functions/v1/ingest') + '): ');
    if (u) { ingestUrl = u; writeEnvValue('INGEST_URL', u); }
    const t = await ask('   Ingest token' + (ingestToken ? ' (already set, Enter to keep)' : '') + ': ');
    if (t) { ingestToken = t; writeEnvValue('INGEST_TOKEN', t); }
  }

  const mirrored = !!(ingestUrl && ingestToken);
  say('   gateway config   ' + ENV_FILE + (fs.existsSync(ENV_FILE) ? '' : ' (created now)'));
  say('   dashboard feed   ' + (mirrored ? 'ON - blocks will appear in the dashboard' : 'OFF - blocks stay on this machine only'));

  // ---- attack platform
  rule('attack platform');
  const platform = await findPlatform();
  say('   ' + platform);

  // ---- what is already running
  rule('starting');
  const gwHealth = await getJson('http://127.0.0.1:' + GW_PORT + '/__sentinel/health');
  let gatewayAlready = !!gwHealth;
  let controlToken = process.env.CONTROL_TOKEN || env.CONTROL_TOKEN || '';

  if (!controlToken) {
    // One token for this run: the gateway needs it for its control routes, the lab needs it to read
    // the gateway's event log back. Nothing else uses it.
    controlToken = Array.from({ length: 24 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
  }

  if (gatewayAlready) {
    say('   gateway on ' + GW_PORT + ' is already running - reusing it.');
    say('   (its control token is the one it was started with; if the lab cannot read the event log, restart it with this script)');
  } else {
    if (!(await portInUse(APP_PORT))) {
      startChild('app', process.execPath, [path.join(GW_DIR, 'defense', 'demo-app.js')], { APP_PORT: String(APP_PORT) });
      say('   protected app    starting on ' + APP_PORT);
    } else {
      say('   port ' + APP_PORT + ' already in use - assuming the protected app is up.');
    }
    startChild('gateway', process.execPath, [path.join(GW_DIR, 'defense', 'server.js')], {
      GATEWAY_PORT: String(GW_PORT),
      PORT: '',
      TARGET_URL: 'http://127.0.0.1:' + APP_PORT,
      CLASSIFIER_URL: 'http://127.0.0.1:8601',
      CONTROL_TOKEN: controlToken,
      INGEST_URL: ingestUrl,
      INGEST_TOKEN: ingestToken,
      EVENT_LOG: path.join(STATE_DIR, 'events.jsonl'),
      ALLOW_TEST_IP: '0',
    });
    say('   WAF gateway      starting on ' + GW_PORT);
  }

  fs.mkdirSync(STATE_DIR, { recursive: true });

  // The flow model is a separate Python service and is not needed for the WAF demo: it only answers
  // the /__sentinel/flow intake. Start it only if Python and its packages are actually there.
  const classifier = await tryClassifier();
  say('   flow model       ' + (classifier ? 'on (Python classifier up)' : 'off (not needed for WAF blocks; needs Python + scikit-learn)'));

  try {
    await waitFor('gateway', () => getJson('http://127.0.0.1:' + GW_PORT + '/__sentinel/health'));
  } catch (e) {
    say('');
    say('   ' + e.message);
    say('   The gateway did not come up. The lines above say why; port ' + GW_PORT + ' is the usual suspect.');
    shutdown(1);
    return;
  }

  // ---- the lab page
  const labHealth = await getJson('http://127.0.0.1:' + RUNNER_PORT + '/api/health');
  if (labHealth && labHealth.mode === 'real') {
    say('   attack lab       already running on ' + RUNNER_PORT + ' - reusing it.');
  } else {
    startChild('lab', process.execPath, [path.join(platform, 'runner', 'server.cjs')], {
      SENTINEL_PORT: String(GW_PORT),
      SENTINEL_RUNNER_PORT: String(RUNNER_PORT),
      SENTINEL_CTL_TOKEN: controlToken,
    });
    try {
      await waitFor('attack lab', () => getJson('http://127.0.0.1:' + RUNNER_PORT + '/api/health'));
    } catch (e) {
      say('');
      say('   ' + e.message);
      say('   Port ' + RUNNER_PORT + ' is the usual suspect.');
      shutdown(1);
      return;
    }
  }

  const feed = await getJson('http://127.0.0.1:' + RUNNER_PORT + '/api/events');
  const feedOk = !!(feed && feed.ok);

  // ---- ready
  rule('ready');
  say('   attack page      http://127.0.0.1:' + RUNNER_PORT + '/');
  say('   dashboard        ' + DASHBOARD);
  say('   target           http://127.0.0.1:' + GW_PORT + '  (loopback, fixed)');
  say('   event log        ' + (feedOk ? 'readable by the lab page' : 'NOT readable - the page will show the HTTP answer only'));
  say('   dashboard feed   ' + (mirrored ? 'ON' : 'OFF (set INGEST_URL + INGEST_TOKEN in ' + ENV_FILE + ')'));
  say('');
  say('   Pick a vector on the page and press Run. A block lands in the gateway log, and in the');
  say('   dashboard within a second or two (Realtime) or ten (its own refresh).');
  say('   Ctrl+C here stops everything.');

  if (ATTACK) {
    rule('attack ' + ATTACK);
    await runAttack(ATTACK);
  }

  openBrowser('http://127.0.0.1:' + RUNNER_PORT + '/');
}

// ---------------------------------------------------------------- public tunnel
// The same lab, reachable from the internet, without a hosting account: the hosted stack (gateway
// with the token-gated lab) runs on this machine and a Cloudflare quick tunnel puts a public HTTPS
// address in front of it. The page and the API stay behind the lab token, so the public address is
// not a free attack target. The address lasts as long as this window.
async function tunnelMode() {
  rule('public tunnel');
  const env = readEnvFile(ENV_FILE);
  const ingestUrl = process.env.INGEST_URL || env.INGEST_URL || '';
  const ingestToken = process.env.INGEST_TOKEN || env.INGEST_TOKEN || '';
  if (!ingestUrl || !ingestToken) {
    say('   No INGEST_URL / INGEST_TOKEN in ' + ENV_FILE + ':');
    say('   the block will happen and be shown on the page, but it will not reach the dashboard.');
  }
  const platform = await findPlatform();
  const labToken = Array.from({ length: 16 }, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
  const port = 7860;

  if (!(await portInUse(port))) {
    startChild('hosted', process.execPath, [path.join(GW_DIR, 'defense', 'hosted.mjs')], {
      PORT: String(port),
      LAB_TOKEN: labToken,
      LAB_PLATFORM_DIR: platform,
      INGEST_URL: ingestUrl,
      INGEST_TOKEN: ingestToken,
      MIRROR_ONLY_LOOPBACK: '1',
    });
  }
  try {
    await waitFor('hosted lab', () => getJson('http://127.0.0.1:' + port + '/api/health'));
  } catch (e) {
    say('   ' + e.message);
    shutdown(1);
    return;
  }
  say('   lab is up on this machine, port ' + port);

  const bin = await cloudflared();
  if (!bin) { shutdown(1); return; }
  const tunnel = startChild('tunnel', bin, ['tunnel', '--url', 'http://127.0.0.1:' + port, '--no-autoupdate'], {});
  const url = await new Promise((resolve) => {
    let seen = '';
    const timer = setTimeout(() => resolve(''), 45000);
    const watch = (stream) => stream.on('data', (d) => {
      seen += d.toString('utf8');
      const m = seen.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/);
      if (m) { clearTimeout(timer); resolve(m[0]); }
    });
    // cloudflared prints the quick-tunnel address on stderr, so both streams are watched.
    watch(tunnel.stdout);
    watch(tunnel.stderr);
  });
  if (!url) {
    say('   the tunnel did not come up; see the [tunnel] lines above.');
    shutdown(1);
    return;
  }
  rule('ready - from any machine');
  say('   page          ' + url + '/lab/');
  say('   unlock link   ' + url + '/lab/?token=' + labToken);
  say('   dashboard     ' + DASHBOARD);
  say('');
  say('   Open the unlock link once in the browser that will demo, then pick a vector and press Run.');
  say('   The address lives only while this window is open. Ctrl+C stops everything.');
  openBrowser(url + '/lab/?token=' + labToken);
}

async function cloudflared() {
  const name = IS_WIN ? 'cloudflared.exe' : 'cloudflared';
  const dest = path.join(STATE_DIR, name);
  if (fs.existsSync(dest)) return dest;
  if (process.platform === 'darwin') {
    say('   On macOS install cloudflared first (brew install cloudflared), then run this again.');
    return '';
  }
  const asset = IS_WIN ? 'cloudflared-windows-amd64.exe' : 'cloudflared-linux-amd64';
  const url = 'https://github.com/cloudflare/cloudflared/releases/latest/download/' + asset;
  say('   downloading cloudflared (about 40 MB, once)...');
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(120000) });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(dest, Buffer.from(await r.arrayBuffer()));
    if (!IS_WIN) fs.chmodSync(dest, 0o755);
    return dest;
  } catch (e) {
    say('   could not download cloudflared: ' + String(e.message || e));
    say('   Without it there is no public address; the local demo (no --tunnel) still works.');
    return '';
  }
}

async function runAttack(id) {
  const r = await fetch('http://127.0.0.1:' + RUNNER_PORT + '/api/run', {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id, rate: 'med' }),
    signal: AbortSignal.timeout(120000),
  });
  const out = await r.json();
  if (!r.ok) { say('   refused: ' + (out.error || 'HTTP ' + r.status)); return; }
  const s = out.summary || {};
  say('   ' + out.name + '  ->  ' + out.target);
  say('   sent ' + s.sent + ', blocked ' + s.blocked + ', passed ' + s.passed + ', errors ' + s.errors);
  const first = (out.results || []).find((x) => x.verdict === 'blocked');
  if (first) say('   first block: HTTP ' + first.status + '  rule ' + (first.rule || '-') + '  ' + first.method + ' ' + first.path);
  say('   expected rule ' + (out.expectedRule || '-') + '  coverage ' + (out.coverage || '-'));
  const feed = out.feed || {};
  say('   gateway log ' + (feed.ok ? (feed.events || []).length + ' new event(s)' : 'not readable: ' + (feed.error || '?')));
  say('   dashboard   ' + (feed.ok ? DASHBOARD : 'nothing mirrored without a readable gateway log and an ingest token'));
}

async function tryClassifier() {
  const py = IS_WIN ? 'python' : 'python3';
  const ok = await new Promise((resolve) => {
    const p = spawn(py, ['-c', 'import joblib, sklearn, pandas, numpy'], { stdio: 'ignore', windowsHide: true });
    p.on('error', () => resolve(false));
    p.on('exit', (c) => resolve(c === 0));
    setTimeout(() => { try { p.kill(); } catch { /* gone */ } resolve(false); }, 6000);
  });
  if (!ok) return false;
  const child = startChild('model', py, [path.join(GW_DIR, 'defense', 'classifier_service.py')], { CLS_PORT: '8601' });
  const up = await getJson('http://127.0.0.1:8601/', 4000);
  if (!up) { try { child.kill(); } catch { /* gone */ } return false; }
  return true;
}

main().catch((e) => {
  say('');
  say('   stopped: ' + String(e && e.message ? e.message : e));
  shutdown(1);
});
