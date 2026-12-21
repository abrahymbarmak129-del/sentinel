#!/usr/bin/env node
// Hosted Sentinel: his gateway, the protected app and the attack lab, in one container.
//
// This is what runs on a free host so the demo does not depend on his laptop. It is the same
// gateway code as the local build; the additions are the lab routes (lab.js) and this supervisor.
//
// Layout inside the container, and why:
//
//   public port ($PORT)  ->  this file's proxy  ->  gateway on 127.0.0.1:8787  ->  demo app :8700
//                                                        ^
//                                        lab runner 127.0.0.1:8790 (sends the probes)
//
// The gateway stays on the loopback port the runner already accepts (8787), so the runner keeps its
// "only a Sentinel gateway port, only on loopback" rule with no exception for hosting. The public
// proxy is the only thing listening on the internet, and it forwards the real client address in
// x-sentinel-test-ip so bans and rate limits still work per address.
//
// Environment:
//   PORT            the public port the host gives us (Render sets it; Hugging Face uses 7860)
//   LAB_TOKEN       required. Gates /api/run and /api/events through lab.js.
//   INGEST_URL      Supabase ingest function, so blocks reach the dashboard
//   INGEST_TOKEN    its key
//   CONTROL_TOKEN   optional; generated per boot if absent
//   MIRROR_ONLY_LOOPBACK=1  mirror only the lab's own blocks, so a bot scanning a public demo
//                           address cannot fill his dashboard with junk
'use strict';

import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const GW_DIR = path.resolve(HERE, '..');

const PUBLIC_PORT = Number(process.env.PORT || 7860);
const GW_PORT = 8787;
const APP_PORT = Number(process.env.APP_PORT || 8700);
const RUNNER_PORT = Number(process.env.LAB_RUNNER_PORT || 8790);
const LAB_TOKEN = process.env.LAB_TOKEN || '';
const CONTROL_TOKEN = process.env.CONTROL_TOKEN || crypto.randomBytes(16).toString('hex');
const PLATFORM = process.env.LAB_PLATFORM_DIR || '';

const say = (s) => process.stdout.write(s + '\n');

if (!LAB_TOKEN) {
  say('[hosted] LAB_TOKEN is not set. Refusing to expose an attack lab with no token.');
  process.exit(1);
}
if (!PLATFORM || !fs.existsSync(path.join(PLATFORM, 'docs', 'index.html')) || !fs.existsSync(path.join(PLATFORM, 'runner', 'server.cjs'))) {
  say('[hosted] LAB_PLATFORM_DIR does not look like the attack platform (need docs/ and runner/): ' + PLATFORM);
  process.exit(1);
}
if (!process.env.INGEST_URL || !process.env.INGEST_TOKEN) {
  say('[hosted] INGEST_URL / INGEST_TOKEN are not set: blocks will not reach the dashboard.');
}

const procs = new Map();
let stopping = false;

function start(name, cmd, args, env) {
  const child = spawn(cmd, args, { cwd: GW_DIR, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  procs.set(name, child);
  const echo = (stream) => {
    let buf = '';
    stream.on('data', (d) => {
      buf += d.toString('utf8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? '';
      for (const l of lines) if (l.trim()) say('[' + name + '] ' + l);
    });
  };
  echo(child.stdout);
  echo(child.stderr);
  child.on('exit', (code, sig) => {
    procs.delete(name);
    if (stopping) return;
    say('[' + name + '] exited (' + (code ?? sig) + ') - restarting in 2s');
    setTimeout(() => { if (!stopping) start(name, cmd, args, env); }, 2000);
  });
  return child;
}

function stopAll() {
  stopping = true;
  for (const [, c] of procs) { try { c.kill('SIGTERM'); } catch { /* gone */ } }
  setTimeout(() => process.exit(0), 800);
}
process.on('SIGTERM', stopAll);
process.on('SIGINT', stopAll);

say('[hosted] public port ' + PUBLIC_PORT + ' -> gateway 127.0.0.1:' + GW_PORT + ', protected app ' + APP_PORT + ', lab runner 127.0.0.1:' + RUNNER_PORT);

start('app', process.execPath, [path.join(GW_DIR, 'defense', 'demo-app.js')], { APP_PORT: String(APP_PORT) });

// The lab runner stays on loopback and keeps its default target: the gateway on 8787.
start('lab', process.execPath, [path.join(PLATFORM, 'runner', 'server.cjs')], {
  SENTINEL_PORT: String(GW_PORT),
  SENTINEL_RUNNER_PORT: String(RUNNER_PORT),
  SENTINEL_CTL_TOKEN: CONTROL_TOKEN,
});

start('gateway', process.execPath, [path.join(GW_DIR, 'defense', 'server.js')], {
  PORT: '',
  GATEWAY_PORT: String(GW_PORT),
  TARGET_URL: 'http://127.0.0.1:' + APP_PORT,
  CONTROL_TOKEN,
  ALLOW_TEST_IP: '1', // the public proxy supplies the real client address; nothing else can reach this port
  LAB_TOKEN,
  LAB_PLATFORM_DIR: PLATFORM,
  LAB_RUNNER_PORT: String(RUNNER_PORT),
  EVENT_LOG: path.join('/tmp', 'sentinel-events.jsonl'),
});

// ---- the only listener on the internet
const proxy = http.createServer((req, res) => {
  const clientIp = String(req.socket.remoteAddress || 'unknown').replace(/^::ffff:/, '');
  const headers = { ...req.headers, 'x-sentinel-test-ip': clientIp, host: req.headers.host || 'localhost' };
  const up = http.request({ host: '127.0.0.1', port: GW_PORT, path: req.url, method: req.method, headers }, (r) => {
    res.writeHead(r.statusCode || 502, r.headers);
    r.pipe(res);
  });
  up.on('error', () => { if (!res.headersSent) { res.writeHead(502, { 'content-type': 'text/plain' }); res.end('gateway is not up yet'); } });
  req.pipe(up);
});
proxy.on('clientError', (e, socket) => { try { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); } catch { /* gone */ } });
proxy.listen(PUBLIC_PORT, '0.0.0.0', () => {
  const url = process.env.RENDER_EXTERNAL_URL || process.env.PUBLIC_URL || ('http://127.0.0.1:' + PUBLIC_PORT);
  say('[hosted] lab page  ' + url + '/lab/');
  say('[hosted] unlock     ' + url + '/lab/?token=<LAB_TOKEN>');
});
