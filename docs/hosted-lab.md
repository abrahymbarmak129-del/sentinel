# The hosted lab

The real attack demo, running on the internet so it does not depend on a laptop.

- **Page:** `https://<host>/lab/`
- **Unlock link:** `https://<host>/lab/?token=<LAB_TOKEN>` — open once per browser; it stores the
  token in a cookie for 30 days and drops it from the address bar.
- **What it is:** the same 100-vector catalogue as the published console, served by his own
  gateway. Pick a vector, press Run, and the probe is a real HTTP request through his WAF; the
  block is mirrored into Supabase and shows in the dashboard.

## How it is put together

```
public port ($PORT)  ->  proxy in hosted.mjs  ->  gateway 127.0.0.1:8787  ->  demo app :8700
                                                       ^
                                       lab runner 127.0.0.1:8790 (sends the probes)
```

- `gateway/defense/lab.js` serves `/lab/` and the token-gated `/api/run` and `/api/events`.
- `gateway/defense/hosted.mjs` is the supervisor: it starts the three processes, keeps them alive,
  and is the only thing listening on the internet.
- The gateway itself stays on 8787 on loopback, which is the port the runner already accepts, so the
  runner needs no hosting exception: it will only ever send to a Sentinel gateway port on loopback.
- `deploy/lab.Dockerfile` builds the image from both public repositories; `render.yaml` is the
  blueprint.

## Guards

- **Token.** `/api/run` and `/api/events` answer 401 without it. `/api/health` is public on purpose:
  it is how the page knows it is in real mode, and it carries no secret and no settable target.
- **Rate limits.** One vector at a time, 120 vectors per 5 minutes for the lab, 240 control requests
  per minute per address.
- **Fixed target.** There is no target parameter anywhere in the API, and the runner refuses any
  host that is not loopback or any port that is not a gateway port.
- **Quiet dashboard.** `MIRROR_ONLY_LOOPBACK=1` mirrors only the lab's own blocks, so a bot scanning
  a public address cannot bury the demo in the dashboard. The blocks still happen and are logged.

## Free hosting

The Render free plan sleeps after 15 minutes with no traffic and takes about a minute to wake. Open
the page once before the demo starts and it will be warm.

## No hosting account: the tunnel

```
node demo/start.mjs --tunnel
```

Runs the same hosted stack on this machine and puts a Cloudflare quick tunnel in front of it, then
prints a public page and its unlock link. The token gate is the same, so the public address is not a
free attack target. The address lasts only while that window is open; it needs no account and no
card, and it downloads cloudflared (about 40 MB) the first time.

On macOS install cloudflared first: `brew install cloudflared`.
