# One command: the real attack demo

Double-click **start.cmd** (Windows) or run **./start.sh**. That is the whole thing.

What it brings up, all on this machine:

| what | where | why |
| --- | --- | --- |
| protected demo app | 127.0.0.1:8700 | the thing the gateway sits in front of |
| WAF gateway | 127.0.0.1:8787 | decides block or allow, writes the event |
| attack lab page | 127.0.0.1:8790 | the 100-vector catalogue, in real mode |

Then open <http://127.0.0.1:8790>, pick a vector, press **Run**. The gateway answers 403 with the
rule id, the lab page shows the gateway's own decision, and the block is mirrored into Supabase,
so it appears in the dashboard a second or two later.

The published attack page on GitHub Pages stays simulation-only. This never touches it.

## What it needs

- **Node 18 or newer.** Nothing else: no `npm install`, no Python.
- **`gateway/.env.local`** with `INGEST_URL` and `INGEST_TOKEN`. The script asks for them once, in
  the window, and saves them. Without them the gateway still blocks; the dashboard just never
  hears about it.
- **The attack platform folder** next to this repo (`../sentinel-attack-platform`), or an internet
  connection once so the script can download the six files it needs into `.demo/`.

## Flags

```
node demo/start.mjs --attack sqli-02     fire that vector as soon as everything is up
node demo/start.mjs --no-open            do not open a browser
node demo/start.mjs --gateway-port 8600  if 8787 is taken
```

## What it does not do

- It does not start the Python flow model unless Python and scikit-learn are installed. That model
  only answers the network-flow intake; WAF blocks do not need it.
- It does not prove the Windows path: `start.cmd` only finds Node and calls `start.mjs`, and
  everything it starts is plain Node, but it has been run on Linux, not on Windows.
