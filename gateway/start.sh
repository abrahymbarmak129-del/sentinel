#!/bin/bash
# Sentinel all-in-one: classifier (Python) + protected demo app + WAF gateway (Node).
set -e

# Run from this directory so the paths below work from anywhere.
cd "$(dirname "$0")"

# Local runtime config lives in .env.local (gitignored). It carries INGEST_URL and
# INGEST_TOKEN, which are what make the gateway mirror its decisions into Supabase.
# Without them the gateway still blocks, but the dashboard never sees the block.
if [ -f .env.local ]; then
  set -a
  . ./.env.local
  set +a
fi

python3 defense/classifier_service.py &
node defense/demo-app.js &
exec node defense/server.js
