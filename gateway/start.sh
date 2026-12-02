#!/bin/bash
# Sentinel all-in-one: classifier (Python) + protected demo app + WAF gateway (Node).
set -e
python3 defense/classifier_service.py &
node defense/demo-app.js &
exec node defense/server.js
