#!/bin/sh
# Sentinel - real attack lab, one command.
cd "$(dirname "$0")" || exit 1
exec node start.mjs "$@"
