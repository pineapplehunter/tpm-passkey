#!/usr/bin/env bash
# Run in the development shell, with swtpm on PATH. No device TCTI is used.
set -euo pipefail
state=$(mktemp -d)
port=${CRED_RANDOM_TEST_PORT:-23210}
swtpm socket --tpm2 --tpmstate dir="$state" --server type=tcp,port="$port",bindaddr=127.0.0.1 --ctrl type=tcp,port="$((port+1))",bindaddr=127.0.0.1 --flags not-need-init,startup-clear &
pid=$!
trap 'kill "$pid" 2>/dev/null || :; wait "$pid" 2>/dev/null || :; rm -rf "$state"' EXIT
for _ in {1..50}; do
  kill -0 "$pid"
  if (: > /dev/tcp/127.0.0.1/"$port") 2>/dev/null; then break; fi
  sleep 0.1
done
CRED_RANDOM_TEST_PORT=$port cargo test -p tpm-passkey-daemon --lib tpm::sealed::swtpm_sealed_cred_random -- --ignored --exact
