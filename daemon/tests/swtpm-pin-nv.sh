#!/usr/bin/env bash
set -euo pipefail
export PIN_NV_TEST_DIR=$(mktemp -d)
mkdir "$PIN_NV_TEST_DIR/tpm"
export PIN_NV_TEST_PORT=${PIN_NV_TEST_PORT:-23352}
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || :; wait "$pid" || :; fi
  rm -rf "$PIN_NV_TEST_DIR"
}
trap cleanup EXIT
for phase in initialize power-cycle exhaust blocked pending finish finished; do
  swtpm socket --tpm2 --tpmstate dir="$PIN_NV_TEST_DIR/tpm" \
    --server type=tcp,port="$PIN_NV_TEST_PORT",bindaddr=127.0.0.1 \
    --ctrl type=tcp,port="$((PIN_NV_TEST_PORT+1))",bindaddr=127.0.0.1 \
    --flags not-need-init,startup-clear &
  pid=$!
  for _ in {1..100}; do
    kill -0 "$pid"
    if (: > /dev/tcp/127.0.0.1/"$PIN_NV_TEST_PORT") 2>/dev/null; then break; fi
    sleep 0.05
  done
  kill -0 "$pid"
  if [[ $phase == initialize ]]; then
    cargo test -p tpm-passkey-daemon --lib ctap2::protocol1_compliance_tests::swtpm_nv_ctap -- --ignored --exact
  fi
  PIN_NV_TEST_PHASE=$phase cargo test -p tpm-passkey-daemon --lib tpm::pin_nv::tests::swtpm_pin_nv -- --ignored --exact
  # SIGTERM alone performs an orderly STATE shutdown (a TPM Restart,
  # not a TPM Reset); require a genuine cold startup in the next phase.
  tpm2_shutdown -c -T "swtpm:host=127.0.0.1,port=$PIN_NV_TEST_PORT"
  kill "$pid"; wait "$pid"; pid=
done
