#!/usr/bin/env bash
# verify_all.sh — the whole verification path in one command (used by CI too).
# Every stage fails closed: a nonzero exit stops the run and no stage is skipped.
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1

work_tmp="$(mktemp -d "${TMPDIR:-/tmp}/hackthropic-verify.XXXXXX")"
trap 'rm -rf -- "$work_tmp"' EXIT

verify_checksums() {
  local checksum
  if command -v sha256sum >/dev/null 2>&1; then
    checksum=(sha256sum)
  else
    checksum=(shasum -a 256)
  fi
  if ! "${checksum[@]}" -c SHA256SUMS > "$work_tmp/checksums.log" 2>&1; then
    cat "$work_tmp/checksums.log"
    return 1
  fi
  echo "SHA256SUMS OK"
}

# Run a command quietly. On success show its last line; on failure show the
# complete captured output and stop with the command's own exit status.
run_logged() {
  local name="$1"
  shift
  local log="$work_tmp/$name.log"
  if "$@" > "$log" 2>&1; then
    tail -1 "$log"
  else
    local rc=$?
    echo "FAILED stage '$name' (exit $rc). Full output:" >&2
    cat "$log" >&2
    exit "$rc"
  fi
}

echo "[1/9] checksum verification of the pristine checkout"
verify_checksums

echo "[2/9] verification failure-handling regression tests"
python3 -I -B -m unittest discover -s tests -p 'test_verification_*.py' -v

echo "[3/9] fetch payload + verify pinned hashes + decrypt locally"
python3 -B payload/fetch_payload.py

echo "[4/9] offline VM reproduction"
python3 -B run_offline_repro.py > "$work_tmp/repro.json"
python3 -I -B - "$work_tmp/repro.json" <<'PY'
import json
import sys
with open(sys.argv[1]) as handle:
    d = json.load(handle)
if d.get("pass") is not True:
    raise SystemExit("offline repro did not pass")
print("offline repro pass:", d["pass"], "| asks_executed_146:", d["gates"].get("asks_executed_146"))
PY

echo "[5/9] VM QA (47 checks)"
python3 -B vm/qa_vm.py || { echo "QA failed"; exit 1; }

echo "[6/9] crypto / watchlist / wrap / client self-tests"
run_logged crypto_verify python3 -B vm/verify_crypto.py
run_logged watchlist_selftest python3 -B vm/watchlist.py --self-test
run_logged finch_wrap_selftest python3 -B vm/finch_wrap.py --self-test
run_logged finch_client_selftest python3 -B vm/finch_client.py --self-test

echo "[7/9] field-id probe + collection inventory reproducibility"
run_logged field_ids_probe python3 -B vm/field_ids_probe.py checks
python3 -B tools/collection_inventory.py > /dev/null
git diff --quiet -- data/field-inventory.tsv data/ask-inventory.tsv || {
  echo "collection_inventory.py changed the committed TSVs"; exit 1; }

echo "[8/9] figure layout regression (text containment and overlap)"
run_logged figure_layout python3 -I -B tests/test_figure_layout.py

echo "[9/9] proxy toolkit tests (explicit skips are listed in the output)"
if [ ! -x proxy/proxy_ctl.sh ]; then
  echo "Required proxy test controller is missing or not executable: proxy/proxy_ctl.sh" >&2
  exit 1
fi
./proxy/proxy_ctl.sh test

# QA writes fresh layer dumps into its temporary directory, not the checkout.
# This checks tracked-file integrity, not byte-identical runtime memory layouts.
echo "Final checkout integrity verification"
verify_checksums
echo "ALL GREEN"
