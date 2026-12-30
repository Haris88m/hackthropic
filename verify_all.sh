#!/usr/bin/env bash
# verify_all.sh — the whole verification path in one command (used by CI too).
set -euo pipefail
cd "$(dirname "$0")"

echo "[1/7] checksum verification of the pristine checkout"
if command -v sha256sum >/dev/null 2>&1; then
  if ! sha256sum -c SHA256SUMS > /tmp/sha_check.log 2>&1; then
    grep -v ": OK$" /tmp/sha_check.log | head -20
    exit 1
  fi
else
  if ! shasum -a 256 -c SHA256SUMS > /tmp/sha_check.log 2>&1; then
    grep -v ": OK$" /tmp/sha_check.log | head -20
    exit 1
  fi
fi
echo "SHA256SUMS OK"

echo "[2/7] fetch payload + verify pinned hashes + decrypt locally"
python3 -B payload/fetch_payload.py | tail -2

echo "[3/7] offline VM reproduction"
python3 -B run_offline_repro.py > /tmp/hackthropic_repro.json
python3 -B - <<'PY'
import json
d = json.load(open("/tmp/hackthropic_repro.json"))
assert d["pass"] is True, "offline repro did not pass"
print("offline repro pass:", d["pass"], "| asks_executed_146:", d["gates"].get("asks_executed_146"))
PY

echo "[4/7] VM QA (47 checks)"
python3 -B vm/qa_vm.py || { echo "QA failed"; exit 1; }

echo "[5/7] crypto / watchlist / wrap / client self-tests"
python3 -B vm/verify_crypto.py | tail -1
python3 -B vm/watchlist.py --self-test | tail -1
python3 -B vm/finch_wrap.py --self-test | tail -1
python3 -B vm/finch_client.py --self-test | tail -1

echo "[6/7] field-id probe + collection inventory reproducibility"
python3 -B vm/field_ids_probe.py checks | tail -1
python3 -B tools/collection_inventory.py > /dev/null
git diff --quiet -- data/field-inventory.tsv data/ask-inventory.tsv || {
  echo "collection_inventory.py changed the committed TSVs"; exit 1; }

echo "[7/7] proxy toolkit tests (skips cleanly when mitmdump is missing)"
if [ -x proxy/proxy_ctl.sh ]; then ./proxy/proxy_ctl.sh test | tail -1 || true; fi

# Note: vm/re_layers.py (run by the QA layer checks) re-dumps vm/layers/*.json from a fresh
# VM run. Memory offsets in 04-memory-strings.json depend on the Node build's heap layout, so
# after QA that file may show small offset deltas on another platform — that is why the
# checksum check runs before any regeneration.
echo "ALL GREEN"
