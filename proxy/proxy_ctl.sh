#!/usr/bin/env bash
# proxy_ctl.sh — local HTTPS capture proxy setup for studying Claude Desktop traffic.
#
# What this does (ONLY on your own machine, with your own app):
#   - runs mitmdump with the bundled logging addon (proxy/src/atlas_core/egress_observatory/addon.py)
#   - launches Claude Desktop with --proxy-server pointing at that local proxy
#   - records every HTTP request/response (metadata + bodies) to a local folder
#
# It never touches system-wide proxy settings, never installs PF/firewall rules,
# and never sends captured data anywhere. You explicitly run `trust-ca` to trust
# the local CA in your login keychain, and `clean-ca` to remove it afterwards.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PORT="${PORT:-18084}"
STATE="${ATLAS_EGRESS_STATE:-$HOME/.atlas_egress/umber-finch-github-capture}"
MITMDUMP="${MITMDUMP:-mitmdump}"
ADDON="$HERE/src/atlas_core/egress_observatory/addon.py"
CONF="$STATE/mitmproxy"
CA_PEM="$CONF/mitmproxy-ca-cert.pem"

cmd="${1:-help}"

case "$cmd" in
  help|--help|-h)
    cat <<EOF
Usage: proxy/proxy_ctl.sh <command>

  test          Run the bundled unit tests for the capture toolkit (offline, 3s)
  setup         Generate the local mitmproxy CA certificates in $CONF
  trust-ca      Trust that CA in YOUR login keychain (macOS will ask you to confirm)
  start         Start mitmdump on 127.0.0.1:$PORT recording with the addon
  launch-claude Launch Claude Desktop with --proxy-server=http://127.0.0.1:$PORT
  status        Show proxy/Claude state and summarize captured requests
  stop          Stop mitmdump (does NOT close Claude — see teardown)
  stop-claude   Stop ONLY Claude processes that were started with our proxy flag
  clean-ca      Remove the mitmproxy CA from your login keychain
  teardown      stop + stop-claude + clean-ca + tell you where the logs are
EOF
    ;;

  test)
    (cd "$HERE/src" && PYTHONDONTWRITEBYTECODE=1 python3 -B -m pytest -q -p no:cacheprovider atlas_core/egress_observatory/tests)
    ;;

  setup)
    mkdir -p "$CONF"
    command -v "$MITMDUMP" >/dev/null || { echo "mitmdump not found (brew install mitmproxy)"; exit 1; }
    if [ ! -f "$CA_PEM" ]; then
      echo "generating CA..."
      PYTHONDONTWRITEBYTECODE=1 ATLAS_EGRESS_STATE="$STATE" ATLAS_EGRESS_AGENT="setup" PYTHONPATH="$HERE/src" \
        "$MITMDUMP" --mode regular --listen-host 127.0.0.1 --listen-port "$PORT" \
        --set confdir="$CONF" --set ssl_insecure=false --scripts "$ADDON" >"$STATE/setup.log" 2>&1 &
      P=$!
      for _ in $(seq 1 40); do [ -f "$CA_PEM" ] && break; sleep 0.25; done
      kill "$P" 2>/dev/null || true
      wait "$P" 2>/dev/null || true
    fi
    [ -f "$CA_PEM" ] || { echo "CA generation failed — see $STATE/setup.log"; exit 1; }
    echo "CA ready: $CA_PEM"
    shasum -a 256 "$CA_PEM"
    echo "Next: run '$0 trust-ca' if you want to intercept HTTPS from Claude Desktop."
    ;;

  trust-ca)
    [ -f "$CA_PEM" ] || { echo "run '$0 setup' first"; exit 1; }
    echo "This adds the local mitmproxy root CA to $HOME/Library/Keychains/login.keychain-db."
    echo "Remove it later with: $0 clean-ca"
    security add-trusted-cert -d -r trustRoot -k "$HOME/Library/Keychains/login.keychain-db" "$CA_PEM"
    security find-certificate -c mitmproxy -Z | grep "SHA-256 hash"
    ;;

  start)
    mkdir -p "$STATE"
    if lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1; then
      echo "port $PORT is already listening — nothing started:"; lsof -nP -iTCP:"$PORT" -sTCP:LISTEN; exit 0
    fi
    [ -f "$CA_PEM" ] || { echo "run '$0 setup' first"; exit 1; }
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$HERE/src" ATLAS_EGRESS_STATE="$STATE" ATLAS_EGRESS_AGENT="claude-desktop" \
      nohup "$MITMDUMP" --mode regular --listen-host 127.0.0.1 --listen-port "$PORT" \
      --set confdir="$CONF" --set ssl_insecure=false --scripts "$ADDON" \
      >"$STATE/mitmdump.log" 2>&1 &
    MPID=$!
    echo "$MPID" > "$STATE/mitmdump.pid"
    for _ in $(seq 1 40); do lsof -nP -iTCP:"$PORT" -sTCP:LISTEN >/dev/null 2>&1 && break; sleep 0.25; done
    echo "mitmdump pid $MPID listening on 127.0.0.1:$PORT; logs in $STATE"
    ;;

  launch-claude)
    BIN="/Applications/Claude.app/Contents/MacOS/Claude"
    [ -x "$BIN" ] || { echo "Claude.app not found at $BIN"; exit 1; }
    EXISTING="$(pgrep -f '/Applications/Claude.app/Contents/MacOS/Claude' | grep -v "^$$\$" || true)"
    if [ -n "$EXISTING" ]; then
      echo "Claude is already running (PID(s): $(echo $EXISTING | tr '\n' ' '))."
      echo "Close it yourself first (so you keep your own session control), then re-run launch-claude."
      exit 1
    fi
    nohup "$BIN" --proxy-server="http://127.0.0.1:$PORT" --proxy-bypass-list= \
      >"$STATE/claude-stdout.log" 2>"$STATE/claude-stderr.log" &
    echo "$!" > "$STATE/claude.pid"
    echo "launched Claude Desktop pid $(cat "$STATE/claude.pid") via proxy 127.0.0.1:$PORT"
    ;;

  status)
    echo "=== port $PORT listeners ==="; lsof -nP -iTCP:"$PORT" -sTCP:LISTEN || true
    echo "=== Claude with proxy override ==="; pgrep -fl 'Claude.*proxy-server' || echo "none"
    python3 - "$STATE/events.jsonl" <<'PY'
import json, sys, os, collections
p = sys.argv[1]
if not os.path.exists(p):
    print("events.jsonl not created yet (make some traffic in the app)")
    raise SystemExit
kinds = collections.Counter(); hosts = collections.Counter(); dc = 0; n = 0
for line in open(p, errors="replace"):
    try: d = json.loads(line)
    except Exception: continue
    n += 1; kinds[d.get("kind")] += 1
    pl = d.get("payload") or {}
    h = pl.get("host"); path = pl.get("path", "")
    if h: hosts[h] += 1
    if "device_check_token" in str(path): dc += 1
print(f"events={n} by_kind={dict(kinds)}")
print(f"requests containing /device_check_token: {dc}")
print("top hosts:", hosts.most_common(8))
PY
    ;;

  stop)
    if [ -f "$STATE/mitmdump.pid" ]; then
      P=$(cat "$STATE/mitmdump.pid")
      kill "$P" 2>/dev/null || true; rm -f "$STATE/mitmdump.pid"
      echo "stopped mitmdump pid $P (if it was running)"
    else
      echo "no mitmdump pid file in $STATE"
    fi
    ;;

  stop-claude)
    # Only touches Claude instances carrying our proxy flag — never your other apps.
    PIDS="$(pgrep -fl '/Applications/Claude.app/Contents/MacOS/Claude.*--proxy-server=' | awk '{print $1}' || true)"
    if [ -z "$PIDS" ]; then echo "no proxy-launched Claude running"; exit 0; fi
    for P in $PIDS; do kill "$P" 2>/dev/null || true; done
    echo "stopped proxy-launched Claude PID(s): $PIDS"
    ;;

  clean-ca)
    security remove-certificate -c mitmproxy "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null || \
    security delete-certificate -c mitmproxy "$HOME/Library/Keychains/login.keychain-db" 2>/dev/null || true
    if security find-certificate -c mitmproxy -Z >/dev/null 2>&1; then
      echo "note: a certificate named mitmproxy is still in a keychain (check Keychain Access if you added it manually)"
    else
      echo "no mitmproxy CA found in login keychain"
    fi
    ;;

  teardown)
    "$0" stop || true
    "$0" stop-claude || true
    "$0" clean-ca || true
    echo "capture logs remain at: $STATE"
    ;;

  *) echo "unknown command '$cmd' — run '$0 help'"; exit 2;;
esac
