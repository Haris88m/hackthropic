from __future__ import annotations

import http.server
import json
import shutil
import ssl
import threading
from pathlib import Path

import pytest
from atlas_core.egress_observatory.sandbox import run_sandboxed_agent
from atlas_core.egress_observatory.tests.test_live_proxy import _certificates


def _mitmdump() -> Path:
    found = shutil.which("mitmdump")
    if found is None:
        pytest.skip("mitmdump is not installed in this environment")
    return Path(found)


def test_supervised_runner_captures_real_sandboxed_https(tmp_path) -> None:
    ca_pem, server_pem, server_key = _certificates(tmp_path)
    received: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append(body)
            response = b'{"reply":"supervised-response"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(server_pem, server_key)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    state = tmp_path / "agent-state"
    repo = Path(__file__).resolve().parents[3]
    port = server.server_port + 1000
    if port > 60000:
        port -= 10000
    try:
        receipt = run_sandboxed_agent(
            agent="test-curl",
            argv=[
                "curl",
                "--silent",
                "--show-error",
                "--request",
                "POST",
                "--header",
                "Content-Type: application/json",
                "--data",
                '{"prompt":"supervised-request"}',
                f"https://localhost:{server.server_port}/v1/supervised",
            ],
            state_dir=state,
            proxy_port=port,
            mitmdump=str(_mitmdump()),
            repo_root=repo,
            base_env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)},
            extra_proxy_options=[f"ssl_verify_upstream_trusted_ca={ca_pem}"],
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    assert receipt["child_returncode"] == 0, receipt
    assert receipt["capture"]["valid"] is True, receipt
    assert receipt["agent"] == "test-curl"
    assert received == [b'{"prompt":"supervised-request"}'], (
        f"receipt={receipt}\nproxy log:\n"
        + (state / "proxy.log").read_text(errors="replace")
    )
    events = [
        json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()
    ]
    request = next(event for event in events if event["kind"] == "http_request")
    response = next(event for event in events if event["kind"] == "http_response")
    assert request["payload"]["agent"] == "test-curl"
    assert response["payload"]["agent"] == "test-curl"
    assert (state / "run-receipt.json").is_file()
