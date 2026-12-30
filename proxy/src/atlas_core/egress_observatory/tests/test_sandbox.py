from __future__ import annotations

import http.server
import subprocess
import sys
import threading

import pytest

from atlas_core.egress_observatory.sandbox import (
    SandboxConfigError,
    build_agent_environment,
    build_sandbox_command,
    render_seatbelt_profile,
)


def test_profile_denies_direct_network_and_allows_only_proxy() -> None:
    profile = render_seatbelt_profile(18080)

    assert "(deny network-outbound)" in profile
    assert '(allow network-outbound (remote tcp "localhost:18080"))' in profile
    with pytest.raises(SandboxConfigError):
        render_seatbelt_profile(0)


def test_desktop_profile_can_allow_loopback_ipc_without_internet_bypass() -> None:
    profile = render_seatbelt_profile(18082, allow_loopback=True)

    assert '(allow network-outbound (remote tcp "localhost:18082"))' in profile
    assert '(allow network-outbound (remote tcp "localhost:*"))' in profile
    assert "(deny network-outbound)" in profile


def test_agent_environment_sets_proxy_and_ca_without_no_proxy_bypass(tmp_path) -> None:
    ca = tmp_path / "mitmproxy-ca-cert.pem"

    env = build_agent_environment(
        {},
        agent="claude-code",
        proxy_port=18080,
        ca_path=ca,
    )

    assert env["ATLAS_EGRESS_AGENT"] == "claude-code"
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:18080"
    assert env["https_proxy"] == "http://127.0.0.1:18080"
    assert env["HTTP_PROXY"] == "http://127.0.0.1:18080"
    assert env["ALL_PROXY"] == "http://127.0.0.1:18080"
    assert env["NO_PROXY"] == ""
    assert env["no_proxy"] == ""
    assert env["NODE_EXTRA_CA_CERTS"] == str(ca)
    assert env["CURL_CA_BUNDLE"] == str(ca)
    assert env["REQUESTS_CA_BUNDLE"] == str(ca)
    assert env["SSL_CERT_FILE"] == str(ca)
    assert env["NODE_USE_ENV_PROXY"] == "1"


def test_sandbox_command_is_exec_vector_not_shell(tmp_path) -> None:
    command = build_sandbox_command(
        proxy_port=18080,
        argv=["/bin/echo", "hello; touch /tmp/should-not-run"],
    )

    assert command[:2] == ["sandbox-exec", "-p"]
    assert command[-2:] == ["/bin/echo", "hello; touch /tmp/should-not-run"]
    with pytest.raises(SandboxConfigError):
        build_sandbox_command(proxy_port=18080, argv=[])


@pytest.mark.skipif(
    sys.platform != "darwin",
    reason="requires macOS sandbox-exec (Seatbelt); profile-string tests still run everywhere",
)
def test_real_seatbelt_denies_alternate_port_and_allows_proxy_port() -> None:
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format: str, *args: object) -> None:
            return

    servers = []
    for port in (18080, 18081):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    code = (
        "import socket,sys; "
        "s=socket.create_connection(('127.0.0.1',int(sys.argv[1])),2); "
        "s.sendall(b'GET / HTTP/1.0\\r\\n\\r\\n'); "
        "print(s.recv(4).decode()); s.close()"
    )
    try:
        allowed = subprocess.run(
            build_sandbox_command(
                proxy_port=18080,
                argv=[
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    code,
                    "18080",
                ],
            ),
            capture_output=True,
            timeout=10,
            check=False,
        )
        denied = subprocess.run(
            build_sandbox_command(
                proxy_port=18080,
                argv=[
                    sys.executable,
                    "-I",
                    "-B",
                    "-c",
                    code,
                    "18081",
                ],
            ),
            capture_output=True,
            timeout=10,
            check=False,
        )
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()

    assert allowed.returncode == 0, allowed.stderr.decode()
    assert allowed.stdout.strip() == b"HTTP"
    assert denied.returncode != 0
    assert b"Operation not permitted" in denied.stderr
