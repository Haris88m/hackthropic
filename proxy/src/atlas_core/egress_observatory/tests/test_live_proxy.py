from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path

import pytest


def _mitmdump() -> Path:
    found = shutil.which("mitmdump")
    if found is None:
        pytest.skip("mitmdump is not installed in this environment")
    return Path(found)

from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.runtime import build_mitmdump_command


def _run(command: list[str]) -> None:
    subprocess.run(command, check=True, capture_output=True, timeout=30)


def _certificates(root: Path) -> tuple[Path, Path, Path]:
    ca_key = root / "ca.key"
    ca_pem = root / "ca.pem"
    server_key = root / "server.key"
    server_csr = root / "server.csr"
    server_pem = root / "server.pem"
    extensions = root / "fixture.cnf"
    extensions.write_text(
        "[req]\ndistinguished_name=dn\n[dn]\n"
        "[ca_profile]\nbasicConstraints=critical,CA:TRUE,pathlen:0\n"
        "keyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
        "[server_profile]\nbasicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
    )
    _run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_pem),
            "-subj",
            "/CN=Atlas Disposable Test CA",
            "-config",
            str(extensions),
            "-extensions",
            "ca_profile",
        ]
    )
    _run(
        [
            "openssl",
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(server_key),
            "-out",
            str(server_csr),
            "-subj",
            "/CN=localhost",
            "-config",
            str(extensions),
        ]
    )
    _run(
        [
            "openssl",
            "x509",
            "-req",
            "-in",
            str(server_csr),
            "-CA",
            str(ca_pem),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "1",
            "-out",
            str(server_pem),
            "-extfile",
            str(extensions),
            "-extensions",
            "server_profile",
        ]
    )
    verification = subprocess.run(
        ["openssl", "verify", "-CAfile", str(ca_pem), str(server_pem)],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert verification.returncode == 0, (
        verification.stdout.decode(errors="replace")
        + verification.stderr.decode(errors="replace")
    )
    return ca_pem, server_pem, server_key


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def test_live_https_bodies_are_decrypted_captured_and_chained(tmp_path) -> None:
    ca_pem, server_pem, server_key = _certificates(tmp_path)
    received: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append(body)
            response = b'{"reply":"live-decrypted-response"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(server_pem, server_key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    state = tmp_path / "state"
    home = tmp_path / "home"
    home.mkdir()
    proxy_port = _free_port()
    addon = Path(__file__).resolve().parents[1] / "addon.py"
    repo = Path(__file__).resolve().parents[3]
    command = build_mitmdump_command(
        mitmdump=str(_mitmdump()),
        addon_path=addon,
        state_dir=state,
        mode="regular",
        listen_port=proxy_port,
        extra_options=[f"ssl_verify_upstream_trusted_ca={ca_pem}"],
    )
    env = {
        "PATH": f"{_mitmdump().parent}:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "LC_ALL": "C",
        "PYTHONPATH": str(repo),
        "PYTHONDONTWRITEBYTECODE": "1",
        "ATLAS_EGRESS_STATE": str(state),
    }
    proxy_log = (tmp_path / "proxy.log").open("wb")
    proxy = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=proxy_log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    url = f"https://localhost:{server.server_port}/v1/messages"
    base_curl = [
        "curl",
        "--silent",
        "--show-error",
        "--noproxy",
        "",
        "--proxy",
        f"http://127.0.0.1:{proxy_port}",
        "--request",
        "POST",
        "--header",
        "Content-Type: application/json",
        "--data",
        '{"prompt":"live-decrypted-request"}',
        url,
    ]
    try:
        mitm_ca = state / "mitmproxy" / "mitmproxy-ca-cert.pem"
        deadline = time.monotonic() + 25
        while not mitm_ca.exists():
            if proxy.poll() is not None:
                raise AssertionError(
                    f"mitmdump exited {proxy.returncode}; log={tmp_path / 'proxy.log'}"
                )
            if time.monotonic() > deadline:
                raise AssertionError("mitmproxy CA was not generated before deadline")
            time.sleep(0.1)

        response: subprocess.CompletedProcess[bytes] | None = None
        while time.monotonic() < deadline:
            response = subprocess.run(
                base_curl[:5] + ["--cacert", str(mitm_ca)] + base_curl[5:],
                capture_output=True,
                env=env,
                timeout=10,
                check=False,
            )
            if response.returncode == 0:
                break
            if proxy.poll() is not None:
                break
            time.sleep(0.2)
        assert response is not None, "curl did not execute"
        assert response.returncode == 0, (
            response.stderr.decode() + "\nproxy log: " + str(tmp_path / "proxy.log")
        )
        proxy_log.flush()
        assert json.loads(response.stdout) == {"reply": "live-decrypted-response"}, (
            f"response={response.stdout!r}\nproxy log:\n"
            + (tmp_path / "proxy.log").read_text(errors="replace")
        )
        assert received == [b'{"prompt":"live-decrypted-request"}']

        without_ca = subprocess.run(
            base_curl,
            capture_output=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert without_ca.returncode != 0
        assert b"certificate" in without_ca.stderr.lower()
    finally:
        proxy.terminate()
        try:
            proxy.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait(timeout=5)
        proxy_log.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    store = CaptureStore(state)
    report = store.verify()
    assert report["valid"] is True, report
    events = [
        json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()
    ]
    request_event = next(event for event in events if event["kind"] == "http_request")
    response_event = next(event for event in events if event["kind"] == "http_response")
    assert request_event["payload"]["host"] == "localhost"
    assert request_event["payload"]["connection"]["client_tls_established"] is True
    assert (
        store.read_body(request_event["payload"]["body"])
        == b'{"prompt":"live-decrypted-request"}'
    )
    assert (
        store.read_body(response_event["payload"]["body"])
        == b'{"reply":"live-decrypted-response"}'
    )


@pytest.mark.skipif(
    os.environ.get("ATLAS_EGRESS_TEST_LOCAL") != "1",
    reason="requires approved macOS local capture extension",
)
def test_local_mode_intercepts_curl_without_proxy_environment(tmp_path) -> None:
    ca_pem, server_pem, server_key = _certificates(tmp_path)
    received: list[bytes] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
            received.append(body)
            response = b'{"reply":"local-mode-response"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(server_pem, server_key)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    state = tmp_path / "state"
    home = tmp_path / "home"
    home.mkdir()
    addon = Path(__file__).resolve().parents[1] / "addon.py"
    repo = Path(__file__).resolve().parents[3]
    command = build_mitmdump_command(
        mitmdump=str(_mitmdump()),
        addon_path=addon,
        state_dir=state,
        intercept_spec="curl",
        extra_options=[f"ssl_verify_upstream_trusted_ca={ca_pem}"],
    )
    env = {
        "PATH": f"{_mitmdump().parent}:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": str(home),
        "LC_ALL": "C",
        "PYTHONPATH": str(repo),
        "PYTHONDONTWRITEBYTECODE": "1",
        "ATLAS_EGRESS_STATE": str(state),
        "ATLAS_EGRESS_TEST_LOCAL": "1",
    }
    proxy_log = (tmp_path / "local-proxy.log").open("wb")
    proxy = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=proxy_log,
        stderr=subprocess.STDOUT,
        env=env,
    )
    url = f"https://localhost:{server.server_port}/v1/local-mode"
    try:
        mitm_ca = state / "mitmproxy" / "mitmproxy-ca-cert.pem"
        deadline = time.monotonic() + 35
        curl = [
            "curl",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--cacert",
            str(mitm_ca),
            "--request",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--data",
            '{"prompt":"local-mode-request"}',
            url,
        ]
        response: subprocess.CompletedProcess[bytes] | None = None
        while time.monotonic() < deadline:
            if proxy.poll() is not None:
                break
            if mitm_ca.exists():
                response = subprocess.run(
                    curl,
                    capture_output=True,
                    env=env,
                    check=False,
                )
                if response.returncode == 0:
                    break
            time.sleep(0.25)
        assert response is not None, "local-mode curl did not execute"
        assert response.returncode == 0, (
            response.stderr.decode()
            + "\nproxy log:\n"
            + (tmp_path / "local-proxy.log").read_text(errors="replace")
        )
        assert json.loads(response.stdout) == {"reply": "local-mode-response"}
        assert received == [b'{"prompt":"local-mode-request"}']

        upstream_only_curl = [
            "curl",
            "--silent",
            "--show-error",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--cacert",
            str(ca_pem),
            "--request",
            "POST",
            "--header",
            "Content-Type: application/json",
            "--data",
            '{"prompt":"must-not-pass-direct"}',
            url,
        ]
        trusting_only_upstream = subprocess.run(
            upstream_only_curl,
            capture_output=True,
            env=env,
            timeout=10,
            check=False,
        )
        assert trusting_only_upstream.returncode != 0
        assert b"certificate" in trusting_only_upstream.stderr.lower()
    finally:
        proxy.terminate()
        try:
            proxy.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proxy.kill()
            proxy.wait(timeout=5)
        proxy_log.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    store = CaptureStore(state)
    assert store.verify()["valid"] is True
    events = [
        json.loads(line) for line in (state / "events.jsonl").read_text().splitlines()
    ]
    request_event = next(event for event in events if event["kind"] == "http_request")
    response_event = next(event for event in events if event["kind"] == "http_response")
    assert (
        store.read_body(request_event["payload"]["body"])
        == b'{"prompt":"local-mode-request"}'
    )
    assert (
        store.read_body(response_event["payload"]["body"])
        == b'{"reply":"local-mode-response"}'
    )
