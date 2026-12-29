from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.policy import DestinationPolicy
from atlas_core.egress_observatory.runtime import build_mitmdump_command

_AGENT = re.compile(r"[A-Za-z0-9_.-]+\Z")


class SandboxConfigError(ValueError):
    """Raised when an enforced agent sandbox cannot be configured safely."""


def _port(proxy_port: int) -> int:
    if (
        not isinstance(proxy_port, int)
        or isinstance(proxy_port, bool)
        or not 1 <= proxy_port <= 65535
    ):
        raise SandboxConfigError("proxy port must be between 1 and 65535")
    return proxy_port


def render_seatbelt_profile(proxy_port: int, *, allow_loopback: bool = False) -> str:
    port = _port(proxy_port)
    profile = (
        "(version 1)"
        "(allow default)"
        "(deny network-outbound)"
        f'(allow network-outbound (remote tcp "localhost:{port}"))'
    )
    if allow_loopback:
        profile += '(allow network-outbound (remote tcp "localhost:*"))'
    return profile


def build_agent_environment(
    base: Mapping[str, str],
    *,
    agent: str,
    proxy_port: int,
    ca_path: str | Path,
) -> dict[str, str]:
    if not _AGENT.fullmatch(agent):
        raise SandboxConfigError("agent label contains invalid characters")
    port = _port(proxy_port)
    ca = str(Path(ca_path).expanduser().absolute())
    proxy = f"http://127.0.0.1:{port}"
    env = dict(base)
    for key in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
        "GRPC_PROXY",
        "grpc_proxy",
    ):
        env[key] = proxy
    env.update(
        {
            "NO_PROXY": "",
            "no_proxy": "",
            "NODE_USE_ENV_PROXY": "1",
            "NODE_EXTRA_CA_CERTS": ca,
            "CURL_CA_BUNDLE": ca,
            "REQUESTS_CA_BUNDLE": ca,
            "SSL_CERT_FILE": ca,
            "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH": ca,
            "ATLAS_EGRESS_AGENT": agent,
        }
    )
    return env


def build_sandbox_command(
    *, proxy_port: int, argv: Sequence[str], allow_loopback: bool = False
) -> list[str]:
    if not argv or any(
        not isinstance(part, str) or not part or "\x00" in part for part in argv
    ):
        raise SandboxConfigError("sandbox requires a non-empty argument vector")
    return [
        "sandbox-exec",
        "-p",
        render_seatbelt_profile(proxy_port, allow_loopback=allow_loopback),
        *argv,
    ]


class SandboxRuntimeError(RuntimeError):
    """Raised when the proxy/sandbox lifecycle cannot preserve capture coverage."""


def _wait_for_proxy(proxy: subprocess.Popen[bytes], port: int, ca_path: Path) -> None:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if proxy.poll() is not None:
            raise SandboxRuntimeError(
                f"proxy exited during startup with code {proxy.returncode}"
            )
        if ca_path.is_file():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise SandboxRuntimeError(
        "proxy did not become ready before the 30 second deadline"
    )


def _private_json(path: Path, value: dict[str, Any]) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(
            value,
            handle,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def run_sandboxed_agent(
    *,
    agent: str,
    argv: Sequence[str],
    state_dir: str | Path,
    proxy_port: int,
    mitmdump: str,
    repo_root: str | Path,
    base_env: Mapping[str, str] | None = None,
    extra_proxy_options: Sequence[str] = (),
    allow_loopback: bool = False,
) -> dict[str, Any]:
    if not _AGENT.fullmatch(agent):
        raise SandboxConfigError("agent label contains invalid characters")
    state = Path(state_dir).expanduser().absolute()
    repo = Path(repo_root).resolve()
    store = CaptureStore(state)
    policy_path = state / "policy.json"
    if policy_path.is_file():
        DestinationPolicy.load(policy_path)
    source_env = dict(os.environ if base_env is None else base_env)
    proxy_env = {
        key: source_env[key]
        for key in (
            "HOME",
            "PATH",
            "USER",
            "LOGNAME",
            "TMPDIR",
            "__CF_USER_TEXT_ENCODING",
        )
        if key in source_env
    }
    proxy_env.update(
        {
            "LC_ALL": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": str(repo),
            "ATLAS_EGRESS_STATE": str(state),
            "ATLAS_EGRESS_AGENT": agent,
        }
    )
    if policy_path.is_file():
        proxy_env["ATLAS_EGRESS_POLICY"] = str(policy_path)
    addon = Path(__file__).resolve().parent / "addon.py"
    proxy_command = build_mitmdump_command(
        mitmdump=mitmdump,
        addon_path=addon,
        state_dir=state,
        mode="regular",
        listen_port=proxy_port,
        extra_options=extra_proxy_options,
    )
    log_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    log_fd = os.open(state / "proxy.log", log_flags, 0o600)
    proxy_log = os.fdopen(log_fd, "wb")
    proxy: subprocess.Popen[bytes] | None = None
    child: subprocess.Popen[bytes] | None = None
    child_returncode: int | None = None
    try:
        proxy = subprocess.Popen(
            proxy_command,
            stdin=subprocess.DEVNULL,
            stdout=proxy_log,
            stderr=subprocess.STDOUT,
            env=proxy_env,
        )
        ca_path = state / "mitmproxy" / "mitmproxy-ca-cert.pem"
        _wait_for_proxy(proxy, proxy_port, ca_path)
        child_env = build_agent_environment(
            source_env,
            agent=agent,
            proxy_port=proxy_port,
            ca_path=ca_path,
        )
        child = subprocess.Popen(
            build_sandbox_command(
                proxy_port=proxy_port, argv=argv, allow_loopback=allow_loopback
            ),
            env=child_env,
            start_new_session=True,
        )
        while child_returncode is None:
            child_returncode = child.poll()
            if child_returncode is not None:
                break
            if proxy.poll() is not None:
                child.terminate()
                child.wait(timeout=10)
                raise SandboxRuntimeError(
                    "proxy died while the sandboxed agent was active"
                )
            time.sleep(0.1)
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        if proxy is not None and proxy.poll() is None:
            proxy.terminate()
            try:
                proxy.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proxy.kill()
                proxy.wait(timeout=5)
        proxy_log.close()
    receipt: dict[str, Any] = {
        "schema": "atlas.egress.sandbox_run.v1",
        "agent": agent,
        "command_name": Path(argv[0]).name,
        "state_dir": str(state),
        "proxy_log": str(state / "proxy.log"),
        "child_pid": child.pid if child is not None else None,
        "proxy_pid": proxy.pid if proxy is not None else None,
        "child_returncode": child_returncode,
        "proxy_returncode": proxy.returncode if proxy is not None else None,
        "capture": store.verify(),
    }
    _private_json(state / "run-receipt.json", receipt)
    if not receipt["capture"]["valid"]:
        raise SandboxRuntimeError(
            f"capture verification failed: {receipt['capture']['errors']}"
        )
    return receipt
