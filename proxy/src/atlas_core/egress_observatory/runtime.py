from __future__ import annotations

import os
import plistlib
import re
from collections.abc import Iterable
from pathlib import Path

_SPEC_PART = re.compile(r"!?[A-Za-z0-9_.+/=-]+\Z")


class RuntimeConfigError(ValueError):
    """Raised when proxy runtime configuration is invalid."""


def local_redirector_preflight(
    applications_dir: str | Path = "/Applications",
) -> dict[str, bool]:
    root = Path(applications_dir)
    app_present = (root / "Mitmproxy Redirector.app").is_dir()
    writable = os.access(root, os.W_OK)
    return {
        "app_present": app_present,
        "applications_writable": writable,
        "can_start_or_install": app_present or writable,
        "requires_privileged_install": not app_present and not writable,
    }


def validate_intercept_spec(spec: str) -> str:
    if not isinstance(spec, str) or not spec or len(spec) > 1024:
        raise RuntimeConfigError(
            "intercept specification must be non-empty and bounded"
        )
    parts = spec.split(",")
    if any(not part or not _SPEC_PART.fullmatch(part) for part in parts):
        raise RuntimeConfigError("intercept specification contains invalid characters")
    return spec


def build_mitmdump_command(
    *,
    mitmdump: str,
    addon_path: str | Path,
    state_dir: str | Path,
    mode: str = "local",
    intercept_spec: str | None = None,
    listen_host: str = "127.0.0.1",
    listen_port: int = 18080,
    extra_options: Iterable[str] = (),
) -> list[str]:
    if mode not in {"local", "regular"}:
        raise RuntimeConfigError("mode must be 'local' or 'regular'")
    if (
        not isinstance(listen_port, int)
        or isinstance(listen_port, bool)
        or not 1 <= listen_port <= 65535
    ):
        raise RuntimeConfigError("invalid listen port")
    if not listen_host or any(character.isspace() for character in listen_host):
        raise RuntimeConfigError("invalid listen host")
    mode_spec = mode
    if intercept_spec is not None:
        if mode != "local":
            raise RuntimeConfigError("intercept specifications require local mode")
        mode_spec += ":" + validate_intercept_spec(intercept_spec)
    command = [
        mitmdump,
        "--mode",
        mode_spec,
        "--listen-host",
        listen_host,
        "--listen-port",
        str(listen_port),
        "--set",
        f"confdir={Path(state_dir) / 'mitmproxy'}",
        "--set",
        "ssl_insecure=false",
        "--scripts",
        str(addon_path),
    ]
    for option in extra_options:
        if (
            not isinstance(option, str)
            or not option
            or "\x00" in option
            or "\n" in option
        ):
            raise RuntimeConfigError("invalid extra mitmproxy option")
        command.extend(["--set", option])
    return command


def render_launch_agent(
    *,
    command: list[str],
    state_dir: str | Path,
    python_path: str,
) -> bytes:
    if not command or any(not isinstance(part, str) or not part for part in command):
        raise RuntimeConfigError("launch agent requires a non-empty argument vector")
    state = Path(state_dir)
    payload = {
        "Label": "com.mek.atlas-egress",
        "ProgramArguments": command,
        "EnvironmentVariables": {
            "ATLAS_EGRESS_STATE": str(state),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": python_path,
        },
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 5,
        "WorkingDirectory": str(state),
        "StandardOutPath": str(state / "proxy.stdout.log"),
        "StandardErrorPath": str(state / "proxy.stderr.log"),
    }
    return plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True)
