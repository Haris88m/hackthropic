from __future__ import annotations

import plistlib
import re
import shutil
import subprocess
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_UTC = timezone(timedelta(0))
_AGENT_APPS = ("Claude", "Codex", "Antigravity", "Gemini")
_AGENT_CLIS = ("claude", "codex", "gemini", "agy", "opencode")
_AI_EXECUTABLES = {
    "claude": "claude",
    "codex": "codex",
    "gemini": "gemini",
    "antigravity": "antigravity",
    "agy": "antigravity",
    "opencode": "opencode",
}
_CREDENTIAL_ARGUMENT = re.compile(
    r"(?i)(--?(?:api[-_]?key|token|password|secret|authorization|credential)(?:=|\s+))"
    r"(\"[^\"]*\"|'[^']*'|[^\s]+)"
)
_API_KEY_SHAPE = re.compile(r"\bsk-[A-Za-z0-9_-]{6,}\b")


def _redact_arguments(args: str) -> str:
    redacted = _CREDENTIAL_ARGUMENT.sub(
        lambda match: match.group(1) + "<redacted>", args
    )
    return _API_KEY_SHAPE.sub("<redacted>", redacted)


def parse_lsof(text: str) -> list[dict[str, Any]]:
    process: dict[str, Any] = {}
    descriptor: dict[str, Any] = {}
    sockets: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line:
            continue
        prefix, value = line[0], line[1:]
        if prefix == "p":
            process = {}
            descriptor = {}
            try:
                process["pid"] = int(value)
            except ValueError:
                process = {}
        elif prefix == "c":
            process["command"] = value
        elif prefix == "L":
            process["user"] = value
        elif prefix == "f":
            descriptor = {"fd": value}
        elif prefix == "P":
            descriptor["protocol"] = value
        elif prefix == "n" and "pid" in process:
            local, separator, remote = value.partition("->")
            sockets.append(
                {
                    **process,
                    **descriptor,
                    "endpoint": value,
                    "local": local,
                    "remote": remote if separator else None,
                }
            )
    return sockets


def parse_processes(text: str) -> list[dict[str, Any]]:
    processes: list[dict[str, Any]] = []
    for line in text.splitlines():
        fields = line.strip().split(None, 3)
        if len(fields) != 4:
            continue
        try:
            pid, ppid, uid = (int(fields[index]) for index in range(3))
        except ValueError:
            continue
        args = fields[3]
        argv0 = args.split(maxsplit=1)[0] if args else ""
        processes.append(
            {
                "pid": pid,
                "ppid": ppid,
                "uid": uid,
                "executable": argv0,
                "command": Path(argv0).name,
                "args": _redact_arguments(args),
            }
        )
    return processes


def _vm_runtime(process: dict[str, Any]) -> str | None:
    executable = Path(process["executable"]).name.lower()
    full_path = process["executable"].lower()
    if executable.startswith("qemu-system") or executable in {"qemu", "qemu-img"}:
        return "qemu"
    if executable.startswith("com.docker.") or executable in {
        "docker",
        "dockerd",
        "containerd",
    }:
        return "docker"
    if executable in {"utm", "utmctl"}:
        return "utm"
    if executable.startswith("virtualbox") or executable in {
        "vboxmanage",
        "vboxheadless",
    }:
        return "virtualbox"
    if "vmware" in executable or executable in {"vmrun", "vmx"}:
        return "vmware"
    if executable in {"prlctl", "prl_client_app", "prl_disp_service", "parallels"}:
        return "parallels"
    if executable in {"orb", "orbstack", "colima", "limactl", "lima", "vfkit"}:
        return "orbstack" if executable in {"orb", "orbstack"} else "lima"
    if "/virtualization.framework/" in full_path:
        return "apple_virtualization"
    return None


def detect_virtualization(processes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    detected: list[dict[str, Any]] = []
    for process in processes:
        runtime = _vm_runtime(process)
        if runtime:
            detected.append({**process, "runtime": runtime})
    return detected


def detect_ai_processes(processes: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    detected: list[dict[str, Any]] = []
    for process in processes:
        name = Path(process["executable"]).name.lower()
        if name in _AI_EXECUTABLES:
            detected.append({**process, "agent": _AI_EXECUTABLES[name]})
    return detected


def discover_installed_agents(
    application_dirs: Iterable[str | Path],
    *,
    which: Callable[[str], str | None] = shutil.which,
) -> list[dict[str, Any]]:
    discovered: list[dict[str, Any]] = []
    seen: set[str] = set()
    for directory in application_dirs:
        root = Path(directory).expanduser()
        for name in _AGENT_APPS:
            app = root / f"{name}.app"
            info_path = app / "Contents" / "Info.plist"
            if not app.is_dir() or not info_path.is_file() or str(app) in seen:
                continue
            try:
                with info_path.open("rb") as handle:
                    info = plistlib.load(handle)
            except (OSError, plistlib.InvalidFileException, ValueError):
                continue
            executable_name = info.get("CFBundleExecutable", name)
            executable = app / "Contents" / "MacOS" / executable_name
            discovered.append(
                {
                    "name": name,
                    "kind": "application",
                    "path": str(app),
                    "bundle_id": info.get("CFBundleIdentifier"),
                    "version": info.get("CFBundleShortVersionString"),
                    "executable": str(executable) if executable.is_file() else None,
                    "sha256": None,
                }
            )
            seen.add(str(app))
    for name in _AGENT_CLIS:
        resolved = which(name)
        if not resolved or resolved in seen:
            continue
        discovered.append(
            {
                "name": name,
                "kind": "cli",
                "path": resolved,
                "bundle_id": None,
                "version": None,
                "executable": resolved,
                "sha256": None,
            }
        )
        seen.add(resolved)
    return discovered


def _run(command: list[str], warnings: list[str]) -> str:
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            check=False,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        warnings.append(f"{command[0]}:{type(exc).__name__}")
        return ""
    if result.returncode not in {0, 1}:
        warnings.append(f"{command[0]}:exit_{result.returncode}")
    return result.stdout.decode("utf-8", "replace")


def collect_host_snapshot(
    *,
    application_dirs: Iterable[str | Path] | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    listener_text = _run(
        ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcfnLP"], warnings
    )
    udp_text = _run(["lsof", "-nP", "-iUDP", "-F", "pcfnLP"], warnings)
    established_text = _run(
        ["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcfnLP"], warnings
    )
    process_text = _run(["ps", "-axo", "pid=,ppid=,uid=,args="], warnings)
    processes = parse_processes(process_text)
    if application_dirs is None:
        application_dirs = (Path("/Applications"), Path.home() / "Applications")
    virtual_machines = detect_virtualization(processes)
    vm_pids = {entry["pid"] for entry in virtual_machines}
    established = parse_lsof(established_text)
    for vm in virtual_machines:
        vm["outbound"] = [
            socket for socket in established if socket["pid"] == vm["pid"]
        ]
    return {
        "schema": "atlas.egress.host_snapshot.v1",
        "captured_at": datetime.now(_UTC).isoformat().replace("+00:00", "Z"),
        "listeners": parse_lsof(listener_text) + parse_lsof(udp_text),
        "established": established,
        "ai_processes": detect_ai_processes(processes),
        "virtualization": virtual_machines,
        "vm_outbound_pid_count": len(vm_pids),
        "installed_agents": discover_installed_agents(application_dirs),
        "warnings": warnings,
    }
