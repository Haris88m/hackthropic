from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from atlas_core.egress_observatory.capture import CaptureError, CaptureStore
from atlas_core.egress_observatory.host import collect_host_snapshot
from atlas_core.egress_observatory.policy import PolicyError
from atlas_core.egress_observatory.runtime import (
    RuntimeConfigError,
    build_mitmdump_command,
    local_redirector_preflight,
    render_launch_agent,
)
from atlas_core.egress_observatory.sandbox import (
    SandboxConfigError,
    SandboxRuntimeError,
    run_sandboxed_agent,
)
from atlas_core.egress_observatory.triage import (
    ArtifactError,
    find_named_artifacts,
    triage_artifact,
)


def _print_json(value: Any) -> None:
    print(
        json.dumps(
            value,
            ensure_ascii=False,
            allow_nan=False,
            sort_keys=True,
            separators=(",", ":"),
        )
    )


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _command(args: argparse.Namespace) -> list[str]:
    return build_mitmdump_command(
        mitmdump=args.mitmdump,
        addon_path=Path(__file__).resolve().parent / "addon.py",
        state_dir=args.state,
        mode=getattr(args, "mode", "local"),
        intercept_spec=getattr(args, "intercept", None),
        listen_port=getattr(args, "port", 18080),
    )


def _mitmproxy_python(mitmdump: str) -> str | None:
    try:
        with open(mitmdump, "rb") as handle:
            first = handle.readline(4096)
    except OSError:
        return None
    if not first.startswith(b"#!"):
        return None
    interpreter = first[2:].strip().decode("utf-8", "replace")
    return (
        interpreter
        if interpreter.startswith("/") and Path(interpreter).is_file()
        else None
    )


def _doctor(mitmdump: str) -> dict[str, Any]:
    resolved = shutil.which(mitmdump) or mitmdump
    redirector = local_redirector_preflight()
    report: dict[str, Any] = {
        "schema": "atlas.egress.doctor.v1",
        "mitmdump": resolved,
        "mitmdump_present": Path(resolved).is_file(),
        "local_capture_available": False,
        "local_capture_ready": False,
        "local_capture_unavailable_reason": "mitmdump_not_found",
        "redirector": redirector,
        "version": None,
        "tools": {
            name: shutil.which(name)
            for name in ("lsof", "file", "otool", "r2", "openssl", "curl")
        },
        "system_extension_approved": "not_probed",
        "ca_trusted": "not_probed",
        "enforcement_verified": False,
    }
    if not report["mitmdump_present"]:
        return report
    version = subprocess.run(
        [resolved, "--version"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=20,
        check=False,
    )
    report["version"] = (
        version.stdout.decode("utf-8", "replace").splitlines()[0]
        if version.returncode == 0
        else None
    )
    interpreter = _mitmproxy_python(resolved)
    if interpreter:
        probe = subprocess.run(
            [
                interpreter,
                "-I",
                "-B",
                "-c",
                (
                    "from mitmproxy_rs.local import LocalRedirector; "
                    "print(repr(LocalRedirector.unavailable_reason()))"
                ),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=20,
            check=False,
        )
        reason = probe.stdout.decode("utf-8", "replace").strip()
        if probe.returncode == 0 and reason == "None":
            report["local_capture_available"] = True
            report["local_capture_unavailable_reason"] = None
        else:
            report["local_capture_unavailable_reason"] = (
                reason or f"probe_exit_{probe.returncode}"
            )
    else:
        report["local_capture_unavailable_reason"] = "python_interpreter_not_found"
    report["local_capture_ready"] = bool(
        report["local_capture_available"] and redirector["can_start_or_install"]
    )
    return report


def _scan(state: Path) -> dict[str, Any]:
    snapshot = collect_host_snapshot()
    artifact_root = Path.home() / "Library" / "Application Support" / "Claude"
    artifacts: list[dict[str, Any]] = []
    for artifact in find_named_artifacts(artifact_root):
        try:
            artifacts.append(triage_artifact(artifact))
        except ArtifactError as exc:
            artifacts.append({"path": artifact, "error": str(exc), "executed": False})
    snapshot["named_artifacts"] = artifacts
    CaptureStore(state).append("host_snapshot", snapshot)
    return snapshot


def _write_policy(state: Path, default_action: str) -> None:
    CaptureStore(state)
    path = state / "policy.json"
    payload = {
        "schema": "atlas.egress.policy.v1",
        "default_action": default_action,
        "allow": [],
        "deny": [],
    }
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, sort_keys=True, separators=(",", ":"))
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="atlas-egress")
    parser.add_argument("--state", default="~/.atlas_egress")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("doctor", "scan", "verify"):
        sub.add_parser(name)
    triage = sub.add_parser("triage")
    triage.add_argument("path")
    triage.add_argument("--max-bytes", type=int, default=256 * 1024 * 1024)
    find = sub.add_parser("find-umber")
    find.add_argument("path", nargs="?")
    policy = sub.add_parser("policy-init")
    policy.add_argument("--default-deny", action="store_true")
    for name in ("proxy-command", "launch-agent", "proxy"):
        item = sub.add_parser(name)
        item.add_argument("--mitmdump", default=shutil.which("mitmdump") or "mitmdump")
        if name == "proxy-command":
            item.add_argument("--mode", choices=("local", "regular"), default="local")
            item.add_argument("--intercept")
            item.add_argument("--port", type=int, default=18080)
    run = sub.add_parser("run")
    run.add_argument("--agent", required=True)
    run.add_argument("--port", type=int, default=18080)
    run.add_argument("--allow-loopback", action="store_true")
    run.add_argument("--mitmdump", default=shutil.which("mitmdump") or "mitmdump")
    run.add_argument("argv", nargs=argparse.REMAINDER)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    state = Path(args.state).expanduser()
    try:
        if args.command == "doctor":
            _print_json(
                _doctor(
                    args.mitmdump
                    if hasattr(args, "mitmdump")
                    else (shutil.which("mitmdump") or "mitmdump")
                )
            )
        elif args.command == "scan":
            _print_json(_scan(state))
        elif args.command == "verify":
            _print_json(CaptureStore(state).verify())
        elif args.command == "triage":
            _print_json(triage_artifact(args.path, max_bytes=args.max_bytes))
        elif args.command == "find-umber":
            root = args.path or str(
                Path.home() / "Library" / "Application Support" / "Claude"
            )
            _print_json(find_named_artifacts(root))
        elif args.command == "policy-init":
            _write_policy(state, "deny" if args.default_deny else "allow")
            _print_json(
                {
                    "policy": str(state / "policy.json"),
                    "default_action": "deny" if args.default_deny else "allow",
                }
            )
        elif args.command == "proxy-command":
            _print_json(_command(args))
        elif args.command == "launch-agent":
            sys.stdout.write(
                render_launch_agent(
                    command=_command(args),
                    state_dir=state,
                    python_path=str(_repo_root()),
                ).decode()
            )
        elif args.command == "proxy":
            redirector = local_redirector_preflight()
            if not redirector["can_start_or_install"]:
                raise RuntimeConfigError(
                    "mitmproxy redirector is absent and /Applications is not writable; "
                    "complete the privileged redirector installation first"
                )
            CaptureStore(state)
            command = _command(args)
            env = {
                key: os.environ[key]
                for key in (
                    "HOME",
                    "PATH",
                    "USER",
                    "LOGNAME",
                    "TMPDIR",
                    "__CF_USER_TEXT_ENCODING",
                )
                if key in os.environ
            }
            env.update(
                {
                    "LC_ALL": "C",
                    "PYTHONDONTWRITEBYTECODE": "1",
                    "PYTHONPATH": str(_repo_root()),
                    "ATLAS_EGRESS_STATE": str(state),
                }
            )
            if (state / "policy.json").is_file():
                env["ATLAS_EGRESS_POLICY"] = str(state / "policy.json")
            os.execve(command[0], command, env)
        elif args.command == "run":
            child_argv = list(args.argv)
            if child_argv and child_argv[0] == "--":
                child_argv = child_argv[1:]
            receipt = run_sandboxed_agent(
                agent=args.agent,
                argv=child_argv,
                state_dir=state,
                proxy_port=args.port,
                mitmdump=args.mitmdump,
                repo_root=_repo_root(),
                allow_loopback=args.allow_loopback,
            )
            _print_json(receipt)
            return int(receipt["child_returncode"] or 0)
        else:
            raise RuntimeConfigError(f"unknown command: {args.command}")
        return 0
    except FileExistsError:
        print("refusing to overwrite existing policy", file=sys.stderr)
        return 2
    except (
        ArtifactError,
        CaptureError,
        PolicyError,
        RuntimeConfigError,
        SandboxConfigError,
        SandboxRuntimeError,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"atlas-egress: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
