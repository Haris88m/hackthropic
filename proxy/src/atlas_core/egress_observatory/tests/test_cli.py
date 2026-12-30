from __future__ import annotations

import json
import plistlib
import socket
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.cli import main
from atlas_core.egress_observatory.policy import DestinationPolicy


def test_verify_command_returns_real_chain_report(tmp_path, capsys) -> None:
    state = tmp_path / "state"
    CaptureStore(state).append("test", {"ok": True})

    result = main(["--state", str(state), "verify"])

    assert result == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True


def test_proxy_command_is_machine_readable_and_defaults_to_local(
    tmp_path, capsys
) -> None:
    result = main(
        [
            "--state",
            str(tmp_path / "state"),
            "proxy-command",
            "--mitmdump",
            "/opt/test/mitmdump",
        ]
    )

    assert result == 0
    command = json.loads(capsys.readouterr().out)
    assert command[:3] == ["/opt/test/mitmdump", "--mode", "local"]


def test_launch_agent_command_emits_valid_plist(tmp_path, capsys) -> None:
    result = main(
        [
            "--state",
            str(tmp_path / "state"),
            "launch-agent",
            "--mitmdump",
            "/opt/test/mitmdump",
        ]
    )

    assert result == 0
    parsed = plistlib.loads(capsys.readouterr().out.encode())
    assert parsed["ProgramArguments"][:3] == ["/opt/test/mitmdump", "--mode", "local"]
    assert parsed["RunAtLoad"] is True


def test_triage_command_enforces_explicit_size_bound(capsys) -> None:
    # Hosted Linux uses /bin -> /usr/bin; resolve so the size check, not the
    # deliberate symlink rejection, is the behavior under test.
    result = main(["triage", str(Path("/bin/ls").resolve()), "--max-bytes", "1"])

    assert result == 2
    assert "exceeds 1 byte" in capsys.readouterr().err


def test_policy_init_creates_private_loadable_policy_without_overwrite(
    tmp_path, capsys
) -> None:
    state = tmp_path / "state"
    args = ["--state", str(state), "policy-init", "--default-deny"]

    assert main(args) == 0
    policy_path = state / "policy.json"
    assert stat.S_IMODE(policy_path.stat().st_mode) == 0o600
    assert DestinationPolicy.load(policy_path).default_action == "deny"
    assert main(args) == 2
    assert "refusing to overwrite" in capsys.readouterr().err


def test_repo_entrypoint_executes_real_cli(tmp_path) -> None:
    state = tmp_path / "state"
    CaptureStore(state).append("entrypoint", {"ok": True})
    entrypoint = Path(__file__).resolve().parents[3] / "atlas-egress"

    result = subprocess.run(
        [sys.executable, "-I", "-B", str(entrypoint), "--state", str(state), "verify"],
        capture_output=True,
        timeout=20,
        check=False,
    )

    assert result.returncode == 0, result.stderr.decode()
    assert json.loads(result.stdout)["valid"] is True


@pytest.mark.skipif(
    sys.platform != "darwin",
    reason="runs a real sandbox-exec (Seatbelt) child; macOS only",
)
def test_run_command_executes_real_sandboxed_child(tmp_path, capsys) -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    result = main(
        [
            "--state",
            str(tmp_path / "state"),
            "run",
            "--agent",
            "test-true",
            "--port",
            str(port),
            "--",
            "/usr/bin/true",
        ]
    )

    assert result == 0, capsys.readouterr().err
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["agent"] == "test-true"
    assert receipt["capture"]["valid"] is True
