from __future__ import annotations

import plistlib

import pytest

from atlas_core.egress_observatory.runtime import (
    RuntimeConfigError,
    build_mitmdump_command,
    local_redirector_preflight,
    render_launch_agent,
    validate_intercept_spec,
)


def test_default_command_captures_all_local_applications_with_tls_verification(
    tmp_path,
) -> None:
    state = tmp_path / "state"
    addon = tmp_path / "addon.py"

    command = build_mitmdump_command(
        mitmdump="/usr/local/bin/mitmdump",
        addon_path=addon,
        state_dir=state,
    )

    assert command[:3] == ["/usr/local/bin/mitmdump", "--mode", "local"]
    assert "--ignore-hosts" not in command
    assert "--allow-hosts" not in command
    assert "ssl_insecure=false" in command
    assert f"confdir={state / 'mitmproxy'}" in command
    assert command[command.index("--scripts") + 1] == str(addon)


def test_process_targeting_is_optional_and_validated(tmp_path) -> None:
    spec = "Claude,Codex,Antigravity,Gemini,claude,codex,gemini,agy,opencode"
    assert validate_intercept_spec(spec) == spec

    command = build_mitmdump_command(
        mitmdump="mitmdump",
        addon_path=tmp_path / "addon.py",
        state_dir=tmp_path / "state",
        intercept_spec=spec,
    )
    assert command[2] == f"local:{spec}"

    for invalid in ("Claude;rm -rf /", "Claude\nCodex", "Claude Codex"):
        with pytest.raises(RuntimeConfigError):
            validate_intercept_spec(invalid)


def test_regular_mode_is_available_for_controlled_verification(tmp_path) -> None:
    command = build_mitmdump_command(
        mitmdump="mitmdump",
        addon_path=tmp_path / "addon.py",
        state_dir=tmp_path / "state",
        mode="regular",
        listen_host="127.0.0.1",
        listen_port=18080,
    )

    assert command[2] == "regular"
    assert command[command.index("--listen-host") + 1] == "127.0.0.1"
    assert command[command.index("--listen-port") + 1] == "18080"


def test_launch_agent_runs_at_login_and_restarts_without_shell(tmp_path) -> None:
    command = build_mitmdump_command(
        mitmdump="/usr/local/bin/mitmdump",
        addon_path=tmp_path / "addon.py",
        state_dir=tmp_path / "state",
    )

    plist = render_launch_agent(
        command=command,
        state_dir=tmp_path / "state",
        python_path="/repo",
    )
    parsed = plistlib.loads(plist)

    assert parsed["Label"] == "com.mek.atlas-egress"
    assert parsed["RunAtLoad"] is True
    assert parsed["KeepAlive"] is True
    assert parsed["ProgramArguments"] == command
    assert parsed["EnvironmentVariables"]["ATLAS_EGRESS_STATE"] == str(
        tmp_path / "state"
    )
    assert parsed["EnvironmentVariables"]["PYTHONPATH"] == "/repo"
    assert "shell" not in parsed


def test_redirector_preflight_detects_installed_application(tmp_path) -> None:
    app = tmp_path / "Mitmproxy Redirector.app"
    app.mkdir()

    report = local_redirector_preflight(tmp_path)

    assert report == {
        "app_present": True,
        "applications_writable": True,
        "can_start_or_install": True,
        "requires_privileged_install": False,
    }


def test_redirector_preflight_accepts_user_writable_install_location(tmp_path) -> None:
    report = local_redirector_preflight(tmp_path)

    assert report["app_present"] is False
    assert report["can_start_or_install"] is True
    assert report["requires_privileged_install"] is False


def test_redirector_preflight_reports_privileged_install_block(tmp_path) -> None:
    tmp_path.chmod(0o500)
    try:
        report = local_redirector_preflight(tmp_path)
    finally:
        tmp_path.chmod(0o700)

    assert report["app_present"] is False
    assert report["applications_writable"] is False
    assert report["can_start_or_install"] is False
    assert report["requires_privileged_install"] is True
