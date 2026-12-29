from __future__ import annotations

import plistlib

from atlas_core.egress_observatory.host import (
    detect_virtualization,
    discover_installed_agents,
    parse_lsof,
    parse_processes,
)

LSOF_SAMPLE = """p997
crapportd
Ltestuser
f13
PTCP
n*:49295
f15
PTCP
n*:49295
p4816
cpython3.13
Ltestuser
f9
PTCP
n127.0.0.1:54726->127.0.0.1:8080
f10
PUDP
n[::1]:54727
"""


def test_lsof_parser_preserves_pid_protocol_and_endpoint_direction() -> None:
    sockets = parse_lsof(LSOF_SAMPLE)

    assert sockets[0] == {
        "pid": 997,
        "command": "rapportd",
        "user": "testuser",
        "fd": "13",
        "protocol": "TCP",
        "endpoint": "*:49295",
        "local": "*:49295",
        "remote": None,
    }
    assert sockets[2]["local"] == "127.0.0.1:54726"
    assert sockets[2]["remote"] == "127.0.0.1:8080"
    assert sockets[3]["local"] == "[::1]:54727"
    assert sockets[3]["protocol"] == "UDP"


def test_process_parser_detects_ai_agents_and_vm_runtimes() -> None:
    processes = parse_processes(
        "  101 1 501 /Applications/Claude.app/Contents/MacOS/Claude --flag\n"
        "  102 1 501 qemu-system-aarch64 -m 2048\n"
        "  103 1 0 /usr/libexec/taskgated\n"
        "  104 102 501 /Applications/Docker.app/Contents/Resources/bin/com.docker.backend\n"
    )

    virtualization = detect_virtualization(processes)

    assert [entry["pid"] for entry in virtualization] == [102, 104]
    assert virtualization[0]["runtime"] == "qemu"
    assert virtualization[1]["runtime"] == "docker"
    assert virtualization[0]["ppid"] == 1
    assert virtualization[1]["ppid"] == 102


def test_vm_detector_does_not_match_unrelated_words() -> None:
    processes = parse_processes(
        "50 1 501 /usr/bin/python3 -c print('qemu is only text')\n"
    )

    assert detect_virtualization(processes) == []


def test_process_parser_redacts_credentials_from_recorded_arguments() -> None:
    processes = parse_processes(
        "60 1 501 /usr/local/bin/claude --api-key=sk-live-do-not-record "
        "--token another-secret --model safe-model\n"
    )

    recorded = processes[0]["args"]
    assert "sk-live-do-not-record" not in recorded
    assert "another-secret" not in recorded
    assert "--model safe-model" in recorded
    assert "<redacted>" in recorded


def test_installed_agent_discovery_reads_public_bundle_metadata(tmp_path) -> None:
    app = tmp_path / "Claude.app"
    contents = app / "Contents"
    contents.mkdir(parents=True)
    (contents / "Info.plist").write_bytes(
        plistlib.dumps(
            {
                "CFBundleIdentifier": "com.anthropic.claudefordesktop",
                "CFBundleExecutable": "Claude",
                "CFBundleShortVersionString": "1.2.3",
            }
        )
    )
    executable = contents / "MacOS" / "Claude"
    executable.parent.mkdir()
    executable.write_bytes(b"test-binary")

    discovered = discover_installed_agents((tmp_path,), which=lambda name: None)

    assert discovered == [
        {
            "name": "Claude",
            "kind": "application",
            "path": str(app),
            "bundle_id": "com.anthropic.claudefordesktop",
            "version": "1.2.3",
            "executable": str(executable),
            "sha256": None,
        }
    ]


def test_cli_agent_discovery_records_real_path_not_content(tmp_path) -> None:
    executable = tmp_path / "gemini"
    executable.write_text("#!/bin/sh\n")

    discovered = discover_installed_agents(
        (), which=lambda name: str(executable) if name == "gemini" else None
    )

    assert discovered[0]["kind"] == "cli"
    assert discovered[0]["name"] == "gemini"
    assert discovered[0]["path"] == str(executable)
    assert discovered[0]["sha256"] is None
