from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

from atlas_core.egress_observatory.triage import (
    ArtifactError,
    extract_network_indicators,
    find_named_artifacts,
    triage_artifact,
)


def test_indicator_extraction_finds_urls_ips_and_security_relevant_terms() -> None:
    data = (
        b"https://api.anthropic.com/v1/telemetry\x00"
        b"169.254.169.254\x00"
        b"com.apple.virtualization\x00"
        b"umber-finch.bin\x00"
    )

    indicators = extract_network_indicators(data)

    assert "https://api.anthropic.com/v1/telemetry" in indicators["urls"]
    assert "169.254.169.254" in indicators["ipv4"]
    assert "virtualization" in indicators["terms"]
    assert "umber-finch" in indicators["terms"]


@pytest.mark.skipif(
    sys.platform != "darwin",
    reason="expects a Mach-O system binary (/bin/ls); macOS only",
)
def test_macho_triage_hashes_and_inspects_without_executing() -> None:
    target = Path("/bin/ls")

    report = triage_artifact(target)

    assert report["sha256"] == hashlib.sha256(target.read_bytes()).hexdigest()
    assert report["size"] == target.stat().st_size
    assert "Mach-O" in report["file_type"]
    assert report["linked_libraries"]
    assert report["executed"] is False


def test_triage_rejects_symlinks_and_protected_paths(tmp_path) -> None:
    real = tmp_path / "artifact.bin"
    real.write_bytes(b"binary")
    link = tmp_path / "link.bin"
    link.symlink_to(real)

    with pytest.raises(ArtifactError):
        triage_artifact(link)
    with pytest.raises(ArtifactError):
        triage_artifact(Path.home() / ".ssh" / "unrelated-binary")
    with pytest.raises(ArtifactError):
        triage_artifact(Path.home() / "private-vault" / "unrelated-binary")


def test_named_artifact_search_is_bounded_and_never_reads_secret_files(
    tmp_path,
) -> None:
    claude = tmp_path / "Claude"
    nested = claude / "Resources"
    nested.mkdir(parents=True)
    target = nested / "umber-finch.bin"
    target.write_bytes(b"fixture")
    (nested / ".env").write_text("DO_NOT_READ=1")
    (nested / "credentials.json").write_text("DO_NOT_READ=1")

    found = find_named_artifacts(claude, names=("umber-finch.bin",))

    assert found == [str(target)]


def test_triage_rejects_sensitive_file_even_with_binary_extension(tmp_path) -> None:
    secret = tmp_path / "credentials.bin"
    secret.write_bytes(b"not for ingestion")

    with pytest.raises(ArtifactError):
        triage_artifact(secret)
