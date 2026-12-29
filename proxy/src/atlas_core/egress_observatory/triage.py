from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path
from typing import Any

_PROTECTED_PARTS = {
    ".ssh",
    ".aws",
    ".gnupg",
    "private-vault",
    "vault_secrets",
}
_SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".kdbx"}
_SENSITIVE_NAME_PARTS = ("credential", "secret", "cookie", "login data", "id_rsa")
_URL = re.compile(rb"https?://[^\x00-\x20\"'<>\\]{4,2048}")
_IPV4 = re.compile(rb"(?<![0-9])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9])")
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
_TERMS = (
    "virtualization",
    "umber-finch",
    "socket",
    "telemetry",
    "keylog",
    "screenshot",
    "browser",
    "http_proxy",
    "https_proxy",
)


class ArtifactError(ValueError):
    """Raised when an artifact is unsafe or unsuitable for static ingestion."""


def _safe_path(path: str | Path) -> Path:
    candidate = Path(path).expanduser().absolute()
    if candidate.is_symlink():
        raise ArtifactError("artifact must not be a symlink")
    if any(part in _PROTECTED_PARTS for part in candidate.parts):
        raise ArtifactError("artifact path is protected")
    name = candidate.name.lower()
    if name == ".env" or name.startswith(".env."):
        raise ArtifactError("artifact is an environment file")
    if candidate.suffix.lower() in _SENSITIVE_SUFFIXES:
        raise ArtifactError("artifact suffix is sensitive")
    if any(part in name for part in _SENSITIVE_NAME_PARTS):
        raise ArtifactError("artifact name indicates credential material")
    return candidate


def extract_network_indicators(data: bytes) -> dict[str, list[str]]:
    strings = b"\n".join(_PRINTABLE.findall(data))
    urls = sorted({match.decode("utf-8", "replace") for match in _URL.findall(strings)})
    addresses: set[str] = set()
    for raw in _IPV4.findall(strings):
        try:
            addresses.add(str(ipaddress.IPv4Address(raw.decode("ascii"))))
        except (ipaddress.AddressValueError, UnicodeDecodeError):
            continue
    lowered = strings.lower()
    terms = sorted(term for term in _TERMS if term.encode("ascii") in lowered)
    return {"urls": urls, "ipv4": sorted(addresses), "terms": terms}


def find_named_artifacts(
    root: str | Path,
    *,
    names: Iterable[str] = ("umber-finch.bin",),
    max_results: int = 100,
) -> list[str]:
    base = _safe_path(root)
    wanted = set(names)
    if not wanted or any(
        not isinstance(name, str) or not name or "/" in name for name in wanted
    ):
        raise ArtifactError("artifact names must be simple non-empty filenames")
    found: list[str] = []
    for directory, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(
            name
            for name in dirnames
            if name not in _PROTECTED_PARTS
            and not (Path(directory) / name).is_symlink()
        )
        for filename in sorted(filenames):
            candidate = Path(directory) / filename
            try:
                safe = _safe_path(candidate)
            except ArtifactError:
                continue
            if filename in wanted and safe.is_file() and not safe.is_symlink():
                found.append(str(safe))
                if len(found) >= max_results:
                    return found
    return found


def _command(command: list[str]) -> tuple[int, str]:
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=20,
            check=False,
            env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 127, type(exc).__name__
    return result.returncode, result.stdout[: 2 * 1024 * 1024].decode(
        "utf-8", "replace"
    )


def triage_artifact(
    path: str | Path, *, max_bytes: int = 256 * 1024 * 1024
) -> dict[str, Any]:
    target = _safe_path(path)
    if not target.is_file():
        raise ArtifactError("artifact is not a regular file")
    size = target.stat().st_size
    if size > max_bytes:
        raise ArtifactError(f"artifact exceeds {max_bytes} byte ingestion limit")
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    file_rc, file_type = _command(["file", "-b", str(target)])
    report: dict[str, Any] = {
        "schema": "atlas.egress.artifact.v1",
        "path": str(target),
        "size": size,
        "sha256": digest.hexdigest(),
        "file_type": file_type.strip() if file_rc == 0 else "unavailable",
        "linked_libraries": [],
        "indicators": {"urls": [], "ipv4": [], "terms": []},
        "executed": False,
    }
    with target.open("rb") as handle:
        report["indicators"] = extract_network_indicators(handle.read())
    if "Mach-O" in report["file_type"]:
        otool_rc, otool = _command(["otool", "-hv", "-L", str(target)])
        report["otool_exit"] = otool_rc
        if otool_rc == 0:
            libraries: list[str] = []
            for line in otool.splitlines():
                stripped = line.strip()
                if stripped.startswith("/") and " (" in stripped:
                    libraries.append(stripped.split(" (", 1)[0])
            report["linked_libraries"] = libraries
    return report
