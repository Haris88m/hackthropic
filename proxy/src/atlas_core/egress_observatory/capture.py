from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

_UTC = timezone(timedelta(0))
_ZERO_HASH = "0" * 64
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


class CaptureError(RuntimeError):
    """Raised when private capture storage cannot preserve its evidence contract."""


def _canonical(value: dict[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _event_hash(event: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(_canonical(unsigned)).hexdigest()


def _private_open(path: Path, flags: int, mode: int = 0o600) -> int:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | nofollow, mode)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CaptureError(f"not a regular capture file: {path}")
        os.fchmod(fd, mode)
        return fd
    except Exception:
        os.close(fd)
        raise


class CaptureStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.bodies = self.root / "bodies"
        self.ledger = self.root / "events.jsonl"
        self._lock = threading.Lock()
        try:
            self.root.mkdir(parents=True, mode=0o700, exist_ok=True)
            self.bodies.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.root, 0o700)
            os.chmod(self.bodies, 0o700)
            if self.root.is_symlink() or self.bodies.is_symlink():
                raise CaptureError("capture directories must not be symlinks")
        except OSError as exc:
            raise CaptureError(f"cannot initialize capture store: {self.root}") from exc
        self._sequence = 0
        self._prev_hash = _ZERO_HASH
        if self.ledger.exists():
            events, errors = self._read_events()
            if errors:
                raise CaptureError(
                    "existing capture chain is invalid: " + ",".join(errors)
                )
            if events:
                self._sequence = events[-1]["sequence"]
                self._prev_hash = events[-1]["event_hash"]

    @staticmethod
    def _body_relative(digest: str) -> str:
        return f"bodies/{digest[:2]}/{digest}.bin"

    def _body_path(self, ref: dict[str, Any]) -> Path:
        digest = ref.get("sha256")
        if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
            raise CaptureError("invalid body digest")
        if ref.get("path") != self._body_relative(digest):
            raise CaptureError("invalid body path")
        return self.root / self._body_relative(digest)

    def put_body(self, body: bytes) -> dict[str, Any]:
        if not isinstance(body, bytes):
            raise TypeError("captured body must be bytes")
        digest = hashlib.sha256(body).hexdigest()
        ref = {
            "path": self._body_relative(digest),
            "sha256": digest,
            "bytes": len(body),
        }
        path = self._body_path(ref)
        path.parent.mkdir(mode=0o700, exist_ok=True)
        os.chmod(path.parent, 0o700)
        if path.exists():
            if self.read_body(ref) != body:
                raise CaptureError(f"body digest collision or corruption: {digest}")
            return ref
        try:
            fd = _private_open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL)
        except FileExistsError:
            if self.read_body(ref) != body:
                raise CaptureError(f"body digest collision or corruption: {digest}")
            return ref
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(body)
                handle.flush()
                os.fsync(handle.fileno())
        except Exception:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        return ref

    def read_body(self, ref: dict[str, Any]) -> bytes:
        path = self._body_path(ref)
        try:
            fd = _private_open(path, os.O_RDONLY)
            with os.fdopen(fd, "rb") as handle:
                body = handle.read()
        except OSError as exc:
            raise CaptureError(
                f"cannot read captured body: {ref.get('sha256')}"
            ) from exc
        if len(body) != ref.get("bytes") or hashlib.sha256(body).hexdigest() != ref.get(
            "sha256"
        ):
            raise CaptureError(
                f"captured body failed verification: {ref.get('sha256')}"
            )
        return body

    def append(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(kind, str) or not kind or not isinstance(payload, dict):
            raise TypeError("event kind must be non-empty and payload must be a dict")
        _canonical(payload)
        with self._lock:
            event: dict[str, Any] = {
                "schema": "atlas.egress.event.v1",
                "sequence": self._sequence + 1,
                "timestamp": datetime.now(_UTC).isoformat().replace("+00:00", "Z"),
                "kind": kind,
                "payload": payload,
                "prev_hash": self._prev_hash,
            }
            event["event_hash"] = _event_hash(event)
            encoded = _canonical(event) + b"\n"
            fd = _private_open(self.ledger, os.O_WRONLY | os.O_APPEND | os.O_CREAT)
            try:
                with os.fdopen(fd, "ab") as handle:
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise CaptureError("cannot append capture event") from exc
            self._sequence = event["sequence"]
            self._prev_hash = event["event_hash"]
            return event

    def _read_events(self) -> tuple[list[dict[str, Any]], list[str]]:
        events: list[dict[str, Any]] = []
        errors: list[str] = []
        if not self.ledger.exists():
            return events, errors
        try:
            fd = _private_open(self.ledger, os.O_RDONLY)
            with os.fdopen(fd, "rb") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            return [], [f"ledger_read_error:{exc.__class__.__name__}"]
        for line_number, line in enumerate(lines, 1):
            try:
                event = json.loads(line)
            except (UnicodeDecodeError, json.JSONDecodeError):
                errors.append(f"invalid_json:{line_number}")
                continue
            if not isinstance(event, dict):
                errors.append(f"invalid_event:{line_number}")
                continue
            events.append(event)
        previous = _ZERO_HASH
        for expected_sequence, event in enumerate(events, 1):
            sequence = event.get("sequence")
            if sequence != expected_sequence:
                errors.append(f"sequence_mismatch:{expected_sequence}")
            if event.get("prev_hash") != previous:
                errors.append(f"previous_hash_mismatch:{expected_sequence}")
            if event.get("event_hash") != _event_hash(event):
                errors.append(f"event_hash_mismatch:{expected_sequence}")
            if not isinstance(event.get("event_hash"), str):
                previous = ""
            else:
                previous = event["event_hash"]
        return events, errors

    def _verify_bodies(self, value: Any, errors: list[str]) -> None:
        if isinstance(value, dict):
            if {"path", "sha256", "bytes"}.issubset(value):
                try:
                    self.read_body(value)
                except (CaptureError, TypeError):
                    errors.append(f"body_hash_mismatch:{value.get('sha256')}")
            for child in value.values():
                self._verify_bodies(child, errors)
        elif isinstance(value, list):
            for child in value:
                self._verify_bodies(child, errors)

    def verify(self) -> dict[str, Any]:
        events, errors = self._read_events()
        for event in events:
            self._verify_bodies(event.get("payload"), errors)
        return {"valid": not errors, "events": len(events), "errors": errors}
