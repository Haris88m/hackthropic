from __future__ import annotations

import json
import os
import stat
import threading

from atlas_core.egress_observatory.capture import CaptureStore


def test_body_is_exact_private_content_addressed_bytes(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")
    body = b"\x00decrypted\xff\nrequest-body"

    ref = store.put_body(body)

    assert (
        ref["sha256"]
        == "82c8db04bb507b341074d9678b522e91472cf0d097e0bd47d0265f7635b02bf0"
    )
    assert store.read_body(ref) == body
    assert ref["bytes"] == len(body)
    body_path = tmp_path / "capture" / ref["path"]
    assert stat.S_IMODE(body_path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "capture").stat().st_mode) == 0o700


def test_hash_chain_verifies_and_detects_event_tampering(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")
    store.append("http_request", {"flow_id": "flow-1", "method": "POST"})
    store.append("http_response", {"flow_id": "flow-1", "status_code": 200})

    assert store.verify() == {"valid": True, "events": 2, "errors": []}

    ledger = tmp_path / "capture" / "events.jsonl"
    events = [json.loads(line) for line in ledger.read_text().splitlines()]
    events[0]["payload"]["method"] = "GET"
    ledger.write_text("\n".join(json.dumps(event) for event in events) + "\n")

    report = store.verify()
    assert report["valid"] is False
    assert "event_hash_mismatch:1" in report["errors"]


def test_hash_chain_detects_body_tampering(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")
    ref = store.put_body(b"original")
    store.append("http_response", {"body": ref})
    body_path = tmp_path / "capture" / ref["path"]

    body_path.write_bytes(b"modified")

    report = store.verify()
    assert report["valid"] is False
    assert f"body_hash_mismatch:{ref['sha256']}" in report["errors"]


def test_restart_continues_chain_and_concurrent_appends_keep_sequence(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")
    store.append("first", {"n": 0})
    restarted = CaptureStore(tmp_path / "capture")

    workers = [
        threading.Thread(target=restarted.append, args=("event", {"n": n}))
        for n in range(1, 16)
    ]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()

    events = [
        json.loads(line)
        for line in (tmp_path / "capture" / "events.jsonl").read_text().splitlines()
    ]
    assert [event["sequence"] for event in events] == list(range(1, 17))
    assert restarted.verify()["valid"] is True


def test_refusing_non_finite_event_data(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")

    try:
        store.append("invalid", {"value": float("nan")})
    except ValueError:
        pass
    else:
        raise AssertionError("NaN must not enter the evidence chain")

    assert store.verify()["events"] == 0


def test_capture_files_are_not_group_or_world_readable(tmp_path) -> None:
    store = CaptureStore(tmp_path / "capture")
    store.append("event", {"private": True})

    ledger_mode = stat.S_IMODE((tmp_path / "capture" / "events.jsonl").stat().st_mode)
    assert ledger_mode == 0o600
    assert os.getuid() == (tmp_path / "capture" / "events.jsonl").stat().st_uid
