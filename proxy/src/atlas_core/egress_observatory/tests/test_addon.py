from __future__ import annotations

import json
from types import SimpleNamespace

from atlas_core.egress_observatory.addon import AtlasEgressAddon
from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.policy import DestinationPolicy


class FakeHeaders:
    def __init__(self, values):
        self._values = list(values)

    def items(self):
        return list(self._values)


class FakeMessage:
    def __init__(self, body: bytes, headers=None):
        self.content = body
        self.headers = FakeHeaders(
            headers or [("Content-Type", "application/octet-stream")]
        )
        self.stream = False
        self.status_code = 200
        self.reason = "OK"
        self.http_version = "HTTP/1.1"

    def get_content(self):
        return self.content


class FakeFlow:
    def __init__(self, body=b"request", host="api.anthropic.com", port=443):
        self.id = "flow-123"
        self.metadata = {"pid": 42, "process_name": "Claude"}
        self.request = SimpleNamespace(
            scheme="https",
            method="POST",
            pretty_host=host,
            port=port,
            path="/v1/messages",
            http_version="HTTP/2",
            headers=FakeHeaders([("Authorization", "private-test-value")]),
            stream=False,
        )
        self.request.content = body
        self.request.get_content = lambda: self.request.content
        self.response: SimpleNamespace | FakeMessage | None = None
        self.error: SimpleNamespace | None = None
        self.client_conn = SimpleNamespace(
            peername=("127.0.0.1", 54321), tls_established=True
        )
        self.server_conn = SimpleNamespace(address=(host, port))
        self.killed = False

    def kill(self):
        self.killed = True


def events(root):
    path = root / "events.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def test_request_hook_persists_full_decrypted_body_headers_and_process(
    tmp_path,
) -> None:
    root = tmp_path / "capture"
    addon = AtlasEgressAddon(
        CaptureStore(root), DestinationPolicy(default_action="allow")
    )
    flow = FakeFlow(body=b"\x00full-decrypted-request\xff")

    addon.request(flow)

    event = events(root)[0]
    payload = event["payload"]
    assert event["kind"] == "http_request"
    assert payload["flow_id"] == "flow-123"
    assert payload["process"] == {"pid": 42, "name": "Claude"}
    assert payload["headers"] == [["Authorization", "private-test-value"]]
    assert addon.store.read_body(payload["body"]) == b"\x00full-decrypted-request\xff"


def test_agent_label_is_bound_to_every_http_event(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("ATLAS_EGRESS_AGENT", "claude-code")
    root = tmp_path / "capture"
    addon = AtlasEgressAddon(
        CaptureStore(root), DestinationPolicy(default_action="allow")
    )
    flow = FakeFlow()

    addon.request(flow)

    assert events(root)[0]["payload"]["agent"] == "claude-code"


def test_denied_request_is_killed_before_upstream_and_receipt_is_written(
    tmp_path,
) -> None:
    root = tmp_path / "capture"
    addon = AtlasEgressAddon(
        CaptureStore(root),
        DestinationPolicy(default_action="allow", deny=("api.anthropic.com:443",)),
    )
    flow = FakeFlow()

    addon.request(flow)

    assert flow.killed is True
    event = events(root)[0]
    assert event["kind"] == "policy_denied"
    assert event["payload"]["reason"] == "deny_rule"


def test_response_hook_persists_full_decrypted_response(tmp_path) -> None:
    root = tmp_path / "capture"
    addon = AtlasEgressAddon(
        CaptureStore(root), DestinationPolicy(default_action="allow")
    )
    flow = FakeFlow()
    response = SimpleNamespace(
        status_code=200,
        reason="OK",
        http_version="HTTP/2",
        headers=FakeHeaders([("Content-Type", "application/json")]),
        stream=False,
    )
    response.content = b'{"content":"decrypted-response"}'
    response.get_content = lambda: response.content
    flow.response = response

    addon.response(flow)

    event = events(root)[0]
    assert event["kind"] == "http_response"
    assert event["payload"]["status_code"] == 200
    assert (
        addon.store.read_body(event["payload"]["body"])
        == b'{"content":"decrypted-response"}'
    )


def test_header_hooks_disable_streaming_so_full_bodies_can_be_captured(
    tmp_path,
) -> None:
    addon = AtlasEgressAddon(
        CaptureStore(tmp_path / "capture"), DestinationPolicy(default_action="allow")
    )
    flow = FakeFlow()
    flow.request.stream = True
    flow.response = FakeMessage(b"response")
    flow.response.stream = True

    addon.requestheaders(flow)
    addon.responseheaders(flow)

    assert flow.request.stream is False
    assert flow.response.stream is False


def test_capture_failure_kills_flow_instead_of_delivering_unrecorded_response(
    tmp_path,
) -> None:
    class BrokenStore:
        def put_body(self, body):
            raise OSError("disk full")

        def read_body(self, ref):
            raise OSError("disk full")

        def append(self, kind, payload):
            raise OSError("disk full")

    addon = AtlasEgressAddon(BrokenStore(), DestinationPolicy(default_action="allow"))
    flow = FakeFlow()
    flow.response = FakeMessage(b"unrecorded-response")
    flow.response.status_code = 200
    flow.response.reason = "OK"
    flow.response.http_version = "HTTP/1.1"

    addon.response(flow)

    assert flow.killed is True


def test_store_initialization_failure_kills_request(tmp_path, monkeypatch) -> None:
    blocked = tmp_path / "not-a-directory"
    blocked.write_text("file")
    monkeypatch.setenv("ATLAS_EGRESS_STATE", str(blocked))
    addon = AtlasEgressAddon(policy=DestinationPolicy(default_action="allow"))
    flow = FakeFlow()

    addon.request(flow)

    assert flow.killed is True


def test_http_error_is_chained_without_faking_a_response(tmp_path) -> None:
    root = tmp_path / "capture"
    addon = AtlasEgressAddon(
        CaptureStore(root), DestinationPolicy(default_action="allow")
    )
    flow = FakeFlow()
    flow.error = SimpleNamespace(msg="Client TLS handshake failed")

    addon.error(flow)

    event = events(root)[0]
    assert event["kind"] == "http_error"
    assert event["payload"]["error"] == "Client TLS handshake failed"
    assert "status_code" not in event["payload"]
