from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from atlas_core.egress_observatory.addon import AtlasEgressAddon
from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.policy import DestinationPolicy


def make_addon(tmp_path):
    root = tmp_path / "capture"
    return root, AtlasEgressAddon(
        CaptureStore(root), DestinationPolicy(default_action="allow")
    )


def make_flow(messages):
    flow = SimpleNamespace(
        id="protocol-flow",
        metadata={},
        messages=messages,
        client_conn=SimpleNamespace(
            peername=("127.0.0.1", 50000), tls_established=True
        ),
        server_conn=SimpleNamespace(address=("example.com", 443)),
        killed=False,
    )
    flow.kill = lambda: setattr(flow, "killed", True)
    return flow


def one_event(root):
    lines = (root / "events.jsonl").read_text().splitlines()
    assert len(lines) == 1
    return json.loads(lines[0])


@pytest.mark.parametrize(
    ("hook", "kind"),
    [
        ("websocket_message", "websocket_message"),
        ("tcp_message", "tcp_message"),
        ("udp_message", "udp_message"),
    ],
)
def test_stream_protocol_messages_are_byte_exact(tmp_path, hook, kind) -> None:
    root, addon = make_addon(tmp_path)
    message = SimpleNamespace(
        from_client=True,
        content=b"\x00protocol-message\xff",
        timestamp=123.5,
        type="BINARY",
        dropped=False,
        injected=False,
    )
    flow = make_flow([])
    if hook == "websocket_message":
        flow.websocket = SimpleNamespace(messages=[message])
        assert flow.messages == []
    else:
        flow.messages = [message]

    getattr(addon, hook)(flow)

    event = one_event(root)
    assert event["kind"] == kind
    assert event["payload"]["from_client"] is True
    assert event["payload"]["timestamp"] == 123.5
    assert (
        addon.store.read_body(event["payload"]["body"]) == b"\x00protocol-message\xff"
    )


@pytest.mark.parametrize(
    ("hook", "kind"), [("dns_request", "dns_request"), ("dns_response", "dns_response")]
)
def test_dns_messages_include_structured_query_and_packed_bytes(
    tmp_path, hook, kind
) -> None:
    root, addon = make_addon(tmp_path)
    attribute = "request" if hook == "dns_request" else "response"
    message = SimpleNamespace(packed=b"packed-dns-message")
    message.to_json = lambda: {
        "id": 7,
        "questions": [{"name": "example.com", "type": "A"}],
    }
    flow = make_flow([])
    setattr(flow, attribute, message)

    getattr(addon, hook)(flow)

    event = one_event(root)
    assert event["kind"] == kind
    assert event["payload"]["message"]["id"] == 7
    assert addon.store.read_body(event["payload"]["body"]) == b"packed-dns-message"


def test_tls_failure_records_sni_and_never_claims_decrypted_body(tmp_path) -> None:
    root, addon = make_addon(tmp_path)
    data = SimpleNamespace(
        conn=SimpleNamespace(
            id="tls-connection",
            sni="pinned.example.com",
            peername=("192.0.2.10", 443),
            error="certificate verify failed",
        )
    )

    addon.tls_failed_client(data)

    event = one_event(root)
    assert event["kind"] == "tls_failed_client"
    assert event["payload"]["sni"] == "pinned.example.com"
    assert event["payload"]["error"] == "certificate verify failed"
    assert event["payload"]["decrypted_body_available"] is False


def test_websocket_capture_failure_drops_message_and_kills_flow(tmp_path) -> None:
    class BrokenStore:
        def put_body(self, body):
            raise OSError("disk full")

        def read_body(self, ref):
            raise OSError("disk full")

        def append(self, kind, payload):
            raise OSError("disk full")

    addon = AtlasEgressAddon(BrokenStore(), DestinationPolicy(default_action="allow"))
    message = SimpleNamespace(
        from_client=True,
        content=b"must-not-forward",
        timestamp=123.5,
        type="BINARY",
        dropped=False,
        injected=False,
    )
    message.drop = lambda: setattr(message, "dropped", True)
    flow = make_flow([])
    flow.websocket = SimpleNamespace(messages=[message])

    addon.websocket_message(flow)

    assert message.dropped is True
    assert flow.killed is True
