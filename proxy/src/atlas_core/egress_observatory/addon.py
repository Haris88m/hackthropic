from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Protocol

from atlas_core.egress_observatory.capture import CaptureStore
from atlas_core.egress_observatory.policy import DestinationPolicy

_LOGGER = logging.getLogger(__name__)


def _headers(message: Any) -> list[list[str]]:
    return [[str(key), str(value)] for key, value in message.headers.items()]


def _body(message: Any) -> bytes:
    if hasattr(message, "get_content"):
        body = message.get_content()
    else:
        body = getattr(message, "content", b"")
    if body is None:
        return b""
    if not isinstance(body, bytes):
        raise TypeError("mitmproxy message body is not bytes")
    return body


def _process(flow: Any) -> dict[str, Any] | None:
    metadata = getattr(flow, "metadata", {}) or {}
    pid = metadata.get("pid", getattr(getattr(flow, "client_conn", None), "pid", None))
    name = metadata.get(
        "process_name",
        getattr(getattr(flow, "client_conn", None), "process_name", None),
    )
    if pid is None and name is None:
        return None
    return {"pid": pid, "name": name}


def _connection(flow: Any) -> dict[str, Any]:
    client = getattr(flow, "client_conn", None)
    server = getattr(flow, "server_conn", None)
    return {
        "client_peer": list(getattr(client, "peername", []) or []),
        "client_tls_established": bool(getattr(client, "tls_established", False)),
        "server_address": list(getattr(server, "address", []) or []),
    }


class CaptureStoreLike(Protocol):
    def put_body(self, body: bytes) -> dict[str, Any]: ...

    def read_body(self, ref: dict[str, Any]) -> bytes: ...

    def append(self, kind: str, payload: dict[str, Any]) -> dict[str, Any]: ...


class AtlasEgressAddon:
    def __init__(
        self,
        store: CaptureStoreLike | None = None,
        policy: DestinationPolicy | None = None,
    ) -> None:
        self._store = store
        self._policy = policy

    @property
    def store(self) -> CaptureStoreLike:
        if self._store is None:
            root = Path(
                os.environ.get("ATLAS_EGRESS_STATE", "~/.atlas_egress")
            ).expanduser()
            self._store = CaptureStore(root)
        return self._store

    @property
    def policy(self) -> DestinationPolicy:
        if self._policy is None:
            policy_path = os.environ.get("ATLAS_EGRESS_POLICY")
            self._policy = (
                DestinationPolicy.load(policy_path)
                if policy_path
                else DestinationPolicy(default_action="allow")
            )
        return self._policy

    def _ensure_ready(self) -> None:
        _ = self.store
        _ = self.policy

    def _base(self, flow: Any) -> dict[str, Any]:
        return {
            "flow_id": str(flow.id),
            "agent": os.environ.get("ATLAS_EGRESS_AGENT", "unlabeled"),
            "process": _process(flow),
            "connection": _connection(flow),
        }

    def _request_payload(self, flow: Any) -> dict[str, Any]:
        request = flow.request
        return {
            **self._base(flow),
            "scheme": str(request.scheme),
            "method": str(request.method),
            "host": str(request.pretty_host),
            "port": int(request.port),
            "path": str(request.path),
            "http_version": str(request.http_version),
            "headers": _headers(request),
            "body": self.store.put_body(_body(request)),
        }

    def _capture_failure(self, flow: Any, stage: str, exc: Exception) -> None:
        try:
            self.store.append(
                "capture_failure",
                {**self._base(flow), "stage": stage, "error_type": type(exc).__name__},
            )
        except Exception:  # noqa: BLE001 - evidence failure must never release the flow
            _LOGGER.error("evidence append failed during %s; killing flow", stage)
        flow.kill()

    def requestheaders(self, flow: Any) -> None:
        flow.request.stream = False

    def responseheaders(self, flow: Any) -> None:
        flow.response.stream = False

    def request(self, flow: Any) -> None:
        try:
            self._ensure_ready()
            payload = self._request_payload(flow)
            decision = self.policy.decide(payload["host"], payload["port"])
            payload["policy"] = {
                "allowed": decision.allowed,
                "reason": decision.reason,
                "rule": decision.rule,
            }
            if not decision.allowed:
                payload["reason"] = decision.reason
                payload["rule"] = decision.rule
                self.store.append("policy_denied", payload)
                flow.kill()
                return
            self.store.append("http_request", payload)
        except Exception as exc:  # noqa: BLE001 - fail closed on any hook/storage error
            self._capture_failure(flow, "request", exc)

    def response(self, flow: Any) -> None:
        try:
            self._ensure_ready()
            response = flow.response
            self.store.append(
                "http_response",
                {
                    **self._base(flow),
                    "status_code": int(response.status_code),
                    "reason": str(response.reason),
                    "http_version": str(response.http_version),
                    "headers": _headers(response),
                    "body": self.store.put_body(_body(response)),
                },
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on any hook/storage error
            self._capture_failure(flow, "response", exc)

    def error(self, flow: Any) -> None:
        try:
            self._ensure_ready()
            error = getattr(flow, "error", None)
            self.store.append(
                "http_error",
                {
                    **self._base(flow),
                    "error": str(getattr(error, "msg", "unknown_http_error")),
                },
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on any hook/storage error
            self._capture_failure(flow, "error", exc)

    def _stream_message(self, kind: str, flow: Any) -> None:
        message = None
        try:
            messages = (
                flow.websocket.messages
                if kind == "websocket_message"
                else flow.messages
            )
            message = messages[-1]
            self._ensure_ready()
            content = message.content
            if isinstance(content, str):
                content = content.encode("utf-8")
            if not isinstance(content, bytes):
                raise TypeError("protocol message content is not bytes")
            self.store.append(
                kind,
                {
                    **self._base(flow),
                    "from_client": bool(message.from_client),
                    "timestamp": float(message.timestamp),
                    "message_type": str(getattr(message, "type", "unknown")),
                    "dropped": bool(getattr(message, "dropped", False)),
                    "injected": bool(getattr(message, "injected", False)),
                    "body": self.store.put_body(content),
                },
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on any hook/storage error
            if kind == "websocket_message" and message is not None:
                message.drop()
            self._capture_failure(flow, kind, exc)

    def websocket_message(self, flow: Any) -> None:
        self._stream_message("websocket_message", flow)

    def tcp_message(self, flow: Any) -> None:
        self._stream_message("tcp_message", flow)

    def udp_message(self, flow: Any) -> None:
        self._stream_message("udp_message", flow)

    def _dns_message(self, kind: str, flow: Any, attribute: str) -> None:
        try:
            self._ensure_ready()
            message = getattr(flow, attribute)
            self.store.append(
                kind,
                {
                    **self._base(flow),
                    "message": message.to_json(),
                    "body": self.store.put_body(message.packed),
                },
            )
        except Exception as exc:  # noqa: BLE001 - fail closed on any hook/storage error
            self._capture_failure(flow, kind, exc)

    def dns_request(self, flow: Any) -> None:
        self._dns_message("dns_request", flow, "request")

    def dns_response(self, flow: Any) -> None:
        self._dns_message("dns_response", flow, "response")

    def _tls_failure(self, kind: str, data: Any) -> None:
        try:
            self._ensure_ready()
            conn = data.conn
            self.store.append(
                kind,
                {
                    "connection_id": str(conn.id),
                    "sni": getattr(conn, "sni", None),
                    "peer": list(getattr(conn, "peername", []) or []),
                    "error": str(getattr(conn, "error", "tls_handshake_failed")),
                    "decrypted_body_available": False,
                },
            )
        except Exception:  # noqa: BLE001 - handshake failure already blocks payload delivery
            # The handshake has already failed, so no unrecorded payload can pass this hook.
            _LOGGER.warning("failed to record %s; handshake already failed", kind)

    def tls_failed_client(self, data: Any) -> None:
        self._tls_failure("tls_failed_client", data)

    def tls_failed_server(self, data: Any) -> None:
        self._tls_failure("tls_failed_server", data)


addons = [AtlasEgressAddon()]
