from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class PolicyError(ValueError):
    """Raised when an egress policy is malformed."""


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str
    rule: str | None = None


@dataclass(frozen=True)
class _Rule:
    text: str
    host: str
    port: int | None
    wildcard: bool

    def matches(self, host: str, port: int) -> bool:
        if self.port is not None and self.port != port:
            return False
        if self.wildcard:
            return host.endswith("." + self.host) and host != self.host
        return host == self.host


def _canonical_host(value: str) -> str:
    if not isinstance(value, str):
        raise PolicyError("host must be a string")
    if value != value.strip():
        raise PolicyError(f"invalid host: {value!r}")
    host = value.rstrip(".").lower()
    if not host or any(c.isspace() for c in host):
        raise PolicyError(f"invalid host: {value!r}")
    if any(c in host for c in "/\\@[]"):
        raise PolicyError(f"invalid host: {value!r}")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise PolicyError(f"invalid host: {value!r}") from exc


def _parse_rule(value: str) -> _Rule:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise PolicyError(f"invalid destination rule: {value!r}")
    text = value
    host_part = value
    port: int | None = None
    if ":" in value:
        host_part, separator, port_part = value.rpartition(":")
        if not separator or not port_part.isdigit():
            raise PolicyError(f"invalid destination rule: {value!r}")
        port = int(port_part)
        if not 1 <= port <= 65535:
            raise PolicyError(f"invalid destination port: {value!r}")
    wildcard = host_part.startswith("*.")
    if "*" in host_part and not wildcard:
        raise PolicyError(f"wildcard is only permitted as '*.' prefix: {value!r}")
    if host_part.count("*") > 1:
        raise PolicyError(f"invalid wildcard rule: {value!r}")
    host = _canonical_host(host_part[2:] if wildcard else host_part)
    return _Rule(text=text, host=host, port=port, wildcard=wildcard)


class DestinationPolicy:
    def __init__(
        self,
        *,
        default_action: str,
        allow: tuple[str, ...] = (),
        deny: tuple[str, ...] = (),
    ) -> None:
        if default_action not in {"allow", "deny"}:
            raise PolicyError("default_action must be 'allow' or 'deny'")
        if not isinstance(allow, tuple) or not isinstance(deny, tuple):
            raise PolicyError("allow and deny must be tuples")
        self.default_action = default_action
        self.allow = allow
        self.deny = deny
        self._allow = tuple(_parse_rule(rule) for rule in allow)
        self._deny = tuple(_parse_rule(rule) for rule in deny)

    @classmethod
    def load(cls, path: str | Path) -> DestinationPolicy:
        source = Path(path)
        try:
            raw: Any = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise PolicyError(f"cannot load policy: {source}") from exc
        if not isinstance(raw, dict) or raw.get("schema") != "atlas.egress.policy.v1":
            raise PolicyError("policy schema must be atlas.egress.policy.v1")
        if set(raw) != {"schema", "default_action", "allow", "deny"}:
            raise PolicyError("policy contains missing or unknown fields")
        if not isinstance(raw["allow"], list) or not isinstance(raw["deny"], list):
            raise PolicyError("allow and deny must be arrays")
        if not all(isinstance(rule, str) for rule in raw["allow"] + raw["deny"]):
            raise PolicyError("destination rules must be strings")
        return cls(
            default_action=raw["default_action"],
            allow=tuple(raw["allow"]),
            deny=tuple(raw["deny"]),
        )

    def decide(self, host: str, port: int) -> Decision:
        canonical = _canonical_host(host)
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise PolicyError(f"invalid destination port: {port!r}")
        for rule in self._deny:
            if rule.matches(canonical, port):
                return Decision(False, "deny_rule", rule.text)
        for rule in self._allow:
            if rule.matches(canonical, port):
                return Decision(True, "allow_rule", rule.text)
        if self.default_action == "allow":
            return Decision(True, "default_allow")
        return Decision(False, "default_deny")
