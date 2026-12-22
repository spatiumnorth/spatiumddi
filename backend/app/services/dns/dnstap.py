"""The per-group dnstap setting (#5974): its shape, and what reaches the agent.

``DNSServerOptions.dnstap`` holds a :class:`DnstapSettings` dump. The BIND9
agent renders the message types into ``named.conf`` and reads the frames from
a socket it owns; the zone filter, the sampling and the target are the
agent's. Nothing leaves the DNS server unless ``target`` is a network one.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.services.dns.soa_timers import agent_features

MessageType = Literal[
    "auth",
    "auth-query",
    "auth-response",
    "client",
    "client-query",
    "client-response",
    "forwarder",
    "forwarder-query",
    "forwarder-response",
    "resolver",
    "resolver-query",
    "resolver-response",
    "update",
    "update-query",
    "update-response",
]

_HOST_LABEL = re.compile(r"^(?!-)[A-Za-z0-9_-]{1,63}(?<!-)$")
# A domain name as the agent compares it: LDH labels plus underscores.
_ZONE_NAME = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_/-]{1,63}(\.[A-Za-z0-9_/-]{1,63})*$")


def _valid_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if len(host) > 253:
        return False
    return all(_HOST_LABEL.fullmatch(label) for label in host.rstrip(".").split("."))


def _default_types() -> list[MessageType]:
    return ["auth", "client"]


class DnstapSettings(BaseModel):
    """dnstap for a BIND9 server group."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    message_types: list[MessageType] = Field(
        default_factory=_default_types,
        description=(
            "named's dnstap message types. A query with the recursion-desired "
            "bit answers as client-response, one without it as auth-response."
        ),
    )
    target: Literal["file", "tcp", "syslog"] = "file"
    host: str = Field(default="", max_length=253)
    port: int | None = Field(default=None, ge=1, le=65535)
    format: Literal["json", "dnstap"] = "json"
    sample_rate: int = Field(default=1, ge=1, le=1_000_000, description="Keep 1 exchange in N.")
    zones: list[str] = Field(
        default_factory=list,
        max_length=1000,
        description="Keep only queries for names at or under these zones; empty keeps all.",
    )
    file_max_mb: int = Field(default=10, ge=1, le=100)
    file_keep: int = Field(default=5, ge=1, le=10)

    @field_validator("message_types")
    @classmethod
    def _types(cls, v: list[str]) -> list[str]:
        return sorted(set(v))

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        v = v.strip().strip("[]")
        if v and not _valid_host(v):
            raise ValueError("host must be a hostname or an IP address")
        return v

    @field_validator("zones")
    @classmethod
    def _zones(cls, v: list[str]) -> list[str]:
        out: set[str] = set()
        for raw in v:
            name = raw.strip().rstrip(".").lower()
            if not name:
                continue
            if not _ZONE_NAME.match(name):
                raise ValueError(f"{raw!r} is not a zone name")
            out.add(name)
        return sorted(out)

    @model_validator(mode="after")
    def _complete(self) -> DnstapSettings:
        if self.target == "syslog" and self.port is None:
            self.port = 514
        if not self.enabled:
            return self
        if not self.message_types:
            raise ValueError("choose at least one message type")
        if self.target != "file":
            if not self.host or self.port is None:
                raise ValueError(f"a {self.target} target needs a host and a port")
            if self.format != "json":
                raise ValueError("the raw dnstap format is for the file target only")
        return self


def lacks_dnstap(features_header: str | None) -> bool:
    """The agent's image cannot run dnstap. An older agent says nothing."""
    return "no-dnstap" in agent_features(features_header)


def bundle_block(stored: Any) -> dict[str, Any] | None:
    """What a BIND9 bundle carries, or None while dnstap is off."""
    if not isinstance(stored, dict) or not stored.get("enabled"):
        return None
    return {k: v for k, v in stored.items() if k != "enabled" and v not in (None, "")}
