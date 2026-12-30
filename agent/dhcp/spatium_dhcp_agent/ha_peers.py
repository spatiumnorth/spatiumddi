"""The addresses the Kea HA peer URLs are written with (#7209).

Kea's HA hook takes address literals only and refuses the WHOLE configuration,
scopes included, for a URL that holds a name. So a name never reaches Kea's
file, whether or not it resolves: a partner that is off has no name in Docker's
DNS or behind a headless Service, and that must not stop the server that is
left.

* **A partner** whose name does not resolve is a partner that is away. It gets
  the last address its name had, and :data:`STAND_IN_ADDRESS` when there is
  none or when that address is this server's own by now.
* **This server** takes the address of its own interface. DNS only picks among
  its own addresses: it is not needed, it may still name the pod before this
  one, and a loopback address (``127.0.1.1`` with host networking) is not one
  a partner can reach.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

import structlog

from .cache import load_config
from .iface_watch import _getifaddrs_ipv4

log = structlog.get_logger(__name__)

#: TEST-NET-1 (RFC 5737): no host ever answers there. Kea loads with it, finds
#: its partner silent and goes to ``partner-down``.
STAND_IN_ADDRESS = "192.0.2.1"

CACHE_FILE_NAME = "ha-peers.json"

_DEFAULT_PORTS = {"http": 80, "https": 443}


class PeerCache:
    """The last address each partner name resolved to.

    Kept in the state directory, so an agent that restarts while its partner
    is off still knows where the partner was. Without a path it lives in
    memory only.
    """

    def __init__(self, path: Path | None = None):
        self.path = path
        self._memory: dict[str, str] = {}

    def get(self, host: str) -> str | None:
        return self._load().get(host)

    def put(self, host: str, address: str) -> None:
        known = self._load()
        if known.get(host) == address:
            return
        known[host] = address
        self._memory = known
        if self.path is None:
            return
        # Per thread: the sync loop and the peer watcher both write here.
        tmp = self.path.with_name(f"{self.path.name}.{threading.get_ident()}.tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp.write_text(json.dumps(known, indent=2, sort_keys=True))
            os.replace(tmp, self.path)
        except OSError as exc:
            log.warning(
                "ha_peer_cache_write_failed", path=str(self.path), error=str(exc)
            )

    def _load(self) -> dict[str, str]:
        if self.path is not None:
            try:
                data = json.loads(self.path.read_text())
            except (OSError, ValueError):
                data = None
            if isinstance(data, dict):
                return {str(k): v for k, v in data.items() if _is_address(v)}
        return dict(self._memory)


@dataclass
class PeerURLs:
    #: peer name -> the URL to give Kea (scheme as stored).
    urls: dict[str, str] = field(default_factory=dict)
    #: partner name in the URL -> the address standing in for it.
    unresolved: dict[str, str] = field(default_factory=dict)


def _is_address(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def lookup(host: str) -> list[str]:
    """Every IPv4 address ``host`` resolves to now, sorted; ``[]`` for none."""
    try:
        return sorted(set(socket.gethostbyname_ex(host)[2]))
    except (OSError, UnicodeError):
        return []


def local_addresses() -> list[str]:
    """This host's IPv4 addresses a partner could reach, in interface order."""
    try:
        pairs = _getifaddrs_ipv4()
    except OSError as exc:
        log.warning("ha_peer_local_addresses_failed", error=str(exc))
        return []
    out: list[str] = []
    for _name, address in pairs:
        ip = ipaddress.ip_address(address)
        if not (ip.is_loopback or ip.is_link_local or ip.is_unspecified):
            out.append(address)
    return out


def _source_address(destination: str) -> str | None:
    """The address this host would send from to ``destination``. Connecting a
    UDP socket only asks the routing table: nothing is sent."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect((destination, 9))
            return str(s.getsockname()[0])
    except OSError:
        return None


def _split(url: str) -> tuple[str | None, int | None]:
    try:
        p = urlparse(url)
        port = p.port or _DEFAULT_PORTS.get(p.scheme.lower())
        return p.hostname, port
    except ValueError:
        return None, None


def _with_address(url: str, address: str) -> str:
    p = urlparse(url)
    netloc = f"{address}:{p.port}" if p.port else address
    return urlunparse(
        (p.scheme, netloc, p.path or "/", p.params, p.query, p.fragment)
    )


def resolve_peer_urls(failover: dict[str, Any], cache: PeerCache) -> PeerURLs:
    """The URL of every peer of ``failover``, with names replaced by addresses.

    A URL that already holds an address is passed through unchanged.
    """
    out = PeerURLs()
    peers = [p for p in failover.get("peers") or [] if isinstance(p, dict)]
    me = failover.get("this_server_name")
    local = local_addresses()
    own_url = next((p.get("url") or "" for p in peers if p.get("name") == me), "")
    own_port = _split(own_url)[1]
    partners: list[str] = []

    def is_self(address: str, port: int | None) -> bool:
        """``address`` names this server's own listener."""
        ours = address in local or ipaddress.ip_address(address).is_loopback
        return ours and port == own_port

    for peer in peers:
        name, url = str(peer.get("name")), peer.get("url") or ""
        out.urls[name] = url
        host, port = _split(url)
        if name == me or not host:
            continue
        if _is_address(host):
            partners.append(host)
            continue
        answers = [a for a in lookup(host) if not is_self(a, port)]
        if answers:
            # Keep the address in use while the name still has it.
            last = cache.get(host)
            address = last if last in answers else answers[0]
            cache.put(host, address)
        else:
            last = cache.get(host)
            address = last if last and not is_self(last, port) else STAND_IN_ADDRESS
            out.unresolved[host] = address
        partners.append(address)
        out.urls[name] = _with_address(url, address)

    host = _split(own_url)[0]
    if host and not _is_address(host):
        answers = lookup(host)
        mine = next((a for a in answers if a in local), None)
        if mine is None:
            # The interface that leads to a partner, else to anywhere.
            routed = (_source_address(d) for d in [*partners, STAND_IN_ADDRESS])
            mine = next((a for a in routed if a in local), None)
        if mine is None and local:
            mine = local[0]
        if mine is not None:
            out.urls[str(me)] = _with_address(own_url, mine)
        else:
            log.warning("ha_peer_own_address_unknown", hostname=host)
    return out


def mend_own_address(kea_config: Path, state_dir: Path) -> bool:
    """Before Kea starts: give the listener in its file an address this host has.

    A restarted container keeps the file but can come back with another
    address, and Kea then fails to start until the agent renders again, which
    can be later than the entrypoint's five tries. True when the file changed.
    """
    try:
        doc = json.loads(kea_config.read_text())
        ha = next(
            h["parameters"]["high-availability"][0]
            for h in doc["Dhcp4"]["hooks-libraries"]
            if "high-availability" in h.get("parameters", {})
        )
        own = next(p for p in ha["peers"] if p["name"] == ha["this-server-name"])
        local = local_addresses()
        if not local or _split(own["url"])[0] in local:
            return False
        bundle = load_config(state_dir)[0] or {}
        failover = (bundle.get("bundle") or bundle).get("failover") or {}
        me = failover.get("this_server_name")
        mine = [p for p in failover.get("peers") or [] if p.get("name") == me]
        urls = resolve_peer_urls({**failover, "peers": mine}, PeerCache()).urls
        address = _split(urls.get(str(me), ""))[0]
        if address not in local:
            return False
        own["url"] = _with_address(own["url"], address)
        tmp = kea_config.with_name(kea_config.name + ".tmp")
        tmp.write_text(json.dumps(doc, indent=2, sort_keys=True))
        tmp.chmod(kea_config.stat().st_mode & 0o7777)
        os.replace(tmp, kea_config)
    except (OSError, ValueError, LookupError, TypeError, StopIteration):
        # No file, the image's idle one, or no HA in it: nothing to mend.
        return False
    log.info("ha_peer_own_address_mended", address=address)
    return True


__all__ = [
    "CACHE_FILE_NAME",
    "STAND_IN_ADDRESS",
    "PeerCache",
    "PeerURLs",
    "local_addresses",
    "lookup",
    "mend_own_address",
    "resolve_peer_urls",
]


if __name__ == "__main__":
    mend_own_address(Path(sys.argv[1]), Path(sys.argv[2]))
