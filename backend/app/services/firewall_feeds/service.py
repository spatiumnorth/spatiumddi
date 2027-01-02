"""Firewall block-list feed rendering + token auth (#606).

Projects the ``NetworkBlock`` desired-state set (the same intent the #601 push
reconcilers converge) into the plain-text block-list a feed-polling firewall
consumes — one IP / CIDR per line. Deliberately does NOT import
``app.services.block_sync.reconcile`` (which pulls in every vendor client); the
"is this block active?" check is inlined so the feed path stays lightweight and
the unauthenticated poll endpoint has a tiny dependency surface.
"""

from __future__ import annotations

import hmac
import ipaddress
import re
import secrets
from datetime import UTC, datetime
from typing import Literal

import structlog
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.address_text import parse_network
from app.core.config_text import has_control_chars
from app.core.crypto import decrypt_str
from app.models.block_sync import NetworkBlock
from app.models.firewall_feed import FirewallFeed

# Wire formats the poll endpoint can render (#5154). ``txt`` is the plain
# one-value-per-line list FortiGate / Cisco SI read; the two ``f5-*`` formats
# are the file shapes a BIG-IP pulls. See ``render_blocklist``.
FeedFormat = Literal["txt", "f5-afm", "f5-datagroup"]
FEED_FORMATS: tuple[str, ...] = ("txt", "f5-afm", "f5-datagroup")
FEED_CONTENT_TYPES: dict[str, str] = {
    "txt": "text/plain",
    "f5-afm": "text/csv",
    "f5-datagroup": "text/plain",
}
# An AFM IP-intelligence category is a BIG-IP object name; keep to the safe
# subset so the value can never inject a CSV field or a line. Used with
# ``fullmatch``: ``$`` would accept a trailing newline.
F5_CATEGORY_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

logger = structlog.get_logger(__name__)


def generate_feed_token() -> str:
    """A fresh unguessable feed token (URL-safe, ~43 chars)."""
    return secrets.token_urlsafe(32)


def feed_token(feed: FirewallFeed) -> str:
    """Decrypt the feed's token for the operator reveal / URL-build flow."""
    if not feed.token_encrypted:
        return ""
    try:
        return decrypt_str(feed.token_encrypted)
    except ValueError:
        return ""


def verify_feed_token(feed: FirewallFeed, presented: str | None) -> bool:
    """Constant-time compare the token a polling firewall presented against the
    feed's stored token."""
    if not presented or not feed.token_encrypted:
        return False
    try:
        actual = decrypt_str(feed.token_encrypted)
    except ValueError:
        return False
    # Bytes: compare_digest raises on a str with non-ASCII characters (#6613).
    return bool(actual) and hmac.compare_digest(actual.encode(), presented.encode())


def _is_one_line(kind: str, value: str) -> bool:
    """Whether ``value`` is one entry of the feed: a firewall reads it line by
    line. The door checks this; a row stored before it did is checked again."""
    if has_control_chars(value):
        return False
    if kind != "ip":
        return True
    try:
        # An address or a CIDR: the F5 renders take both.
        parse_network(value)
    except ValueError:
        return False
    return True


async def _active_values(db: AsyncSession, feed: FirewallFeed) -> set[str]:
    now = datetime.now(UTC)
    rows = (
        (await db.execute(select(NetworkBlock).where(NetworkBlock.kind == feed.kind)))
        .scalars()
        .all()
    )
    values: set[str] = set()
    for b in rows:
        if not b.enabled:
            continue
        if b.expires_at is not None and b.expires_at <= now:
            continue
        if not _is_one_line(feed.kind, b.value):
            logger.warning("firewall_feed_value_left_out", block_id=str(b.id))
            continue
        values.add(b.value)
    return values


def _networks(values: set[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """Parse + dedupe to canonical networks, IPv4 before IPv6, numeric order.
    A value that is not an IP / CIDR is dropped: the F5 parsers reject the
    whole file on one bad line, so it must never reach them."""
    nets: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
    for v in values:
        try:
            nets.add(ipaddress.ip_network(v.strip(), strict=False))
        except ValueError:
            continue
    return sorted(nets, key=lambda n: (n.version, int(n.network_address), n.prefixlen))


def render_f5_afm(values: set[str], category: str | None = None) -> str:
    """BIG-IP AFM IP-intelligence feed-list file: ``ip,prefixlen,bl,category``
    per line (``bl`` = blacklist). A blank category falls back to the feed's
    ``default-blacklist-category`` on the BIG-IP."""
    cat = category or ""
    lines = [f"{n.network_address},{n.prefixlen},bl,{cat}" for n in _networks(values)]
    return "\n".join(lines) + "\n" if lines else ""


def render_f5_datagroup(values: set[str]) -> str:
    """BIG-IP external data group file of ``type ip``: ``host <ip>,`` for a
    single address, ``network <cidr>,`` otherwise (no ``:=`` value)."""
    lines = []
    for n in _networks(values):
        if n.prefixlen == n.max_prefixlen:
            lines.append(f"host {n.network_address},")
        else:
            lines.append(f"network {n},")
    return "\n".join(lines) + "\n" if lines else ""


async def render_blocklist(
    db: AsyncSession,
    feed: FirewallFeed,
    fmt: str = "txt",
    category: str | None = None,
) -> str:
    """Render the feed body: the active ``NetworkBlock`` values of the feed's
    kind, deduped + sorted, one per line, trailing newline. ``fmt`` picks the
    file shape (``txt`` / ``f5-afm`` / ``f5-datagroup``, #5154). An empty set
    renders an empty body in every format."""
    values = await _active_values(db, feed)
    if fmt == "f5-afm":
        return render_f5_afm(values, category)
    if fmt == "f5-datagroup":
        return render_f5_datagroup(values)
    if not values:
        return ""
    return "\n".join(sorted(values)) + "\n"


async def record_poll(db: AsyncSession, feed: FirewallFeed, source_ip: str | None) -> None:
    """Stamp poll telemetry so operators can confirm a firewall is consuming the
    feed. The count is bumped with an atomic ``poll_count = poll_count + 1`` so
    concurrent polls (a firewall behind NAT, or several) don't lose increments to
    a read-modify-write race. Best-effort — never blocks serving the feed."""
    await db.execute(
        update(FirewallFeed)
        .where(FirewallFeed.id == feed.id)
        .values(
            last_polled_at=datetime.now(UTC),
            last_polled_ip=source_ip,
            poll_count=FirewallFeed.poll_count + 1,
        )
    )


__all__ = [
    "F5_CATEGORY_RE",
    "FEED_CONTENT_TYPES",
    "FEED_FORMATS",
    "FeedFormat",
    "render_f5_afm",
    "render_f5_datagroup",
    "feed_token",
    "generate_feed_token",
    "record_poll",
    "render_blocklist",
    "verify_feed_token",
]
