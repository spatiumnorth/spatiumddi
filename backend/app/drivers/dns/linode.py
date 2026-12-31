"""Linode DNS Manager driver (agentless, REST API — issue #29 / #37 Part B).

Linode (Akamai) hosts authoritative zones — "Domains" in their parlance —
and exposes a flat REST API at ``https://api.linode.com/v4``. SpatiumDDI
manages those zones exactly like a local BIND9 / PowerDNS zone — same
Zones / Records group surfaces — driving the API directly from the
control plane rather than an agent (see :mod:`app.drivers.dns._cloud_base`
for the agentless contract).

Authentication is a single Personal Access Token (``Bearer`` header). A
zone's numeric domain id is required to scope every record call, so
``_resolve_domain_id`` looks it up by name (via the ``X-Filter`` header)
and the methods cache nothing — each call is cheap and idempotent.

Like the Cloudflare driver, Linode needs no vendor SDK: the API is plain
JSON over HTTPS, so this driver uses ``httpx`` directly (already a
top-level dependency). ``_client`` is the single seam tests patch to
inject a fake transport.

Key shape differences from Cloudflare:

* No ``{"success": bool}`` envelope — Linode signals failure purely with a
  non-2xx status and a ``{"errors": [{"reason", "field?"}]}`` body. The
  ``_unwrap`` helper joins ``errors[].reason``.
* No server-side ``content`` filter on records, so every record of the type
  is listed and name and value are matched client-side (issue #331, #7078).
* An SRV record has no ``name`` of its own: it takes ``service`` and
  ``protocol`` and Linode builds ``_service._protocol`` under the zone.
* Record names are stored **relative** to the zone apex with the apex as
  the empty string ``""`` (Cloudflare uses the absolute name). We map the
  empty/``"@"`` apex form on both read and write.
* ``ttl_sec == 0`` means "use the zone default TTL" — surfaced as
  ``ttl=None`` on the neutral RecordData and written back as ``0``.

Credential dict shape (decrypted from ``DNSServer.credentials_encrypted``)::

    {"api_token": "<personal-access-token>"}
"""

from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.drivers.dns._caa import (
    caa_text,
    caa_unquoted_value,
    caa_value_octets,
    parse_caa,
)
from app.drivers.dns._cloud_base import (
    CloudDNSError,
    CloudDNSZone,
    normalize_fqdn,
)
from app.drivers.dns._rows import HeldRow, RowDNSDriverBase
from app.drivers.dns.base import RecordChange, RecordData

# Linode API v4 base. Pinned here (not configurable) — there is no
# self-hosted Linode. The token in the Authorization header is the only
# per-server input.
_API_BASE = "https://api.linode.com/v4"

# ``_service._protocol``, the only name an SRV can have at Linode.
_SRV_NAME = re.compile(r"_([^.]+)\._([^.]+)")

# The CAA property tags Linode's ``DomainRecord.tag`` enum accepts (#2959).
_CAA_TAGS = frozenset({"issue", "issuewild", "iodef"})

# Linode's per-page maximum is 500; 100 (the API default) keeps responses
# small while still rarely needing a second round trip for typical zones.
_PER_PAGE = 100
# The provider's maximum, for the lookup before every record write.
_ROWS_PER_PAGE = 500

# Linode encodes "use the zone default TTL" as ttl_sec == 0. We surface
# that as ``ttl=None`` on the neutral RecordData so it round-trips as
# "let the provider decide" rather than a literal 0-second TTL.
_TTL_DEFAULT = 0


def _is_not_found(response: Any) -> bool:
    """Linode's not-found answer (#1889): HTTP 404 ("Not Found. The resource
    you're requesting doesn't exist.") carrying Linode's documented error
    envelope, ``{"errors": [{"reason": ...}]}``. The envelope is required so
    a 404 that is not Linode's own verdict on the domain is never read as
    "the zone is gone"; the reason text is not, since the docs do not pin it."""
    if getattr(response, "status_code", 0) != 404:
        return False
    try:
        body = response.json()
    except (ValueError, TypeError):
        return False
    errors = body.get("errors") if isinstance(body, dict) else None
    return isinstance(errors, list) and bool(errors)


class LinodeDomainNotFound(CloudDNSError):
    """The zone is not on the account (a subclass, so existing callers that
    catch :class:`CloudDNSError` still see it)."""


class LinodeDNSDriver(RowDNSDriverBase):
    """Agentless driver for Linode-hosted (DNS Manager) authoritative zones."""

    name = "linode"
    honours_adopt_existing = True
    zone_id_is_opaque = True
    collapses_zone_suffix = True
    provider_ns_suffix = ".linode.com"
    # The Add-DNS-server modal renders + the probe requires only the token.
    credential_fields: tuple[str, ...] = ("api_token",)

    # ── HTTP plumbing ───────────────────────────────────────────────────
    def _client(self, token: str) -> httpx.AsyncClient:
        """Return an httpx client bound to the API base + bearer token.

        This is the single seam tests patch to inject a fake transport —
        keep all request construction flowing through the returned client.
        """
        return httpx.AsyncClient(
            base_url=_API_BASE,
            headers={
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            },
            timeout=30.0,
        )

    @staticmethod
    def _unwrap(response: Any) -> dict[str, Any]:
        """Validate a Linode response and return its parsed body.

        Linode has no ``success`` envelope — it signals failure with a
        non-2xx status and a body shaped ``{"errors": [{"reason", "field"}]}``.
        Raise :class:`CloudDNSError` with the joined ``errors[].reason`` on
        any non-2xx status.
        """
        body: dict[str, Any]
        try:
            body = response.json()
        except (ValueError, TypeError):
            body = {}
        status = getattr(response, "status_code", 0)
        if 200 <= status < 300:
            return body
        errors = body.get("errors") or []
        messages = []
        for e in errors:
            if not e:
                continue
            reason = e.get("reason") if isinstance(e, dict) else None
            field = e.get("field") if isinstance(e, dict) else None
            if reason and field:
                messages.append(f"{field}: {reason}")
            elif reason:
                messages.append(str(reason))
            else:
                messages.append(str(e))
        detail = "; ".join(m for m in messages if m) or f"HTTP {status}"
        raise CloudDNSError(f"Linode API error: {detail}")

    def _token(self, creds: dict[str, Any]) -> str:
        token = (creds or {}).get("api_token")
        if not token:
            raise CloudDNSError("Linode credentials missing 'api_token'.")
        return str(token)

    async def _resolve_domain_id(self, client: httpx.AsyncClient, zone_fqdn: str) -> int:
        """Look up the numeric Linode domain id for a zone FQDN.

        Linode's list endpoint accepts an ``X-Filter`` header (JSON) to
        narrow server-side; the apex FQDN is de-dotted for the match.
        """
        name = normalize_fqdn(zone_fqdn).rstrip(".")
        resp = await client.get(
            "/domains",
            headers={"X-Filter": json.dumps({"domain": name})},
        )
        body = self._unwrap(resp)
        results = body.get("data") or []
        for d in results:
            if str(d.get("domain", "")).lower().rstrip(".") == name:
                return int(d["id"])
        raise LinodeDomainNotFound(f"Linode domain {name!r} not found on this account.")

    @staticmethod
    def _relativize(label: str, zone_fqdn: str) -> str:
        """Return a Linode record ``name`` relative to the apex (apex → ``"@"``).

        Linode already stores names relative to the zone (apex is the empty
        string), so this collapses the apex sentinel to ``"@"`` to match the
        BIND9 / Windows pull convention and otherwise hands the label back
        with any stray trailing dot trimmed.
        """
        rel = (label or "").strip().rstrip(".")
        if not rel or rel == "@":
            return "@"
        # Defensive: if the provider ever returned an absolute name, strip
        # the zone suffix so the stored value stays relative.
        zone = normalize_fqdn(zone_fqdn).rstrip(".")
        if zone and rel.lower().endswith("." + zone):
            return rel[: -(len(zone) + 1)]
        if zone and rel.lower() == zone:
            return "@"
        return rel

    @staticmethod
    def _relative_name(label: str, zone_fqdn: str) -> str:
        """Render the relative record ``name`` Linode expects on writes.

        Linode uses the **empty string** for the apex and a bare relative
        label for sub-names. An absolute label under the zone is reduced to
        its relative form; the apex (``"@"`` / empty) → ``""``.
        """
        rel = (label or "").strip().rstrip(".")
        if not rel or rel == "@":
            return ""
        zone = normalize_fqdn(zone_fqdn).rstrip(".")
        if zone and rel.lower().endswith("." + zone):
            return rel[: -(len(zone) + 1)]
        if zone and rel.lower() == zone:
            return ""
        return rel

    # ── Zone reads ──────────────────────────────────────────────────────
    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        token = self._token(creds)
        zones: list[CloudDNSZone] = []
        async with self._client(token) as client:
            page = 1
            while True:
                resp = await client.get("/domains", params={"page_size": _PER_PAGE, "page": page})
                body = self._unwrap(resp)
                for d in body.get("data") or []:
                    name = normalize_fqdn(d["domain"])
                    is_reverse = name.endswith((".in-addr.arpa.", ".ip6.arpa."))
                    zones.append(
                        CloudDNSZone(
                            name=name,
                            zone_id=str(d["id"]),
                            is_reverse=is_reverse,
                            # Linode online-DNSSEC signing is not offered;
                            # capabilities() advertises dnssec_online=False.
                            dnssec_enabled=False,
                            record_count=None,
                        )
                    )
                total_pages = int(body.get("pages") or 1)
                if page >= total_pages:
                    break
                page += 1
        return zones

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        token = self._token(creds)
        zone_fqdn = normalize_fqdn(zone_name)
        records: list[RecordData] = []
        async with self._client(token) as client:
            domain_id = await self._resolve_domain_id(client, zone_fqdn)
            page = 1
            while True:
                resp = await client.get(
                    f"/domains/{domain_id}/records",
                    params={"page_size": _PER_PAGE, "page": page},
                )
                body = self._unwrap(resp)
                for rec in body.get("data") or []:
                    records.append(self._row_record(rec, zone_fqdn))
                total_pages = int(body.get("pages") or 1)
                if page >= total_pages:
                    break
                page += 1
        return records

    def _row_record(self, row: dict[str, Any], zone_fqdn: str) -> RecordData:
        raw_ttl = row.get("ttl_sec")
        rtype = str(row["type"]).upper()
        is_srv = rtype == "SRV"
        return RecordData(
            name=self._relativize(row.get("name") or "", zone_fqdn),
            record_type=row["type"],
            value=self._read_value(row),
            ttl=None if raw_ttl in (None, _TTL_DEFAULT) else raw_ttl,
            # Linode has a ``priority`` on every row, 0 where it means nothing
            # (#7117).
            priority=row.get("priority") if rtype in ("MX", "SRV") else None,
            # SRV weight/port are their own Linode fields (#1526); other
            # types don't carry them.
            weight=row.get("weight") if is_srv else None,
            port=row.get("port") if is_srv else None,
        )

    @staticmethod
    def _read_value(rec: dict[str, Any]) -> str:
        """The canonical value of a held record. A CAA record keeps its tag
        and value in ``tag`` / ``target`` and has no flags field, so the
        canonical ``0 <tag> "<value>"`` is rebuilt (#2959). A CAA row with no
        ``tag`` (the whole value in ``target``, as a release before #2959
        sent it) reads as that target, so it keys the same as before. A
        ``target`` that arrives as one quoted string is unquoted, not escaped."""
        if str(rec.get("type")).upper() == "CAA" and rec.get("tag"):
            return caa_text(0, rec["tag"], caa_value_octets(str(rec.get("target") or "")))
        return str(rec.get("target") or "")

    @staticmethod
    def record_value_refusal(record_type: str, value: str) -> str | None:
        """Why Linode cannot hold this record value, or None (#2959).

        Checked by the record API before a record is stored, so the operator
        gets a 422 instead of a record that fails on every push. Linode's
        record has ``tag`` and ``target`` for CAA but no flags field (the
        ``DomainRecord`` schema in github.com/linode/linode-api-docs
        ``openapi.json``), so a non-zero flags value (the issuer-critical bit)
        cannot be carried and would silently be dropped. Its ``tag`` is an
        enum of ``issue`` / ``issuewild`` / ``iodef`` in the same schema, so
        any other property tag is refused too."""
        if record_type.upper() != "CAA":
            return None
        parsed = parse_caa(value)
        if parsed is None:
            return f"Linode: CAA value {value!r} is not '<flags> <tag> <value>'."
        if parsed[0] != 0:
            return (
                f"Linode: CAA flags {parsed[0]} cannot be stored; Linode's CAA "
                "record has no flags field, so only flags 0 is supported."
            )
        if parsed[1].lower() not in _CAA_TAGS:
            return (
                f"Linode: CAA tag {parsed[1]!r} is not supported; Linode accepts "
                f"only {', '.join(sorted(_CAA_TAGS))}."
            )
        return None

    # ── Record writes ───────────────────────────────────────────────────
    def _record_payload(self, change: RecordChange, zone_fqdn: str) -> dict[str, Any]:
        rec = change.record
        payload: dict[str, Any] = {
            "type": rec.record_type,
            "name": self._relative_name(rec.name, zone_fqdn),
            "target": rec.value,
            # Linode's "use the zone default TTL" is the sentinel 0.
            "ttl_sec": _TTL_DEFAULT if rec.ttl is None else rec.ttl,
        }
        if rec.record_type.upper() == "CAA":
            refusal = self.record_value_refusal(rec.record_type, rec.value)
            parsed = parse_caa(rec.value)
            if refusal is not None or parsed is None:
                raise CloudDNSError(refusal or f"Linode: CAA value {rec.value!r} does not parse.")
            payload["tag"] = parsed[1].lower()
            payload["target"] = caa_unquoted_value(rec.value)
        if rec.priority is not None:
            payload["priority"] = rec.priority
        if rec.record_type.upper() == "SRV":
            # Linode carries SRV weight/port as their own fields (#1526) —
            # without them the SRV write is malformed.
            if rec.weight is not None:
                payload["weight"] = rec.weight
            if rec.port is not None:
                payload["port"] = rec.port
            # Linode ignores an SRV's ``name`` and builds it from these two
            # (#7089), so a name below a host has no place to go.
            match = _SRV_NAME.fullmatch(str(payload.pop("name")))
            if match is None:
                raise CloudDNSError(
                    f"Linode: an SRV record must be named _service._protocol at the zone "
                    f"itself; {rec.name!r} cannot be stored."
                )
            payload["service"], payload["protocol"] = match.group(1), match.group(2).lower()
        return payload

    async def _list_rows(
        self, client: httpx.AsyncClient, zone_ref: int, name: str, rtype: str
    ) -> list[dict[str, Any]]:
        # Narrowed by type only: the name is compared here, in any case.
        rows: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = await client.get(
                f"/domains/{zone_ref}/records",
                params={"page_size": _ROWS_PER_PAGE, "page": page},
                headers={"X-Filter": json.dumps({"type": rtype})},
            )
            body = self._unwrap(resp)
            rows.extend(body.get("data") or [])
            if page >= int(body.get("pages") or 1):
                return rows
            page += 1

    def _row_is_stale(self, row: HeldRow, want: RecordData, own: bool) -> bool:
        if not own:
            return False
        if want.record_type.upper() == "CAA" and not row.raw.get("tag"):
            return True
        return row.raw.get("ttl_sec") != (_TTL_DEFAULT if want.ttl is None else want.ttl)

    async def _create_row(
        self,
        client: httpx.AsyncClient,
        zone_ref: int,
        change: RecordChange,
        held: list[HeldRow],
    ) -> None:
        payload = self._record_payload(change, normalize_fqdn(change.zone_name))
        resp = await client.post(f"/domains/{zone_ref}/records", json=payload)
        self._unwrap(resp)

    async def _replace_row(
        self, client: httpx.AsyncClient, zone_ref: int, change: RecordChange, row: HeldRow
    ) -> None:
        payload = self._record_payload(change, normalize_fqdn(change.zone_name))
        resp = await client.put(f"/domains/{zone_ref}/records/{row.raw['id']}", json=payload)
        self._unwrap(resp)

    async def _delete_row(self, client: httpx.AsyncClient, zone_ref: int, row: HeldRow) -> None:
        resp = await client.delete(f"/domains/{zone_ref}/records/{row.raw['id']}")
        self._unwrap(resp)

    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        token = self._token(creds)
        async with self._client(token) as client:
            domain_id = await self._resolve_domain_id(client, normalize_fqdn(change.zone_name))
            await self._apply_rows(client, domain_id, change)

    # ── Zone writes ─────────────────────────────────────────────────────
    async def _apply_zone(
        self,
        server: Any,
        creds: dict[str, Any],
        zone: Any,
        op: str,
        *,
        managed_records: list[RecordData] | None = None,
        adopt_existing: bool = False,
    ) -> bool | None:
        token = self._token(creds)
        zone_fqdn = normalize_fqdn(getattr(zone, "name", ""))
        bare = zone_fqdn.rstrip(".")
        async with self._client(token) as client:
            if op == "create":
                # Linode master zones REQUIRE a soa_email; derive a sane
                # placeholder when the caller has no contact to offer.
                payload: dict[str, Any] = {
                    "domain": bare,
                    "type": "master",
                    "soa_email": f"hostmaster@{bare}",
                }
                resp = await client.post("/domains", json=payload)
                try:
                    self._unwrap(resp)
                except CloudDNSError as exc:
                    # #7114 — refused: is the domain in this account already?
                    # The words alone do not say (it may be in another one).
                    try:
                        await self._resolve_domain_id(client, zone_fqdn)
                    except LinodeDomainNotFound:
                        raise exc from None
                    live = await self._live_records(server, creds, zone_fqdn)
                    return self._take_existing_zone(server, zone_fqdn, live, adopt_existing)
                return None

            if op == "delete":
                # Already gone at the provider is done (#1889, as #1537):
                # absent from the list, or a 404 on the delete itself.
                try:
                    domain_id = await self._resolve_domain_id(client, zone_fqdn)
                except LinodeDomainNotFound:
                    return None
                live = await self._live_records(server, creds, zone_fqdn)
                self._refuse_unmanaged_delete(zone_fqdn, live, managed_records)
                resp = await client.delete(f"/domains/{domain_id}")
                if _is_not_found(resp):
                    # Gone between the lookup and the delete.
                    return None
                self._unwrap(resp)
                return None

            raise CloudDNSError(f"Linode: unsupported zone op {op!r}")

    # ── Capabilities ────────────────────────────────────────────────────
    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "linode",
            "agentless": True,
            "manages_zones": True,
            "views": False,
            "rpz": False,
            # Linode DNS Manager does not offer online DNSSEC signing.
            "dnssec_online": False,
            "record_types": [
                "A",
                "AAAA",
                "CNAME",
                "MX",
                "TXT",
                "NS",
                "SRV",
                "CAA",
                "PTR",
                "SOA",
            ],
            "notes": (
                "Agentless Linode DNS Manager driver over the v4 REST API "
                "(Bearer personal access token). Zones ('Domains') + records "
                "managed from the control plane. Master zone creation derives "
                "a placeholder soa_email (hostmaster@<zone>) since Linode "
                "requires one. No online DNSSEC signing."
            ),
        }


__all__ = ["LinodeDNSDriver"]
