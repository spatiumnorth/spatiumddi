"""DigitalOcean DNS driver (agentless, REST API — issue #37).

DigitalOcean hosts authoritative zones ("domains") and exposes a flat REST
API at ``https://api.digitalocean.com/v2``. SpatiumDDI manages those zones
exactly like a local BIND9 / PowerDNS zone — same Zones / Records group
surfaces — driving the API directly from the control plane rather than an
agent (see :mod:`app.drivers.dns._cloud_base` for the agentless contract).

Authentication is a single Personal Access / OAuth **API token** sent as a
``Bearer`` header. Unlike Cloudflare, DigitalOcean scopes records by the bare
**domain name** (``/v2/domains/{name}/records``) rather than an opaque zone
id, so there is no zone-id resolution step — the zone FQDN (de-dotted) is the
handle. The integer ``id`` returned per record is still needed to scope
update / delete calls.

Like the other token-only cloud drivers, DigitalOcean needs no vendor SDK:
the API is plain JSON over HTTPS, so this driver uses ``httpx`` directly
(already a top-level dependency). ``_client`` is the single seam tests patch
to inject a fake transport.

Credential dict shape (decrypted from ``DNSServer.credentials_encrypted``)::

    {"api_token": "<personal-access-token>"}
"""

from __future__ import annotations

import re
from dataclasses import replace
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

# DigitalOcean API v2 base. Pinned here (not configurable) — there is no
# self-hosted DigitalOcean. The token in the Authorization header is the
# only per-server input.
_API_BASE = "https://api.digitalocean.com/v2"

# DigitalOcean's per-page maximum is 200; 50 keeps responses small while
# still rarely needing a second round trip for typical accounts.
_PER_PAGE = 50
# The provider's maximum, for the lookup before every record write.
_ROWS_PER_PAGE = 200

# DigitalOcean stamps records with no explicit TTL at 1800s (the account
# default). We surface that as ``ttl=None`` on the neutral RecordData so it
# round-trips as "let the provider decide" rather than a literal value, and
# omit ``ttl`` from writes when None so the API applies its default.
_TTL_DEFAULT = 1800


# The types whose ``data`` is a host name, which must end in a dot (#7118).
_HOST_DATA_TYPES = frozenset({"CNAME", "MX", "NS", "SRV", "PTR"})


def _is_not_found(response: Any) -> bool:
    """DigitalOcean's documented not-found answer (#1889): HTTP 404 carrying
    ``{"id": "not_found", ...}`` (``shared/responses/not_found.yml`` in
    DigitalOcean's OpenAPI spec). Keyed on the body as well as the status, so
    a 404 that is not DigitalOcean's own verdict on the resource is never
    read as "the zone is gone"."""
    if getattr(response, "status_code", 0) != 404:
        return False
    try:
        body = response.json()
    except (ValueError, TypeError):
        return False
    return isinstance(body, dict) and body.get("id") == "not_found"


class DigitalOceanDNSDriver(RowDNSDriverBase):
    """Agentless driver for DigitalOcean-hosted authoritative zones."""

    name = "digitalocean"
    honours_adopt_existing = True
    provider_ns_suffix = ".digitalocean.com"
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
        """Validate a DigitalOcean response and return its parsed body.

        DigitalOcean has no success-envelope: a 2xx status *is* the success
        signal (DELETE returns 204 with an empty body). Failures come back
        non-2xx with ``{"id": "...", "message": "...", "request_id": "..."}``.
        Raise :class:`CloudDNSError` carrying that ``message`` on any non-2xx.
        """
        body: dict[str, Any]
        try:
            parsed = response.json()
            body = parsed if isinstance(parsed, dict) else {}
        except (ValueError, TypeError):
            body = {}
        status = getattr(response, "status_code", 0)
        if 200 <= status < 300:
            return body
        detail = str(body.get("message") or "") or f"HTTP {status}"
        raise CloudDNSError(f"DigitalOcean API error: {detail}")

    def _token(self, creds: dict[str, Any]) -> str:
        token = (creds or {}).get("api_token")
        if not token:
            raise CloudDNSError("DigitalOcean credentials missing 'api_token'.")
        return str(token)

    @staticmethod
    def _zone_handle(zone_fqdn: str) -> str:
        """DigitalOcean scopes records by the bare domain name (no trailing dot)."""
        return normalize_fqdn(zone_fqdn).rstrip(".")

    @staticmethod
    def _relativize(name: str, zone_fqdn: str) -> str:
        """Return the record name relative to ``zone_fqdn`` (apex → ``"@"``).

        DigitalOcean already stores names relative to the apex (and emits
        ``"@"`` for apex), but a record list can surface fully-qualified
        names in some edge cases, so we normalise defensively the same way
        the Cloudflare driver does. A name equal to the apex collapses to
        ``"@"`` to match the BIND9 / Windows pull convention.
        """
        raw = (name or "").strip()
        if not raw or raw == "@":
            return "@"
        candidate = normalize_fqdn(raw)
        zone = normalize_fqdn(zone_fqdn)
        if candidate == zone:
            return "@"
        if candidate.endswith("." + zone):
            return candidate[: -(len(zone) + 1)]
        # Already a relative label DigitalOcean handed back verbatim.
        return raw.rstrip(".")

    @staticmethod
    def _write_name(label: str) -> str:
        """Render the record name DigitalOcean expects on a write.

        DigitalOcean takes **relative** names with ``"@"`` for the apex, so
        an empty / ``"@"`` label stays ``"@"`` and any other label is sent as
        the bare relative form (trailing dot stripped).
        """
        rel = (label or "").strip().rstrip(".")
        if not rel or rel == "@":
            return "@"
        return rel

    # ── Zone reads ──────────────────────────────────────────────────────
    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        token = self._token(creds)
        zones: list[CloudDNSZone] = []
        async with self._client(token) as client:
            page = 1
            while True:
                resp = await client.get("/domains", params={"per_page": _PER_PAGE, "page": page})
                body = self._unwrap(resp)
                for z in body.get("domains") or []:
                    name = normalize_fqdn(z["name"])
                    is_reverse = name.endswith((".in-addr.arpa.", ".ip6.arpa."))
                    zones.append(
                        CloudDNSZone(
                            name=name,
                            # DigitalOcean has no opaque zone id — record
                            # calls are scoped by the bare domain name. Store
                            # it so the neutral shape still carries a handle.
                            zone_id=name.rstrip("."),
                            is_reverse=is_reverse,
                            # DigitalOcean exposes no online DNSSEC state via
                            # the API; capability advertising is the source of
                            # truth (dnssec_online is False).
                            dnssec_enabled=False,
                            record_count=None,
                        )
                    )
                if not self._has_next_page(body):
                    break
                page += 1
        return zones

    @staticmethod
    def _has_next_page(body: dict[str, Any]) -> bool:
        """True when the response advertises a ``links.pages.next`` URL."""
        pages = ((body.get("links") or {}).get("pages")) or {}
        return bool(pages.get("next"))

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        token = self._token(creds)
        zone_fqdn = normalize_fqdn(zone_name)
        handle = self._zone_handle(zone_fqdn)
        records: list[RecordData] = []
        async with self._client(token) as client:
            page = 1
            while True:
                resp = await client.get(
                    f"/domains/{handle}/records",
                    params={"per_page": _PER_PAGE, "page": page},
                )
                body = self._unwrap(resp)
                for rec in body.get("domain_records") or []:
                    records.append(self._row_record(rec, zone_fqdn))
                if not self._has_next_page(body):
                    break
                page += 1
        return records

    def _row_record(self, row: dict[str, Any], zone_fqdn: str) -> RecordData:
        raw_ttl = row.get("ttl")
        return RecordData(
            name=self._relativize(row.get("name", "@"), zone_fqdn),
            record_type=row["type"],
            value=self._read_value(row),
            ttl=None if raw_ttl == _TTL_DEFAULT else raw_ttl,
            priority=row.get("priority"),
            weight=row.get("weight"),
            port=row.get("port"),
        )

    @staticmethod
    def _read_value(rec: dict[str, Any]) -> str:
        """The canonical value of a pulled record. DigitalOcean keeps a CAA
        record's flags, tag and value in three fields (``flags`` / ``tag`` /
        ``data``); the canonical ``<flags> <tag> "<value>"`` is rebuilt (#2959).
        Field names from the ``domain_record`` model in
        github.com/digitalocean/openapi (``flags`` 0-255, ``tag``, ``data`` =
        "the domain name of the CA"). A ``data`` that arrives as one quoted
        string is unquoted rather than escaped, so either spelling keys the
        same. A CAA row with no ``tag`` (the whole value in ``data``, as a
        release before #2959 sent it) reads as that text."""
        if str(rec.get("type")).upper() == "CAA" and rec.get("tag"):
            return caa_text(
                rec.get("flags") or 0, rec["tag"], caa_value_octets(str(rec.get("data") or ""))
            )
        return str(rec.get("data", ""))

    @staticmethod
    def record_value_refusal(record_type: str, value: str) -> str | None:
        """Why DigitalOcean cannot hold this record value, or None (#2959).
        A CAA record is sent as separate ``flags`` / ``tag`` / ``data``, so a
        value that does not parse as ``<flags> <tag> <value>`` cannot be sent."""
        if record_type.upper() == "CAA" and parse_caa(value) is None:
            return f"DigitalOcean: CAA value {value!r} is not '<flags> <tag> <value>'."
        return None

    async def zone_copy_ids(self, server: Any, zone_name: str) -> frozenset[str] | None:
        """The ids of the zone's records: the zone itself has none. One page is
        enough, as two servers of one account are given the same page."""
        path = f"/domains/{self._zone_handle(normalize_fqdn(zone_name))}/records"
        async with self._client(self._token(self._load_credentials(server))) as client:
            resp = await client.get(path, params={"per_page": _PER_PAGE})
            if _is_not_found(resp):
                return frozenset()
            rows = self._unwrap(resp).get("domain_records") or []
        return frozenset(str(r["id"]) for r in rows if r.get("id"))

    # ── Record writes ───────────────────────────────────────────────────
    @staticmethod
    def _absolute_target(record: RecordData, zone_fqdn: str) -> RecordData:
        """``record`` with its host name as DigitalOcean takes it: ending in a
        dot (#7118). A name with a dot in it is complete as given, a single
        label is a name in the zone (#1794), and ``@`` stays."""
        value = (record.value or "").strip()
        if (
            record.record_type.upper() not in _HOST_DATA_TYPES
            or not value
            or value == "@"
            or value.endswith(".")
            or len(value.split()) != 1
        ):
            return record
        absolute = f"{value}." if "." in value else f"{value}.{zone_fqdn}"
        return replace(record, value=absolute)

    def _absolute_change(self, change: RecordChange) -> RecordChange:
        """The change with every host name absolute, so the write, and the
        match of the rows DigitalOcean holds (it gives names back without the
        dot, in full), read one spelling."""
        zone_fqdn = normalize_fqdn(change.zone_name)
        rrset = change.rrset
        if rrset is not None:
            rrset = replace(
                rrset,
                members=tuple(
                    replace(
                        m,
                        value=self._absolute_target(
                            replace(change.record, value=m.value), zone_fqdn
                        ).value,
                    )
                    for m in rrset.members
                ),
            )
        return replace(change, record=self._absolute_target(change.record, zone_fqdn), rrset=rrset)

    def _record_payload(self, change: RecordChange) -> dict[str, Any]:
        rec = change.record
        payload: dict[str, Any] = {
            "type": rec.record_type,
            "name": self._write_name(rec.name),
            "data": rec.value,
        }
        if rec.record_type.upper() == "CAA":
            parsed = parse_caa(rec.value)
            if parsed is None:
                raise CloudDNSError(
                    self.record_value_refusal(rec.record_type, rec.value) or "bad CAA value"
                )
            payload["flags"] = parsed[0]
            payload["tag"] = parsed[1]
            data = caa_unquoted_value(rec.value) or ""
            # DigitalOcean wants the CA's domain name with a root dot and
            # gives it back without one (#7089). A value that is not a bare
            # domain (";", parameters) goes as typed.
            if parsed[1].lower() in ("issue", "issuewild") and re.fullmatch(r"[^\s;]+", data):
                data = data.rstrip(".") + "."
            payload["data"] = data
        # Omit ttl when None so DigitalOcean applies its account default
        # (1800s), mirroring the auto-TTL round-trip on the read path.
        if rec.ttl is not None:
            payload["ttl"] = rec.ttl
        if rec.priority is not None:
            payload["priority"] = rec.priority
        if rec.port is not None:
            payload["port"] = rec.port
        if rec.weight is not None:
            payload["weight"] = rec.weight
        return payload

    async def _list_rows(
        self, client: httpx.AsyncClient, zone_ref: str, name: str, rtype: str
    ) -> list[dict[str, Any]]:
        # The record list has no server-side ``data`` filter; every page.
        rows: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = await client.get(
                f"/domains/{zone_ref}/records",
                params={"per_page": _ROWS_PER_PAGE, "page": page},
            )
            body = self._unwrap(resp)
            rows.extend(body.get("domain_records") or [])
            if not self._has_next_page(body):
                return rows
            page += 1

    def _row_is_stale(self, row: HeldRow, want: RecordData, own: bool) -> bool:
        if not own:
            return False
        if want.record_type.upper() == "CAA" and not row.raw.get("tag"):
            return True
        return want.ttl is not None and row.raw.get("ttl") != want.ttl

    async def _create_row(
        self,
        client: httpx.AsyncClient,
        zone_ref: str,
        change: RecordChange,
        held: list[HeldRow],
    ) -> None:
        resp = await client.post(f"/domains/{zone_ref}/records", json=self._record_payload(change))
        self._unwrap(resp)

    async def _replace_row(
        self, client: httpx.AsyncClient, zone_ref: str, change: RecordChange, row: HeldRow
    ) -> None:
        resp = await client.put(
            f"/domains/{zone_ref}/records/{row.raw['id']}", json=self._record_payload(change)
        )
        self._unwrap(resp)

    async def _delete_row(self, client: httpx.AsyncClient, zone_ref: str, row: HeldRow) -> None:
        resp = await client.delete(f"/domains/{zone_ref}/records/{row.raw['id']}")
        self._unwrap(resp)

    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        token = self._token(creds)
        handle = self._zone_handle(normalize_fqdn(change.zone_name))
        async with self._client(token) as client:
            await self._apply_rows(client, handle, self._absolute_change(change))

    # ── Zone writes ─────────────────────────────────────────────────────
    async def _domain_is_there(self, client: httpx.AsyncClient, bare: str) -> bool:
        resp = await client.get(f"/domains/{bare}")
        if _is_not_found(resp):
            return False
        self._unwrap(resp)
        return True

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
                resp = await client.post("/domains", json={"name": bare})
                try:
                    self._unwrap(resp)
                except CloudDNSError:
                    # #7114 — refused: is the domain in this account already?
                    # The words alone do not say (it may be in another one).
                    if not await self._domain_is_there(client, bare):
                        raise
                    live = await self._live_records(server, creds, zone_fqdn)
                    return self._take_existing_zone(server, zone_fqdn, live, adopt_existing)
                return None

            if op == "delete":
                if await self._domain_is_there(client, bare):
                    live = await self._live_records(server, creds, zone_fqdn)
                    self._refuse_unmanaged_delete(zone_fqdn, live, managed_records)
                resp = await client.delete(f"/domains/{bare}")
                if _is_not_found(resp):
                    # Already gone at the provider; deleting it is done
                    # (#1889, as #1537).
                    return None
                self._unwrap(resp)
                return None

            raise CloudDNSError(f"DigitalOcean: unsupported zone op {op!r}")

    # ── Capabilities ────────────────────────────────────────────────────
    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "digitalocean",
            "agentless": True,
            "manages_zones": True,
            "views": False,
            "rpz": False,
            # DigitalOcean does not expose online DNSSEC signing via the API.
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
                "Agentless DigitalOcean DNS driver over the v2 REST API "
                "(Bearer API token). Zones ('domains') + records managed from "
                "the control plane; records are scoped by domain name (no "
                "opaque zone id). Online DNSSEC is not exposed via the API."
            ),
        }


__all__ = ["DigitalOceanDNSDriver"]
