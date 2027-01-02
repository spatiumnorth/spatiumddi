"""Cloudflare DNS driver (agentless, REST API — issue #37).

Cloudflare hosts authoritative zones and exposes a flat REST API at
``https://api.cloudflare.com/client/v4``. SpatiumDDI manages those zones
exactly like a local BIND9 / PowerDNS zone — same Zones / Records group
surfaces — driving the API directly from the control plane rather than an
agent (see :mod:`app.drivers.dns._cloud_base` for the agentless contract).

Authentication is a single scoped **API token** (``Bearer`` header). The
account's zone-id is opaque and required to scope every record call, so
``_resolve_zone_id`` looks it up by name and the methods cache nothing —
each call is cheap and idempotent.

Unlike the AWS / Azure / GCP cloud drivers, Cloudflare needs no vendor SDK:
the API is plain JSON over HTTPS, so this driver uses ``httpx`` directly
(already a top-level dependency). ``_client`` is the single seam tests
patch to inject a fake transport.

Credential dict shape (decrypted from ``DNSServer.credentials_encrypted``)::

    {"api_token": "<scoped-token>", "account_id": "<optional>"}

``account_id`` is consulted by the zone create / delete paths only —
Cloudflare's ``POST /zones`` requires the owning account, and the zone
lifecycle scopes its name lookup to it (#1537); record / read calls do not.
"""

from __future__ import annotations

import hashlib
from typing import Any

import httpx
import structlog

from app.drivers.dns._caa import caa_text, caa_unquoted_value, parse_caa
from app.drivers.dns._cloud_base import (
    CloudDNSError,
    CloudDNSZone,
    normalize_fqdn,
    split_structured_rdata,
)
from app.drivers.dns._rows import HeldRow, RowDNSDriverBase
from app.drivers.dns.base import RecordChange, RecordData

logger = structlog.get_logger(__name__)

# Cloudflare API error 1061, "Zone already exists" (zone create, #1537).
_ZONE_ALREADY_EXISTS = 1061


class _CloudflareZoneNotFound(CloudDNSError):
    """The zone-by-name lookup came back empty (#1537).

    A distinct type so the delete path can treat an absent zone as done
    without matching on message text.
    """


class _CloudflareAPIError(CloudDNSError):
    """A Cloudflare API failure that keeps its HTTP status and error codes.

    Lets the zone create / delete paths tell the one converged answer apart
    from auth, throttling and server errors without matching message text.
    """

    def __init__(self, message: str, *, status: int, codes: list[Any]) -> None:
        super().__init__(message)
        self.status = status
        self.codes = codes


# Cloudflare API v4 base. Pinned here (not configurable) — there is no
# self-hosted Cloudflare. The token in the Authorization header is the
# only per-server input.
_API_BASE = "https://api.cloudflare.com/client/v4"

# Cloudflare's per-page maximum is 100; 50 keeps responses small while
# still rarely needing a second round trip for typical accounts.
_PER_PAGE = 50

# Cloudflare encodes "automatic TTL" as the sentinel value 1. We surface
# that as ``ttl=None`` on the neutral RecordData so it round-trips as
# "let the provider decide" rather than a literal 1-second TTL.
_TTL_AUTO = 1

# Cloudflare CANNOT represent a TTL of 0 (#2942): the API accepts 1 (auto)
# or 60-86400 (30 on Enterprise) and rejects anything else. A stored 0 is
# therefore sent as 0, not mapped to ``_TTL_AUTO`` or a floor: only ``None``
# means "let the provider decide", and substituting a different TTL would
# publish a value the database does not hold. The record API refuses such a
# TTL up front for a Cloudflare group (``PROVIDER_TTL_RANGES`` in
# ``app.drivers.dns``), so it only reaches here from a row stored before that
# gate or moved in from another group, and Cloudflare then refuses the write.


class CloudflareDNSDriver(RowDNSDriverBase):
    """Agentless driver for Cloudflare-hosted authoritative zones."""

    name = "cloudflare"
    honours_adopt_existing = True
    zone_id_is_opaque = True
    collapses_zone_suffix = True
    provider_ns_suffix = ".ns.cloudflare.com"

    def _account_identity(self, creds: dict[str, Any]) -> str | None:
        # An explicit account id names the account whatever token reaches it;
        # without one, the token is the only identity there is.
        if creds.get("account_id"):
            return "account:" + str(creds["account_id"]).strip().lower()
        token = str(creds.get("api_token") or "")
        if not token:
            return None
        # Only ever compared, never logged or returned; a key-derivation
        # function rather than a bare hash because the input is a credential.
        digest = hashlib.scrypt(
            token.encode(), salt=b"spatiumddi-provider-identity", n=2**14, r=8, p=1, dklen=16
        )
        return "token:" + digest.hex()

    # The Add-DNS-server modal renders + the probe requires only the token.
    # ``account_id`` is optional (zone create / delete only), so it is not listed here.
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
        """Validate a Cloudflare response envelope and return its body.

        Cloudflare wraps every reply as ``{"success": bool, "errors": [...],
        "result": ..., "result_info": {...}}``. Raise :class:`CloudDNSError`
        with the joined ``errors[].message`` on a non-2xx status *or* an
        ``success: false`` envelope (the API returns 200 with
        ``success: false`` for some validation failures).
        """
        body: dict[str, Any]
        try:
            body = response.json()
        except (ValueError, TypeError):
            body = {}
        status = getattr(response, "status_code", 0)
        ok = 200 <= status < 300 and bool(body.get("success", False))
        if ok:
            return body
        errors = body.get("errors") or []
        messages = [str(e.get("message", e)) for e in errors if e]
        detail = "; ".join(m for m in messages if m) or f"HTTP {status}"
        raise _CloudflareAPIError(
            f"Cloudflare API error: {detail}",
            status=status,
            codes=[e.get("code") for e in errors if isinstance(e, dict)],
        )

    def _token(self, creds: dict[str, Any]) -> str:
        token = (creds or {}).get("api_token")
        if not token:
            raise CloudDNSError("Cloudflare credentials missing 'api_token'.")
        return str(token)

    async def _resolve_zone_id(
        self,
        client: httpx.AsyncClient,
        zone_fqdn: str,
        account_id: str | None = None,
    ) -> str:
        """Look up the opaque Cloudflare zone id for a zone FQDN.

        Cloudflare's ``GET /zones?name=`` filter wants the bare name with no
        trailing dot, so the apex FQDN is de-dotted before the query.

        ``account_id`` scopes the lookup to that account (#1537). A token
        can span several accounts, and the same domain can be a zone in
        more than one of them; unscoped, ``results[0]`` is whichever the
        API lists first, which is how a zone delete would reach into the
        wrong account.
        """
        name = normalize_fqdn(zone_fqdn).rstrip(".")
        params: dict[str, Any] = {"name": name}
        if account_id:
            params["account.id"] = str(account_id)
        resp = await client.get("/zones", params=params)
        body = self._unwrap(resp)
        results = body.get("result") or []
        if not results:
            raise _CloudflareZoneNotFound(f"Cloudflare zone {name!r} not found on this account.")
        return str(results[0]["id"])

    @staticmethod
    def _relativize(fqdn: str, zone_fqdn: str) -> str:
        """Return ``fqdn`` relative to ``zone_fqdn`` (apex → ``"@"``).

        Both sides are normalised to trailing-dot FQDNs first so the suffix
        match is exact. A name equal to the apex collapses to ``"@"`` to
        match the BIND9 / Windows pull convention.
        """
        name = normalize_fqdn(fqdn)
        zone = normalize_fqdn(zone_fqdn)
        if name == zone:
            return "@"
        if name.endswith("." + zone):
            return name[: -(len(zone) + 1)]
        # Not actually under the zone — return the de-dotted name as a
        # best-effort fallback rather than raising mid-import.
        return name.rstrip(".")

    # ── Zone reads ──────────────────────────────────────────────────────
    async def zone_copy_ids(self, server: Any, zone_name: str) -> frozenset[str] | None:
        """With an ``account_id``, the zone of that account only, which is the
        one a delete would take: a token can see several accounts (#7155)."""
        creds = self._load_credentials(server)
        account_id = creds.get("account_id")
        if not account_id:
            return await super().zone_copy_ids(server, zone_name)
        async with self._client(self._token(creds)) as client:
            try:
                zone_id = await self._resolve_zone_id(
                    client, normalize_fqdn(zone_name), str(account_id)
                )
            except _CloudflareZoneNotFound:
                return frozenset()
        return frozenset({zone_id})

    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        token = self._token(creds)
        zones: list[CloudDNSZone] = []
        async with self._client(token) as client:
            page = 1
            while True:
                resp = await client.get("/zones", params={"per_page": _PER_PAGE, "page": page})
                body = self._unwrap(resp)
                for z in body.get("result") or []:
                    name = normalize_fqdn(z["name"])
                    is_reverse = name.endswith((".in-addr.arpa.", ".ip6.arpa."))
                    zones.append(
                        CloudDNSZone(
                            name=name,
                            zone_id=str(z["id"]),
                            is_reverse=is_reverse,
                            # The list does not say; the import asks
                            # per zone (``zone_signed``).
                            dnssec_enabled=False,
                            record_count=None,
                        )
                    )
                info = body.get("result_info") or {}
                total_pages = int(info.get("total_pages") or 1)
                if page >= total_pages:
                    break
                page += 1
        return zones

    async def zone_signed(self, server: Any, zone: dict[str, Any]) -> bool | None:
        # GET /zones/{id}/dnssec takes the same "DNS Read" token permission.
        token = self._token(self._load_credentials(server))
        async with self._client(token) as client:
            body = self._unwrap(await client.get(f"/zones/{zone['zone_id']}/dnssec"))
        status = str((body.get("result") or {}).get("status") or "")
        if status in {"active", "pending", "pending-disabled"}:
            return True
        return False if status == "disabled" else None

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        token = self._token(creds)
        zone_fqdn = normalize_fqdn(zone_name)
        async with self._client(token) as client:
            zone_id = await self._resolve_zone_id(client, zone_fqdn)
            return await self._records_of(client, zone_id, zone_fqdn)

    async def _held_in(
        self, client: httpx.AsyncClient, zone_id: str, zone_fqdn: str
    ) -> list[RecordData]:
        """``_records_of`` the zone the create / delete resolved, for their checks."""
        return await self._records_of(client, zone_id, zone_fqdn)

    async def _records_of(
        self, client: httpx.AsyncClient, zone_id: str, zone_fqdn: str
    ) -> list[RecordData]:
        records: list[RecordData] = []
        page = 1
        while True:
            resp = await client.get(
                f"/zones/{zone_id}/dns_records",
                params={"per_page": _PER_PAGE, "page": page},
            )
            body = self._unwrap(resp)
            for rec in body.get("result") or []:
                records.append(self._row_record(rec, zone_fqdn))
            info = body.get("result_info") or {}
            total_pages = int(info.get("total_pages") or 1)
            if page >= total_pages:
                break
            page += 1
        return records

    def _row_record(self, row: dict[str, Any], zone_fqdn: str) -> RecordData:
        raw_ttl = row.get("ttl")
        rtype = str(row["type"]).upper()
        value = row.get("content") or ""
        priority = row.get("priority")
        weight: int | None = None
        port: int | None = None
        data = row.get("data") or {}
        if rtype == "SRV":
            # SRV components live in the ``data`` object (#1526); ``content``
            # is the composed string, without the priority.
            if data:
                value = str(data.get("target") or value)
                priority = data.get("priority", priority)
                weight = data.get("weight")
                port = data.get("port")
            else:
                parts = value.split()
                if len(parts) == 3 and priority is not None:
                    value = f"{priority} {value}"
                value, priority, weight, port = split_structured_rdata(rtype, value)
        elif rtype == "CAA" and not value and data.get("tag"):
            value = caa_text(data.get("flags") or 0, data["tag"], str(data.get("value") or ""))
        return RecordData(
            name=self._relativize(row["name"], zone_fqdn),
            record_type=row["type"],
            value=value,
            ttl=None if raw_ttl == _TTL_AUTO else raw_ttl,
            priority=priority,
            weight=weight,
            port=port,
        )

    @staticmethod
    def record_value_refusal(record_type: str, value: str) -> str | None:
        """Why Cloudflare cannot hold this record value, or None. A CAA record
        is sent as ``flags`` / ``tag`` / ``value``, so it has to parse."""
        if record_type.upper() == "CAA" and parse_caa(value) is None:
            return f"Cloudflare: CAA value {value!r} is not '<flags> <tag> <value>'."
        return None

    # ── Record writes ───────────────────────────────────────────────────
    @staticmethod
    def _absolute_name(label: str, zone_fqdn: str) -> str:
        """Render the absolute record name Cloudflare expects (no trailing dot).

        Apex (``"@"`` / empty) → the bare zone name; otherwise the relative
        label joined to the zone.
        """
        zone = normalize_fqdn(zone_fqdn).rstrip(".")
        rel = (label or "").strip().rstrip(".")
        if not rel or rel == "@":
            return zone
        if rel.endswith("." + zone) or rel == zone:
            return rel
        return f"{rel}.{zone}"

    def _record_payload(self, change: RecordChange, zone_fqdn: str) -> dict[str, Any]:
        rec = change.record
        payload: dict[str, Any] = {
            "type": rec.record_type,
            "name": self._absolute_name(rec.name, zone_fqdn),
            # Cloudflare's "automatic" TTL is the sentinel 1.
            "ttl": _TTL_AUTO if rec.ttl is None else rec.ttl,
        }
        if rec.record_type.upper() == "SRV":
            # Cloudflare takes SRV components as a ``data`` object, not a
            # content string (#1526): priority / weight / port / target.
            payload["data"] = {
                "priority": rec.priority if rec.priority is not None else 0,
                "weight": rec.weight if rec.weight is not None else 0,
                "port": rec.port if rec.port is not None else 0,
                "target": rec.value,
            }
            return payload
        if rec.record_type.upper() == "CAA":
            # ``content`` is read-only for a CAA; the parts go in ``data``
            # (#7089).
            parsed = parse_caa(rec.value)
            if parsed is None:
                raise CloudDNSError(
                    self.record_value_refusal(rec.record_type, rec.value) or "bad CAA value"
                )
            payload["data"] = {
                "flags": parsed[0],
                "tag": parsed[1],
                "value": caa_unquoted_value(rec.value),
            }
            return payload
        payload["content"] = rec.value
        if rec.priority is not None:
            payload["priority"] = rec.priority
        return payload

    def _query_name(self, record: RecordData, zone_fqdn: str) -> str:
        return self._absolute_name(record.name, zone_fqdn)

    async def _list_rows(
        self, client: httpx.AsyncClient, zone_ref: str, name: str, rtype: str
    ) -> list[dict[str, Any]]:
        """Every record at ``name`` + ``rtype``. Not filtered by ``content``,
        which Cloudflare matches exactly, in its own spelling."""
        out: list[dict[str, Any]] = []
        page = 1
        while True:
            resp = await client.get(
                f"/zones/{zone_ref}/dns_records",
                params={"name": name, "type": rtype, "per_page": 100, "page": page},
            )
            body = self._unwrap(resp)
            out.extend(body.get("result") or [])
            info = body.get("result_info") or {}
            if page >= int(info.get("total_pages") or 1):
                return out
            page += 1

    def _member_record(self, change: RecordChange, member: RecordData) -> RecordData:
        # The set's one TTL, on every row.
        return member

    def _row_is_stale(self, row: HeldRow, want: RecordData, own: bool) -> bool:
        # A proxied record's TTL is auto whatever was set, so it would always
        # read as mismatched; there is nothing to correct.
        wire_ttl = _TTL_AUTO if want.ttl is None else want.ttl
        return not row.raw.get("proxied") and row.raw.get("ttl") != wire_ttl

    async def _create_row(
        self,
        client: httpx.AsyncClient,
        zone_ref: str,
        change: RecordChange,
        held: list[HeldRow],
    ) -> None:
        payload = self._record_payload(change, normalize_fqdn(change.zone_name))
        # SpatiumDDI does not model Cloudflare's ``proxied`` flag, and a POST
        # without it lands DNS-only, publishing the origin address. So a new
        # row joins the proxy status the rows at the name already have.
        if any(r.raw.get("proxied") for r in held):
            payload["proxied"] = True
        resp = await client.post(f"/zones/{zone_ref}/dns_records", json=payload)
        try:
            self._unwrap(resp)
        except CloudDNSError as exc:
            if "identical record already exists" not in str(exc).lower():
                raise
            # Cloudflare says the value is there, but it did not match any
            # row, so it is one of the rows still unmatched. Removing them now
            # could remove the very record just reported as present: stop.
            shown = payload.get("content", payload.get("data"))
            raise CloudDNSError(
                f"Cloudflare: {payload['name']} {payload['type']} {shown!r} exists in a form "
                "this driver does not recognise; left the existing records in place."
            ) from exc

    async def _replace_row(
        self, client: httpx.AsyncClient, zone_ref: str, change: RecordChange, row: HeldRow
    ) -> None:
        payload = self._record_payload(change, normalize_fqdn(change.zone_name))
        # A PUT replaces the whole record: without the row's own ``proxied``
        # it would land DNS-only.
        if "proxied" in row.raw:
            payload["proxied"] = row.raw["proxied"]
        resp = await client.put(f"/zones/{zone_ref}/dns_records/{row.raw['id']}", json=payload)
        self._unwrap(resp)

    async def _delete_row(self, client: httpx.AsyncClient, zone_ref: str, row: HeldRow) -> None:
        resp = await client.delete(f"/zones/{zone_ref}/dns_records/{row.raw['id']}")
        self._unwrap(resp)

    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        token = self._token(creds)
        async with self._client(token) as client:
            zone_id = await self._resolve_zone_id(client, normalize_fqdn(change.zone_name))
            await self._apply_rows(client, zone_id, change)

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
        account_id = (creds or {}).get("account_id") or None
        async with self._client(token) as client:
            if op == "create":
                payload: dict[str, Any] = {"name": bare}
                # Real Cloudflare requires the owning account on zone create;
                # include it when the operator supplied an account_id.
                if account_id:
                    payload["account"] = {"id": str(account_id)}
                resp = await client.post("/zones", json=payload)
                try:
                    self._unwrap(resp)
                except _CloudflareAPIError as exc:
                    # #1537 — error 1061 "already exists" is the only
                    # converged signal, and on its own it is not enough:
                    # Cloudflare returns the SAME code when a different
                    # account holds the domain active. So confirm the zone
                    # is visible to this token — scoped to the configured
                    # account when there is one — before calling it done;
                    # a zone only someone else can see stays a failure.
                    if _ZONE_ALREADY_EXISTS not in exc.codes:
                        raise
                    try:
                        zone_id = await self._resolve_zone_id(client, zone_fqdn, account_id)
                    except _CloudflareZoneNotFound:
                        raise exc from None
                    live = await self._held_in(client, zone_id, zone_fqdn)
                    return self._take_existing_zone(server, zone_fqdn, live, adopt_existing)
                return True

            if op == "delete":
                try:
                    zone_id = await self._resolve_zone_id(client, zone_fqdn, account_id)
                except _CloudflareZoneNotFound:
                    # #1537 — an already-absent zone is the desired end state.
                    # Only the empty lookup; auth, rate-limit and 5xx errors
                    # from the lookup are _CloudflareAPIError and propagate.
                    logger.info(
                        "cloudflare.apply_zone.delete_noop_absent",
                        server=str(getattr(server, "id", "")),
                        zone=bare,
                    )
                    return False
                live = await self._held_in(client, zone_id, zone_fqdn)
                self._refuse_unmanaged_delete(zone_fqdn, live, managed_records)
                resp = await client.delete(f"/zones/{zone_id}")
                try:
                    self._unwrap(resp)
                except _CloudflareAPIError as exc:
                    # Gone between the lookup and the delete (HTTP 404 only).
                    if exc.status != 404:
                        raise
                    logger.info(
                        "cloudflare.apply_zone.delete_noop_absent",
                        server=str(getattr(server, "id", "")),
                        zone=bare,
                    )
                    return False
                return True

            raise CloudDNSError(f"Cloudflare: unsupported zone op {op!r}")

    # ── Capabilities ────────────────────────────────────────────────────
    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "cloudflare",
            "agentless": True,
            "manages_zones": True,
            "views": False,
            "rpz": False,
            # #29 — Cloudflare DNSSEC is a zone-level enable (PATCH /dnssec),
            # not the per-record online signing these ops model; deferred.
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
            "apex_cname": "flatten",
            "notes": (
                "Agentless Cloudflare DNS driver over the v4 REST API "
                "(Bearer API token). Zones + records managed from the "
                "control plane; CNAME-at-apex is auto-flattened by "
                "Cloudflare. account_id credential is only needed for "
                "zone creation."
            ),
        }


__all__ = ["CloudflareDNSDriver"]
