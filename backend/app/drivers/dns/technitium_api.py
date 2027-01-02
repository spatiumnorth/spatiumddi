"""Technitium DNS Server — agentless driver for an existing install (#810).

SpatiumDDI ships two Technitium drivers, and the difference is *who owns
the daemon*:

``technitium`` (:mod:`app.drivers.dns.technitium`)
    We deploy the container, an agent sits next to it, the agent mints its
    own API token on first boot and talks to ``127.0.0.1:5380``. The
    control plane never speaks to Technitium — it formulates ops and the
    agent applies them.

``technitium_api`` (this module)
    The operator already runs Technitium somewhere. They paste its API URL
    and a token; the control plane drives the REST API directly, with no
    agent and nothing to deploy. Same shape as ``windows_dns`` Path B and
    the cloud drivers — see :mod:`app.drivers.dns._cloud_base` for the
    agentless contract this builds on.

Both can coexist; a ``DNSServerGroup`` is single-driver, so a mixed estate
means one group each.

**Not a cloud driver**, despite subclassing ``CloudDNSDriverBase``. That
base is misnamed for this use — it is really "agentless driver that keeps a
credential dict" — and everything in it applies. What does *not* apply is
membership of ``CLOUD_DNS_DRIVERS``, which gates the cloud import flow and
the "hosted provider" UI. This driver is operator-hosted on an
operator-supplied URL, which is also why its create/update path runs the
SSRF guard that hosted providers with pinned endpoints do not need.

Credential dict (Fernet-encrypted into ``DNSServer.credentials_encrypted``)::

    {"api_url": "https://dns.example.com:53443",
     "api_token": "<permanent API token>",
     "verify_tls": true}

``api_url`` is the web-service root, NOT the ``/api`` path — 5380 for plain
HTTP, 53443 when ``webServiceEnableTls`` is on. ``verify_tls`` defaults to
**true**; most self-hosted installs use a self-signed cert, so the opt-out
exists, but it has to be a deliberate one.

Auth is a bearer token, required for everything since Technitium 15.0
(APIDOCS.md, "API Authentication"); **Technitium 15.0 or later** is required. The
operator mints it in the console (Administration → Sessions → Create Token)
or via ``POST /api/user/createToken``; we never see a password and never
call ``/api/user/login``, so there is no session to expire. Technitium's own
docs recommend a dedicated limited user for token use — SpatiumDDI needs
membership of the built-in **DNS Administrators** group (Zones
View/Modify/Delete + DnsClient View, and stamped on every pre-existing
zone's ACL) — not Administrator. "Zones: Modify" alone cannot delete a zone
(``zones/delete`` checks the section's Delete flag) and sees no zone that
existed before the user did (#1772).

**Errors arrive as HTTP 200.** Technitium answers ``{"status":
"error"|"invalid-token"|"2fa-required", ...}`` with a 200 status line, so
``raise_for_status()`` alone reads every auth failure as an empty success.
Per non-negotiable #5 and the #430 degraded-read guards, that would let a
sync diff live state against nothing and propose deleting the world.
:meth:`_unwrap` is the only way responses are read here — keep it that way.

Scope: zone + record CRUD, the zone's SOA / apex NS / serial (#1774) and
topology reads. Zone transfer / notify / query ACLs, online DNSSEC, forwarders and
the native blocklists are the agent driver's today and are deliberately not
advertised in :meth:`capabilities` — ``technitium_api`` is absent from the
router's ``_DRIVER_GATED_OPERATIONS["dnssec_sign"]`` set, so the sign/unsign
endpoints refuse it rather than half-working.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import structlog

from app.drivers.dns._cloud_base import (
    CloudDNSConflictError,
    CloudDNSDriverBase,
    CloudDNSError,
    CloudDNSProbe,
    CloudDNSZone,
    normalize_fqdn,
)
from app.drivers.dns.base import RecordChange, RecordData
from app.services.technitium.apex import SOA_TIMERS
from app.services.technitium.rdata import (
    DNSSEC_RECORD_TYPES,
    MODELLED_RECORD_TYPES,
    SUPPORTED_RECORD_TYPES,
    int_or,
    is_idempotent_noop,
    qualified_name,
    rdata_to_value,
    record_params,
    rel_name,
)

# Technitium's default web-service ports. Used only to build the hint in the
# "no scheme" error below — the operator always supplies the real URL.
_DEFAULT_HTTP_PORT = 5380
_DEFAULT_TLS_PORT = 53443

# Zone types that carry authoritative records we can manage. A Secondary is
# someone else's zone and a Forwarder holds no records, so both are listed
# read-only rather than offered for record CRUD.
_MANAGEABLE_ZONE_TYPES = frozenset({"Primary"})

# Technitium paginates ``/api/zones/list``. 100 keeps responses small while
# rarely needing a second round trip; the loop below handles any total.
_ZONES_PER_PAGE = 100

# Belt-and-braces bound on the zone walk, matching the importer's. A
# runaway pagination loop against a misbehaving endpoint should stop, not
# spin forever holding a request open.
_MAX_ZONES = 5000

_TIMEOUT = httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0)

EXPERIMENTAL_NOTE = "technitium_api is experimental in 1.0"

logger = structlog.get_logger(__name__)

_MIN_VERSION_HINT = "SpatiumDDI needs Technitium 15.0 or later (Bearer-token auth)."


class TechnitiumTokenRejected(CloudDNSError):
    """The server answered ``invalid-token``; the probe uses this to tell a
    pre-15.0 server (which ignores the Bearer header) from a bad token."""


class TechnitiumAPIDriver(CloudDNSDriverBase):
    """Agentless driver for an operator's own Technitium DNS Server."""

    name = "technitium_api"
    zone_create_tells_ours = True
    # Rendered by the Add-DNS-server modal and required by the probe.
    # ``verify_tls`` is a checkbox with a default, not a required field.
    credential_fields: tuple[str, ...] = ("api_url", "api_token")

    # ── Credentials + HTTP plumbing ─────────────────────────────────────

    @staticmethod
    def normalize_api_url(raw: str) -> str:
        """Return the web-service root as ``scheme://host[:port]``.

        Operators paste all of ``dns.example.com``, ``https://dns:53443/``
        and ``https://dns:53443/api/`` — accept each and strip back to the
        root, because every path in this driver is built as
        ``<root>/api/<call>``. A bare host with no scheme is rejected
        rather than guessed: assuming ``http`` would silently send a bearer
        token in cleartext.
        """
        url = (raw or "").strip()
        if not url:
            raise CloudDNSError("Technitium credentials missing 'api_url'.")
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https"):
            raise CloudDNSError(
                f"Technitium api_url {url!r} must start with http:// or https:// — "
                f"a scheme cannot be guessed without risking sending the API "
                f"token in cleartext. Technitium serves HTTP on "
                f"{_DEFAULT_HTTP_PORT} and HTTPS on {_DEFAULT_TLS_PORT} when "
                f"webServiceEnableTls is on."
            )
        if not parts.netloc:
            raise CloudDNSError(f"Technitium api_url {url!r} has no host.")
        return urlunsplit((parts.scheme, parts.netloc, "", "", ""))

    def provider_identity(self, server: Any) -> str | None:
        """Normalised API root: two rows with one URL are one Technitium."""
        try:
            creds = self._load_credentials(server)
            return (
                "technitium_api:" + self.normalize_api_url(str(creds.get("api_url") or "")).lower()
            )
        except Exception:  # noqa: BLE001 — unknown identity, caller fails safe
            return None

    def _creds(self, creds: dict[str, Any]) -> tuple[str, str, bool]:
        """Return ``(api_url_root, token, verify_tls)`` or raise."""
        api_url = self.normalize_api_url(str((creds or {}).get("api_url") or ""))
        token = str((creds or {}).get("api_token") or "").strip()
        if not token:
            raise CloudDNSError("Technitium credentials missing 'api_token'.")
        # Absent → verify. Only an explicit false turns verification off, so
        # a credential blob written before this field existed stays strict.
        verify = (creds or {}).get("verify_tls", True)
        return api_url, token, bool(verify)

    def _client(self, api_url: str, token: str, verify: bool) -> httpx.AsyncClient:
        """Return a client bound to the web-service root + bearer token.

        The single seam tests patch to inject a fake transport — keep every
        request flowing through the returned client.
        """
        return httpx.AsyncClient(
            base_url=api_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=_TIMEOUT,
            verify=verify,
            follow_redirects=False,
        )

    @staticmethod
    def _is_idempotent_noop(message: str) -> bool:
        """True for an error that means "the server is already in that state".

        Non-negotiable #9: tasks must be safe to retry. Technitium rejects a
        replayed create of an identical record ("already exists") and a delete
        of a record that is already gone ("no such record") with a normal
        error envelope — but both mean the op has *already* achieved what it
        asks for. Treating them as failures marks a replayed ``DNSRecordOp``
        row ``failed`` and, worse, aborts a multi-member RRset write partway:
        one member the server already has does not make the remaining members
        optional.

        Exact upstream messages (see ``rdata.is_idempotent_noop``), not a
        substring: Technitium's CNAME/DNAME conflict refusal also contains
        "already exists" and must surface as a failure (#1770). The agent
        driver matches the same set; the two must agree.
        """
        return is_idempotent_noop(message)

    @classmethod
    def _unwrap(cls, response: Any, what: str) -> Any:
        """Validate a Technitium response envelope and return ``response``.

        Technitium answers HTTP 200 with ``{"status": "error"}`` for
        application-level failures, so the body — not the status line — is
        the authority. ``invalid-token`` is called out separately because it
        is the single most common operator error (a token revoked in the
        console, or one pasted from the wrong user) and "error" alone sends
        people looking in the wrong place.
        """
        status_code = getattr(response, "status_code", 0)
        try:
            body = response.json()
        except (ValueError, TypeError):
            body = {}
        if not isinstance(body, dict):
            body = {}

        status = body.get("status")
        if status == "ok":
            return body.get("response", {})
        if status == "error" and cls._is_idempotent_noop(str(body.get("errorMessage") or "")):
            logger.info(
                "technitium_api.record_op_idempotent_noop",
                request=what,
                detail=body.get("errorMessage"),
            )
            return {}
        if status == "invalid-token":
            raise TechnitiumTokenRejected(
                f"Technitium rejected the API token on the {what} request. "
                f"Re-create it under Administration → Sessions → Create Token "
                f"and update the server's credentials. {_MIN_VERSION_HINT}"
            )
        if status == "2fa-required":
            raise CloudDNSError(
                f"Technitium wants a two-factor code for the {what} request. "
                f"Use a permanent API token rather than a session token — "
                f"tokens are not subject to the 2FA prompt."
            )
        if status is not None:
            detail = body.get("errorMessage") or "no detail"
            raise CloudDNSError(
                f"Technitium rejected the {what} request (status={status!r}): {detail}"
            )
        # No envelope at all: a proxy error page, a wrong URL, or the
        # non-API port. Report the HTTP status, which is all we have.
        raise CloudDNSError(
            f"Technitium returned no API envelope for the {what} request "
            f"(HTTP {status_code}). Check that api_url points at the web "
            f"service root and not a reverse proxy for something else."
        )

    async def _call(
        self,
        client: httpx.AsyncClient,
        path: str,
        what: str,
        params: dict[str, Any] | None = None,
    ) -> Any:
        """GET ``/api/<path>`` and return the unwrapped ``response`` body.

        Technitium accepts GET or form-encoded POST for every call and its
        own console uses GET, so we do too — including for writes.
        """
        try:
            resp = await client.get(f"/api/{path}", params=params or {})
        except httpx.HTTPError as exc:
            # A refused connection raises a ConnectError whose str() is empty,
            # which left "request failed:" with no cause at all (#1613 QA).
            # The class name always says something; the text, when present,
            # says more.
            cause = type(exc).__name__
            if str(exc):
                cause = f"{cause}: {exc}"
            raise CloudDNSError(f"Technitium {what} request failed: {cause}") from exc
        return self._unwrap(resp, what)

    # ── Zone reads ──────────────────────────────────────────────────────

    async def _walk_zones(self, creds: dict[str, Any]) -> list[dict[str, Any]]:
        """Page through ``/api/zones/list`` and return the raw zone dicts.

        The single zone-listing implementation. :meth:`_list_zones` and
        :meth:`pull_zones_from_server` both project from this rather than
        each running their own pagination loop — two loops against the same
        endpoint is how one of them ends up silently missing page 2.

        Technitium's own internal zones (``localhost`` and the loopback / zero / broadcast
        reverse zones) carry ``internal: true`` and are dropped here: mirroring them
        would mint rows for zones nobody manages.
        """
        api_url, token, verify = self._creds(creds)
        out: list[dict[str, Any]] = []
        async with self._client(api_url, token, verify) as client:
            page = 1
            while True:
                body = self._as_dict(
                    await self._call(
                        client,
                        "zones/list",
                        "zone list",
                        {"pageNumber": page, "zonesPerPage": _ZONES_PER_PAGE},
                    )
                )
                for z in body.get("zones") or []:
                    if not isinstance(z, dict) or z.get("internal"):
                        continue
                    out.append(z)
                    if len(out) >= _MAX_ZONES:
                        return out
                total_pages = int_or(body.get("totalPages"), 1)
                if page >= total_pages:
                    break
                page += 1
        return out

    @staticmethod
    def _zone_name(raw: dict[str, Any]) -> str:
        """Normalised trailing-dot FQDN for one raw zone dict.

        Technitium reports the root zone as the empty string; ``"."`` is the
        FQDN for it, and normalize_fqdn("") would give ``"."`` anyway — this
        just makes the intent explicit rather than incidental.
        """
        raw_name = str(raw.get("name") or "")
        return normalize_fqdn(raw_name.lower()) if raw_name else "."

    @staticmethod
    def _zone_signed(raw: dict[str, Any]) -> bool:
        """Technitium reports ``dnssecStatus`` as Unsigned / SignedWithNSEC[3]."""
        return str(raw.get("dnssecStatus") or "Unsigned") != "Unsigned"

    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        return [
            CloudDNSZone(
                name=self._zone_name(z),
                # Technitium addresses zones by name, so the name IS the
                # handle — there is no opaque id to resolve.
                zone_id=str(z.get("name") or ""),
                is_reverse=self._zone_name(z).endswith((".in-addr.arpa.", ".ip6.arpa.")),
                dnssec_enabled=self._zone_signed(z),
                record_count=None,
            )
            for z in await self._walk_zones(creds)
        ]

    @staticmethod
    def _as_dict(value: Any) -> dict[str, Any]:
        """Coerce an unwrapped ``response`` to a dict.

        A degraded endpoint that answers ``{"status":"ok"}`` with no
        ``response`` key, or with a list/string where a dict belongs, must
        read as "nothing usable" rather than raise an AttributeError three
        frames deeper.
        """
        return value if isinstance(value, dict) else {}

    @classmethod
    def _assert_zone_resolved(cls, body: dict[str, Any], zone_bare: str) -> None:
        """Refuse a response served by an enclosing zone (#1769).

        Technitium resolves ``zone=`` with ``FindAuthZoneInfo``, which returns
        the NEAREST ENCLOSING zone when the requested one does not exist, so
        a zone deleted in the console reads (and writes) as its parent. The
        response carries the zone it actually resolved; a different name
        means the requested zone is missing. A response with no ``zone``
        object cannot be checked and is let through.
        """
        resolved = cls._as_dict(body.get("zone"))
        if "name" not in resolved:
            return
        got = str(resolved.get("name") or "").strip(".").lower()
        if got != zone_bare.strip(".").lower():
            raise CloudDNSError(
                f"Technitium: zone {zone_bare!r} was not found on the server "
                f"(the closest enclosing zone is {got!r}); refusing to touch it. "
                "Create the zone on the server (Sync with servers) first."
            )

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        api_url, token, verify = self._creds(creds)
        zone_fqdn = normalize_fqdn(zone_name)
        bare = zone_fqdn.rstrip(".")
        records: list[RecordData] = []
        async with self._client(api_url, token, verify) as client:
            body = self._as_dict(
                await self._call(
                    client,
                    "zones/records/get",
                    f"record list for {bare!r}",
                    {"domain": bare, "zone": bare, "listZone": "true"},
                )
            )
            self._assert_zone_resolved(body, bare)
            for rec in body.get("records") or []:
                if not isinstance(rec, dict):
                    continue
                rtype = str(rec.get("type") or "").upper()
                # SOA is modelled on the zone row, not as a record; DNSSEC
                # artefacts belong to the signer. Unsupported types drop
                # rather than round-trip through a lossy value string.
                if rtype in DNSSEC_RECORD_TYPES or rtype not in MODELLED_RECORD_TYPES:
                    continue
                # Technitium marks a disabled record rather than omitting
                # it. Mirroring one would claim SpatiumDDI serves a record
                # the daemon is deliberately not answering with.
                if rec.get("disabled"):
                    continue
                rdata = rec.get("rData")
                if not isinstance(rdata, dict):
                    continue
                value, extra = rdata_to_value(rtype, rdata)
                if not value:
                    continue
                records.append(
                    RecordData(
                        name=rel_name(str(rec.get("name") or ""), zone_fqdn),
                        record_type=rtype,
                        value=value,
                        ttl=int_or(rec.get("ttl"), 3600),
                        priority=extra.get("priority"),
                        weight=extra.get("weight"),
                        port=extra.get("port"),
                    )
                )
        return records

    # ── Record writes ───────────────────────────────────────────────────

    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        """Apply one record op, expressed as a whole-RRset write where possible.

        The API is one record per call and a ``RecordChange`` names only the
        NEW value, so a value *change* cannot be said directly: there is no
        "replace THIS RR". ``overwrite=true`` on ``add`` is the nearest
        primitive — it clears the rrset at ``(domain, type)`` and writes the
        given value. A create does not need it (see below).

        **``overwrite=false`` on an update is a bug, not a style
        choice.** Technitium *appends* at that setting, so editing
        ``www A 10.0.0.1`` to ``10.0.0.2`` leaves the zone answering both,
        round-robin, forever — verified live against 15.4.0 and documented at
        length in the agent driver, which carries the same warning. Unlike the
        agent path there is no structural reload to eventually re-converge it.

        ``change.rrset`` (#783) carries the complete desired set, which is the
        only place that knowledge exists. With it, an ``update`` replays the
        whole set: member 0 with ``overwrite=true`` to clear, the rest
        appended. That keeps a name with several values — round-robin A, a
        backup MX — from collapsing to whichever op landed last. Member 0
        always lands first, so a mid-sequence failure leaves a subset
        containing it rather than an empty name, and the op is replayed.

        A ``create`` (#1769) never clears: it appends the values the set
        holds, so a record the operator keeps at the same name and type
        (a site-verification TXT beside the SPF one SpatiumDDI adds) survives.
        A DNS pool's ``rrset_action="add"`` with no resolved set appends the
        one value too. Before any write the zone is looked up and refused if
        Technitium answers with an enclosing zone instead.

        ``rrset is None`` without that action means the caller opted out (the
        cutover pre-flight) or the op predates the field; per the
        ``RRsetData`` contract, fall back to single-value REPLACE semantics.

        A ``delete`` stays value-scoped either way: the op's own params
        identify exactly the RR to remove, the survivors are already correct
        on the server, and Technitium drops the rrset once its last record
        goes. One call, nothing at risk.
        """
        api_url, token, verify = self._creds(creds)
        rec = change.record
        rtype = rec.record_type.upper()
        if rtype not in SUPPORTED_RECORD_TYPES:
            raise CloudDNSError(
                f"Technitium driver does not manage {rtype} records "
                f"(supported: {', '.join(sorted(SUPPORTED_RECORD_TYPES))})."
            )
        if change.op not in ("create", "update", "delete"):
            raise CloudDNSError(f"Technitium: unsupported record op {change.op!r}")

        zone_bare = normalize_fqdn(change.zone_name).rstrip(".")
        domain = qualified_name(zone_bare, rec.name)
        base = {"domain": domain, "zone": zone_bare, "type": rtype}

        def _params(r: RecordData) -> dict[str, Any]:
            return record_params(
                rtype,
                r.value,
                priority=r.priority,
                weight=r.weight,
                port=r.port,
                origin=zone_bare,
            )

        async with self._client(api_url, token, verify) as client:
            # #1769 — every write names a zone Technitium may silently
            # replace with an enclosing one. Writes (and delete, whose reply
            # carries no zone) cannot be checked afterwards, so look first.
            self._assert_zone_resolved(
                self._as_dict(
                    await self._call(
                        client,
                        "zones/records/get",
                        f"zone check for {domain!r}",
                        {"domain": domain, "zone": zone_bare},
                    )
                ),
                zone_bare,
            )
            if change.op == "delete":
                # The value params are load-bearing on delete: they are how
                # Technitium picks WHICH member of an rrset to remove.
                # Dropping them would delete a sibling round-robin A record.
                await self._call(
                    client,
                    "zones/records/delete",
                    f"delete {rtype} {domain}",
                    {**base, **_params(rec)},
                )
                return

            # Absence, not falsiness — TTL 0 is legal ("never cache this").
            members = list(change.rrset.as_records(rec)) if change.rrset is not None else [rec]
            if not members:
                # An empty desired set means the RRset should not exist. The
                # op that produced it is a delete in everything but name, so
                # remove the value it names rather than writing nothing and
                # reporting success.
                await self._call(
                    client,
                    "zones/records/delete",
                    f"delete {rtype} {domain}",
                    {**base, **_params(rec)},
                )
                return

            # #1769 — what an op may clear. ``overwrite=true`` is
            # ``SetRecord``: it deletes EVERY record of the type at the name,
            # including ones the operator keeps there that SpatiumDDI never
            # managed (a site-verification TXT) and ones disabled in the
            # console. So only an ``update`` clears (it has to, to drop the
            # old value; the op carries no old value to delete precisely, so
            # an unmanaged value at the same name and type goes with it, as on
            # Route 53). A ``create`` appends what is missing and leaves the
            # rest. A pool's ``rrset_action="add"`` appends, always: pool
            # members share one name and type, and a replace left the pool
            # serving whichever member wrote last. A CNAME / DNAME is
            # single-valued, so appending would be refused; it replaces.
            append_only = change.rrset is None and change.rrset_action == "add"
            single_valued = rtype in ("CNAME", "DNAME")
            clears_first = (change.op == "update" or single_valued) and not append_only

            for index, member in enumerate(members):
                ttl = 3600 if member.ttl is None else member.ttl
                await self._call(
                    client,
                    "zones/records/add",
                    f"{change.op} {rtype} {domain}",
                    {
                        **base,
                        **_params(member),
                        "ttl": ttl,
                        # The first member of a clearing write replaces the
                        # RRset; every other write appends.
                        "overwrite": "true" if clears_first and index == 0 else "false",
                    },
                )

    # ── Zone writes ─────────────────────────────────────────────────────

    honours_adopt_existing = True

    async def existing_zone_refusal(self, server: Any, zone_name: str) -> str | None:
        """The adoption check of a zone create, on its own (#7266)."""
        creds = self._load_credentials(server)
        api_url, token, verify = self._creds(creds)
        bare = normalize_fqdn(zone_name).rstrip(".")
        async with self._client(api_url, token, verify) as client:
            try:
                await self._refuse_unsafe_adoption(client, creds, bare)
            except CloudDNSConflictError as exc:
                return str(exc)
        return None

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
        api_url, token, verify = self._creds(creds)
        bare = normalize_fqdn(str(getattr(zone, "name", ""))).rstrip(".")
        if not bare:
            raise CloudDNSError("Technitium: zone name is required.")
        # Only Primary is claimed in ``capabilities()["zone_types"]``, and
        # that has to be enforced here rather than papered over: Technitium's
        # create takes a ``type``, and defaulting a secondary / stub / forward
        # zone to Primary would mint an EMPTY authoritative zone on the
        # operator's live server. That is not a degraded result — the whole
        # domain starts answering NXDOMAIN from a server that used to
        # transfer or forward it.
        zone_type = str(getattr(zone, "zone_type", "primary") or "primary").lower()
        if op == "create" and zone_type != "primary":
            raise CloudDNSError(
                f"The agentless Technitium driver creates primary zones only; "
                f"{bare!r} is {zone_type!r}. Create it in the Technitium console "
                f"(where its primaries / forwarders are configured) and pull it "
                f"in with sync-from-server, or use the agent-managed "
                f"'technitium' driver, which supports secondary / stub / "
                f"forward zones."
            )

        async with self._client(api_url, token, verify) as client:
            if op == "create":
                created = await self._call(
                    client,
                    "zones/create",
                    f"create zone {bare!r}",
                    {"zone": bare, "type": "Primary"},
                )
                # A created zone answers ``{"domain": …}``; ``_unwrap``
                # turns "Zone already exists" into an empty body (#1537),
                # i.e. the zone was already there and nothing changed.
                if created:
                    return True
                # #1784 — adopting is only safe for a zone SpatiumDDI could
                # have created itself: an EMPTY Primary. Anything else is the
                # operator's own data, and a later delete from SpatiumDDI
                # would remove it (#1775).
                await self._refuse_unsafe_adoption(client, creds, bare, own_records=adopt_existing)
                return False
            if op == "delete":
                try:
                    await self._call(
                        client, "zones/delete", f"delete zone {bare!r}", {"zone": bare}
                    )
                except CloudDNSError as exc:
                    # #1537 — Technitium answers "No such zone was found: x"
                    # for a zone that is already gone. Matched on the error
                    # envelope text only; invalid-token / 2fa / transport
                    # errors have different messages and still raise.
                    # "...: no such zone exists." is the same answer when
                    # the zone vanishes between Technitium's own lookup and
                    # its delete.
                    msg = str(exc).lower()
                    if "no such zone was found" in msg or "no such zone exists" in msg:
                        logger.info(
                            "technitium_api.zone_delete_noop_absent",
                            server=str(getattr(server, "id", "")),
                            zone=bare,
                        )
                        return False
                    raise
                return True
            # Unreachable while ``CloudDNSDriverBase.apply_zone_change``
            # validates op first — kept so this method is safe to call
            # directly, and asserted by
            # test_unsupported_zone_op_is_refused_before_any_request.
            raise CloudDNSError(f"Technitium: unsupported zone op {op!r}")

    # ── Zone apex: SOA, apex NS and serial (#1774, #1779) ───────────────

    async def apply_zone_apex(
        self,
        server: Any,
        zone_name: str,
        apex: dict[str, Any] | None,
        serial: int | None = None,
    ) -> int | None:
        """Bring a Primary zone's SOA and apex NS set in line with ``apex``,
        and return the SOA serial the server serves afterwards.

        Technitium owns the serial: a zone starts at 1 and every write bumps
        it, so two servers of one zone never serve the same number, and a
        re-created zone restarts at 1, below what an external secondary holds.
        A SOA update that carries a serial HIGHER than the stored one is
        adopted as given; a lower or equal one is stored as ``stored + 1``
        (``ApexZone.GetNewSerial``, 15.4.0). So when ``serial`` (the zone's
        ``last_serial``) is ahead of the server's, the SOA is written with it,
        and otherwise the server's own is kept: the write never lowers it.

        The SOA is written only when it differs (fields or a serial behind
        ``serial``), because each update bumps the serial. NS targets are added
        before the old ones are removed, so the zone is never left without a
        name server when a call fails halfway. The NS changes come BEFORE the
        SOA write: each of them moves the server's serial on by one, so a SOA
        written first would be overtaken and the server would end above
        ``serial`` (two above on a new zone, #1774).

        The return is READ BACK from the server after the writes: ``None`` when
        it could not be read. Never the serial that was asked for.
        """
        creds = self._load_credentials(server)
        api_url, token, verify = self._creds(creds)
        bare = normalize_fqdn(zone_name).rstrip(".")
        apex = apex or {}
        async with self._client(api_url, token, verify) as client:

            async def read() -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
                body = self._as_dict(
                    await self._call(
                        client,
                        "zones/records/get",
                        f"apex read for {bare!r}",
                        {"domain": bare, "zone": bare},
                    )
                )
                self._assert_zone_resolved(body, bare)
                at_apex = [
                    r
                    for r in body.get("records") or []
                    if isinstance(r, dict) and str(r.get("name") or "").lower() == bare.lower()
                ]
                soa = next((r for r in at_apex if r.get("type") == "SOA"), None)
                return soa, at_apex

            soa, at_apex = await read()
            if soa is None:
                raise CloudDNSError(f"Technitium: zone {bare!r} has no SOA to update.")
            current = self._as_dict(soa.get("rData"))
            current_serial = int_or(current.get("serial"), 0)

            desired_soa = apex.get("soa") or {}
            ttl = apex.get("ttl")
            fields: dict[str, Any] = {
                key: str(current.get(key) or "").rstrip(".").lower()
                for key in ("primaryNameServer", "responsiblePerson")
            }
            fields.update({f: current.get(f) for f in SOA_TIMERS})
            differs = any(fields.get(k) != v for k, v in desired_soa.items())
            if ttl is not None and soa.get("ttl") != ttl:
                differs = True
            behind = serial is not None and int(serial) > current_serial
            wrote = differs or behind
            live_ns = {
                str(self._as_dict(r.get("rData")).get("nameServer") or "").rstrip(".").lower(): r
                for r in at_apex
                if r.get("type") == "NS"
            }
            desired_ns = list(apex.get("ns") or [])
            ns_ttl = apex.get("ns_ttl")
            wrote = wrote or bool(desired_ns and set(desired_ns) != set(live_ns))
            if ns_ttl is not None:
                wrote = wrote or any(
                    live_ns[t].get("ttl") != ns_ttl for t in desired_ns if t in live_ns
                )
            if desired_ns:
                for target in desired_ns:
                    if target in live_ns:
                        if ns_ttl is not None and live_ns[target].get("ttl") != ns_ttl:
                            # In place: a delete and add would leave the zone
                            # without that name server for a moment.
                            await self._call(
                                client,
                                "zones/records/update",
                                f"apex NS retime for {bare!r}",
                                {
                                    "zone": bare,
                                    "domain": bare,
                                    "type": "NS",
                                    "nameServer": target,
                                    "ttl": ns_ttl,
                                },
                            )
                        continue
                    await self._call(
                        client,
                        "zones/records/add",
                        f"apex NS add for {bare!r}",
                        {
                            "zone": bare,
                            "domain": bare,
                            "type": "NS",
                            "ttl": (
                                ns_ttl if ns_ttl is not None else (ttl if ttl is not None else 3600)
                            ),
                            "nameServer": target,
                        },
                    )
                for target in live_ns:
                    if target in desired_ns:
                        continue
                    await self._call(
                        client,
                        "zones/records/delete",
                        f"apex NS delete for {bare!r}",
                        {"zone": bare, "domain": bare, "type": "NS", "nameServer": target},
                    )
            if differs or behind:
                params: dict[str, Any] = {
                    "zone": bare,
                    "domain": bare,
                    "type": "SOA",
                    "serial": (
                        max(current_serial, int(serial)) if serial is not None else current_serial
                    ),
                    "ttl": ttl if ttl is not None else soa.get("ttl"),
                    "primaryNameServer": fields["primaryNameServer"],
                    "responsiblePerson": fields["responsiblePerson"],
                    **{f: current.get(f) for f in SOA_TIMERS},
                }
                params.update(desired_soa)
                await self._call(client, "zones/records/update", f"SOA update for {bare!r}", params)

            if not wrote:
                # Nothing was written, so the serial just read is the one served.
                return current_serial or None
            try:
                soa, _ = await read()
            except CloudDNSError:
                return None
            if soa is None:
                return None
            return int_or(self._as_dict(soa.get("rData")).get("serial"), 0) or None

    async def reconcile_zone_serial(
        self, server: Any, zone_name: str, serial: int | None
    ) -> int | None:
        """After record writes (#1779): raise the zone's serial to ``serial``
        when the server is behind it, and return the serial it serves.

        The record path's hook (``record_ops._report_served_serials``). Every
        record write moves Technitium's own serial, and ours moves to a new
        day's ``YYYYMMDD00``, so without this a zone written to on a later day
        stays below ours. Leaves the SOA fields and the apex NS set alone.
        """
        return await self.apply_zone_apex(server, zone_name, None, serial=serial)

    async def _refuse_unsafe_adoption(
        self,
        client: httpx.AsyncClient,
        creds: dict[str, Any],
        bare: str,
        own_records: bool = False,
    ) -> None:
        """Raise unless the existing zone ``bare`` is an empty Primary zone.

        ``own_records`` (a same-provider zone move, #3805) skips the record
        count: the zone is the copy SpatiumDDI itself wrote through another
        server of this Technitium. The visibility and Primary checks stay.

        "Empty" means no record besides the apex SOA and NS that Technitium
        puts in every new Primary zone (a sub-apex NS is a delegation).
        Raises :class:`CloudDNSConflictError` (mapped to 409 by the zone
        push), whose message names the reason.
        """
        existing = next(
            (z for z in await self._walk_zones(creds) if self._zone_name(z).rstrip(".") == bare),
            None,
        )
        if existing is None:
            # Created between our two calls, or hidden from this token:
            # nothing to inspect, and nothing proves it is safe.
            raise CloudDNSConflictError(
                f"{EXPERIMENTAL_NOTE}: zone {bare!r} already exists on the server "
                f"but is not visible to this token, so it cannot be adopted."
            )
        ztype = str(existing.get("type") or "Primary")
        if ztype not in _MANAGEABLE_ZONE_TYPES:
            raise CloudDNSConflictError(
                f"{EXPERIMENTAL_NOTE}: {bare!r} already exists on the server as a "
                f"{ztype} zone. Only an empty Primary zone is adopted; delete it "
                f"in the Technitium console first, or leave it unmanaged."
            )
        if own_records:
            return
        body = self._as_dict(
            await self._call(
                client,
                "zones/records/get",
                f"record list for {bare!r}",
                {"domain": bare, "zone": bare, "listZone": "true"},
            )
        )

        # Only the APEX SOA / NS are Technitium's own: an NS below the apex
        # is a delegation the operator made, and deleting the zone later
        # would delete it too.
        def _technitium_default(r: dict[str, Any]) -> bool:
            rtype = str(r.get("type") or "").upper()
            at_apex = str(r.get("name") or bare).rstrip(".").lower() in (bare.lower(), "@", "")
            return rtype in ("SOA", "NS") and at_apex

        foreign = [
            str(r.get("type") or "").upper()
            for r in body.get("records") or []
            if isinstance(r, dict) and not _technitium_default(r)
        ]
        if foreign:
            raise CloudDNSConflictError(
                f"{EXPERIMENTAL_NOTE}: Primary zone {bare!r} already exists on the "
                f"server and holds {len(foreign)} record(s) SpatiumDDI did not "
                f"create. Only an empty zone is adopted, because deleting the zone "
                f"from SpatiumDDI later would delete them too. Remove them in the "
                f"Technitium console first"
            )

    # ── Probe ───────────────────────────────────────────────────────────

    async def probe(self, server: Any) -> CloudDNSProbe:
        """Auth + liveness check behind ``POST …/servers/{id}/test-connection``.

        Uses ``/api/dnsClient/healthCheck``, which Technitium documents as
        the automated-health-check call: it confirms the process is up *and*
        that it resolves, and its docs state it generates no query-log
        entries — so a 60-second UI poll cannot bury an operator's real
        query log. The zone count comes from a second call so the message
        says something useful about what the token can see.
        That second call is also what proves the token when the request
        reaches Technitium from loopback, which 15.5+ answers without
        authentication on the health check (#2238).
        """
        try:
            creds = self._load_credentials(server)
            api_url, token, verify = self._creds(creds)
        except CloudDNSError as exc:
            return CloudDNSProbe(ok=False, message=str(exc))

        try:
            async with self._client(api_url, token, verify) as client:
                await self._call(client, "dnsClient/healthCheck", "health check")
        except TechnitiumTokenRejected as exc:
            legacy = await self._legacy_version(api_url, token, verify)
            if legacy is not None:
                return CloudDNSProbe(
                    ok=False,
                    message=(
                        f"This Technitium server is version {legacy}, which predates "
                        f"Bearer-token auth. Upgrade it to 15.0 or later — the token "
                        f"is not the problem. {_MIN_VERSION_HINT}"
                    ),
                )
            return CloudDNSProbe(ok=False, message=str(exc))
        except CloudDNSError as exc:
            return CloudDNSProbe(ok=False, message=str(exc))
        except Exception as exc:  # noqa: BLE001 — surface any transport error cleanly
            return CloudDNSProbe(ok=False, message=f"Technitium API error: {exc}")

        # A failure counting zones is worth reporting but must not turn a
        # working connection into a red X — a token scoped to Zones:View on
        # a subset legitimately sees fewer.
        #
        # Except ``invalid-token``: from 15.5 the health check answers ``ok``
        # WITHOUT any session when the request arrives from loopback (#2238;
        # ``DnsWebService.WebServiceApiMiddleware``, there for Docker's own
        # healthcheck). Behind a reverse proxy on the Technitium host every
        # request arrives from loopback, so the health check no longer proves
        # the token — this listing is the first call that does.
        try:
            zones = await self.pull_zones_from_server(server)
        except TechnitiumTokenRejected as exc:
            return CloudDNSProbe(ok=False, message=str(exc))
        except (CloudDNSError, httpx.HTTPError) as exc:
            return CloudDNSProbe(
                ok=True,
                message=f"Authenticated, but listing zones failed: {exc}",
            )
        message = f"Authenticated; {len(zones)} zone(s) visible to this token."
        if not zones:
            message += (
                " Zero zones is usually a permissions problem, not an empty server: "
                "Technitium shows a user only the zones whose ACL names it, and a "
                "zone that existed before the user did grants only Administrators "
                "and DNS Administrators. Add the token's user to the DNS "
                "Administrators group."
            )
        return CloudDNSProbe(ok=True, message=message, zone_count=len(zones))

    async def _legacy_version(self, api_url: str, token: str, verify: bool) -> str | None:
        """Version of a pre-15.0 server that rejected the Bearer header.

        Those servers still take the session token as a ``token`` *form*
        parameter (APIDOCS.md: kept "for backward compatibility"). Sent as a
        POST body, never a query string, because URLs get logged. Returns the
        reported version only when it is below 15, else None.
        """
        try:
            async with self._client(api_url, token, verify) as client:
                resp = await client.post("/api/user/session/get", data={"token": token})
            body = resp.json()
        except Exception:  # noqa: BLE001 — a diagnostic; the caller has the real error
            return None
        if not isinstance(body, dict) or body.get("status") != "ok":
            return None
        raw = str(((body.get("info") or body.get("response") or {}).get("version")) or "")
        try:
            major = int(raw.split(".")[0])
        except ValueError:
            return None
        return raw if major < 15 else None

    # ── Topology pull shape ─────────────────────────────────────────────

    async def pull_zones_from_server(self, server: Any) -> list[dict[str, Any]]:
        """List zones, preserving Technitium's own zone type.

        The base class hardcodes ``"Primary"`` because a cloud provider
        hosts nothing else. Technitium serves Secondary / Stub / Forwarder
        zones too, and calling one of those Primary would let the
        sync-from-server path adopt someone else's zone as authoritative.
        """
        creds = self._load_credentials(server)
        out: list[dict[str, Any]] = []
        for z in await self._walk_zones(creds):
            name = self._zone_name(z)
            ztype = str(z.get("type") or "Primary")
            out.append(
                {
                    "name": name,
                    "zone_type": ztype,
                    "is_reverse_lookup": name.endswith((".in-addr.arpa.", ".ip6.arpa.")),
                    "dnssec_enabled": self._zone_signed(z),
                    "zone_id": str(z.get("name") or ""),
                    "record_count": None,
                    # Surfaced so the sync-from-server UI can explain why a
                    # Secondary is listed but not adoptable.
                    "manageable": ztype in _MANAGEABLE_ZONE_TYPES,
                }
            )
        return out

    # ── Capabilities ────────────────────────────────────────────────────

    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "technitium_api",
            "agentless": True,
            # #1784 — supported for 1.0: ONE server per group, zones
            # SpatiumDDI creates (empty Primary adoption only), no pools, no
            # group / zone options. The API enforces it with 422s.
            "experimental": True,
            "manages_zones": True,
            "topology_pull": True,
            "views": False,
            "rpz": False,
            # Technitium signs online and the agent-managed driver drives it,
            # but this driver does not yet — and half-advertising it would
            # put a Sign button on a zone nothing would ever sign. The REST
            # gate agrees: ``technitium_api`` is absent from
            # ``_DRIVER_GATED_OPERATIONS["dnssec_sign"]``.
            "dnssec_online": False,
            "dnssec_inline_signing": False,
            "incremental_updates": "rest_api",
            "zone_types": sorted(_MANAGEABLE_ZONE_TYPES),
            "record_types": sorted(MODELLED_RECORD_TYPES),
            "alias_records": False,
            "lua_records": False,
            "catalog_zones": False,
            "notes": (
                "Agentless driver for a Technitium DNS Server the operator "
                "already runs. Zones + records are managed from the control "
                "plane over Technitium's HTTP API with a bearer token; there "
                "is no agent to deploy. DNSSEC, forwarders and the native "
                "blocklists remain on the agent-managed 'technitium' driver. "
                "EXPERIMENTAL in 1.0: one server per group, zones SpatiumDDI "
                "creates, no DNS pools, no group options, no zone ACLs."
            ),
        }


__all__ = ["TechnitiumAPIDriver"]
