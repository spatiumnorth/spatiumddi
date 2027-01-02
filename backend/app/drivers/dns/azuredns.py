"""Azure DNS driver (issue #37, Part B — agentless cloud provider).

Drives Azure DNS public zones through the ``azure-mgmt-dns`` management
SDK, authenticating with a service-principal client secret. Like the
other cloud drivers (Cloudflare / Route 53 / Google Cloud DNS) it
subclasses :class:`CloudDNSDriverBase` and implements only the five
provider hooks — everything DNSDriver-shaped (no-op renders, credential
decrypt, the import / drift / probe wrappers) lives in the base.

Credential dict shape (decrypted from ``DNSServer.credentials_encrypted``)::

    {"tenant_id": ..., "client_id": ..., "client_secret": ...,
     "subscription_id": ..., "resource_group": ...}

The Azure resource model splits a zone's records into *record sets*, one
per ``(relative_name, record_type)`` pair, each carrying a typed list of
records (``a_records``, ``mx_records``, …). We expand each record set into
one neutral :class:`RecordData` per contained record so the import + drift
machinery sees a flat record list like every other driver.

A TXT record is a list of strings of at most 255 bytes each, sent without
quotation marks (#7076).

The ``azure.*`` SDKs are lazy-imported inside :meth:`_client` so importing
this module never fails when the optional dependency is absent, and tests
can monkeypatch the client factory. Blocking SDK calls run in
``asyncio.to_thread`` per the async-throughout non-negotiable.
"""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from typing import Any
from urllib.parse import quote

import structlog

from app.drivers.dns._caa import caa_text, caa_value_octets, parse_caa
from app.drivers.dns._cloud_base import (
    CloudDNSDriverBase,
    CloudDNSError,
    CloudDNSZone,
    joined_form,
    normalize_fqdn,
    record_key,
)
from app.drivers.dns._txt import quote_strings, txt_strings, txt_value
from app.drivers.dns.base import RecordChange, RecordData

# Azure record-set ``type`` is the full ARM resource type. Map the suffix
# back to the neutral record-type label we expose everywhere else. SOA is
# intentionally absent — Azure manages the apex SOA itself and we skip it.
_AZURE_TYPE_TO_RECORD_TYPE = {
    "Microsoft.Network/dnszones/A": "A",
    "Microsoft.Network/dnszones/AAAA": "AAAA",
    "Microsoft.Network/dnszones/CNAME": "CNAME",
    "Microsoft.Network/dnszones/MX": "MX",
    "Microsoft.Network/dnszones/TXT": "TXT",
    "Microsoft.Network/dnszones/NS": "NS",
    "Microsoft.Network/dnszones/SRV": "SRV",
    "Microsoft.Network/dnszones/PTR": "PTR",
    "Microsoft.Network/dnszones/CAA": "CAA",
}

# Neutral record type → the typed record-list attribute on an Azure record
# set (``a_records`` / ``mx_records`` / …). Used by the read-merge path to
# pull the live RRset's per-record entries off whatever the SDK returned.
# ``CNAME`` is intentionally absent — it is a single-valued ``cname_record``,
# never a list, so it always uses the replace path.
_RECORD_TYPE_TO_AZURE_ATTR = {
    "A": "a_records",
    "AAAA": "aaaa_records",
    "MX": "mx_records",
    "TXT": "txt_records",
    "NS": "ns_records",
    "SRV": "srv_records",
    "PTR": "ptr_records",
    "CAA": "caa_records",
}


logger = structlog.get_logger(__name__)


def _http_status(exc: Exception) -> int | None:
    """HTTP status carried by an Azure SDK ``HttpResponseError``, else None."""
    status = getattr(exc, "status_code", None)
    return status if isinstance(status, int) else None


def _zone_label(zone_name: str) -> str:
    """Azure zone resource names carry no trailing dot — strip it."""
    return normalize_fqdn(zone_name).rstrip(".")


def _alias_target(record_set: Any) -> str | None:
    """The Azure resource an alias record set points at, else None.

    Azure sends ``targetResource: {}`` on ordinary sets, so only an id counts.
    """
    target = getattr(getattr(record_set, "target_resource", None), "id", None)
    return target if isinstance(target, str) and target else None


def _alias_refusal(zone_label: str, relative: str, rtype: str) -> CloudDNSError:
    fqdn = zone_label if relative == "@" else f"{relative}.{zone_label}"
    return CloudDNSError(
        f"{fqdn} {rtype} is an alias of an Azure resource, which SpatiumDDI does not "
        "replace, so this record was not published. Change it in the Azure portal."
    )


_TXT_NOT_TEXT = (
    "Azure DNS: a TXT value must be text. One of its strings holds bytes that are not UTF-8, "
    "which Azure DNS cannot store."
)


def _txt_list(value: str) -> list[str]:
    """A stored TXT value as the list of strings Azure takes."""
    try:
        return [s.decode("utf-8") for s in txt_strings(value)]
    except UnicodeDecodeError as exc:
        raise CloudDNSError(_TXT_NOT_TEXT) from exc


def _entry_record(rtype: str, entry: dict[str, Any]) -> RecordData:
    """One record-list entry (``_build_record_entry``'s shape) as a record."""
    if rtype == "TXT":
        value = quote_strings([s.encode("utf-8") for s in entry.get("value", [])])
    elif rtype == "CAA":
        # A value written with its literal quotes before #2943 is the same record
        # as the bare one, so an upgrade can still delete or correct it.
        value = caa_text(
            int(entry.get("flags") or 0),
            str(entry.get("tag") or ""),
            caa_value_octets(str(entry.get("value") or "")),
        )
    else:
        field = {
            "A": "ipv4_address",
            "AAAA": "ipv6_address",
            "MX": "exchange",
            "NS": "nsdname",
            "PTR": "ptrdname",
            "SRV": "target",
        }[rtype]
        value = entry[field]
    return RecordData(
        name="@",
        record_type=rtype,
        value=value,
        ttl=None,
        priority=entry.get("priority", entry.get("preference")),
        weight=entry.get("weight"),
        port=entry.get("port"),
    )


def _distinct(members: Sequence[RecordData]) -> list[RecordData]:
    """``members`` with one spelling of each value: a set holds a value once."""
    out: dict[tuple[Any, ...], RecordData] = {}
    for member in members:
        out.setdefault(record_key(member, ""), member)
    return list(out.values())


def _relative_name(name: str) -> str:
    """Azure uses ``"@"`` for the apex, same as us — pass through."""
    n = (name or "").strip()
    return n or "@"


class AzureDNSDriver(CloudDNSDriverBase):
    """Agentless Azure DNS driver via the ``azure-mgmt-dns`` SDK."""

    name = "azure_dns"
    honours_adopt_existing = True
    joined_txt_on_read = True

    def legacy_txt_strings(self, value: str) -> list[list[bytes]]:
        # The value went as one string, quotation marks and all.
        return [[value.strip().encode("utf-8")]]

    @staticmethod
    def record_value_refusal(record_type: str, value: str) -> str | None:
        """Why Azure DNS cannot hold this record value, or None (#7076)."""
        if record_type.upper() != "TXT":
            return None
        try:
            _txt_list(value)
        except CloudDNSError as exc:
            return str(exc)
        return None

    def _account_identity(self, creds: dict[str, Any]) -> str | None:
        sub_id = str(creds.get("subscription_id") or "").strip().lower()
        rg = str(creds.get("resource_group") or "").strip().lower()
        return f"{sub_id}/{rg}" if sub_id and rg else None

    credential_fields = (
        "tenant_id",
        "client_id",
        "client_secret",
        "subscription_id",
        "resource_group",
    )

    # ── SDK client factory (lazy import; patched in tests) ───────────────
    def _validate_credentials(self, creds: dict[str, Any]) -> None:
        """Require every credential field, naming the missing ones (#1534).

        Previously the fields were indexed directly, so a missing field
        surfaced as a raw ``KeyError('tenant_id')``, and an empty
        ``resource_group`` passed the zone-listing probe while every
        record path failed on the empty group. ``resource_group`` is
        required: every Azure DNS call is scoped by it.
        """
        missing = [
            field for field in self.credential_fields if not str(creds.get(field) or "").strip()
        ]
        if missing:
            raise CloudDNSError(
                "azure_dns credentials are missing required field(s): "
                + ", ".join(missing)
                + ". All of tenant_id, client_id, client_secret, "
                "subscription_id and resource_group are required."
            )

    def _resource_group(self, creds: dict[str, Any]) -> str:
        """Return the configured resource group, or raise (#1534)."""
        rg = str(creds.get("resource_group") or "").strip()
        if not rg:
            raise CloudDNSError(
                "azure_dns credentials require a non-empty 'resource_group': "
                "every zone and record call is scoped by it."
            )
        return rg

    def _client(self, creds: dict[str, Any]) -> Any:
        """Build a ``DnsManagementClient`` from a service-principal secret.

        Lazy-imports the Azure SDKs so this module imports cleanly without
        ``azure-identity`` / ``azure-mgmt-dns`` installed. Raises
        :class:`CloudDNSError` on a missing dependency so the operator gets
        an actionable message rather than a bare ``ImportError``.
        """
        # #1534 — validate before indexing so a missing field is a named
        # CloudDNSError, never a raw KeyError.
        self._validate_credentials(creds)
        try:
            from azure.identity import ClientSecretCredential
            from azure.mgmt.dns import DnsManagementClient
        except ImportError as exc:  # pragma: no cover — env-dependent
            raise CloudDNSError(
                "azure_dns driver requires the 'azure-identity' and "
                "'azure-mgmt-dns' packages to be installed."
            ) from exc

        credential = ClientSecretCredential(
            tenant_id=creds["tenant_id"],
            client_id=creds["client_id"],
            client_secret=creds["client_secret"],
        )
        return DnsManagementClient(credential, creds["subscription_id"])

    def _wrap_errors(self, exc: Exception) -> CloudDNSError:
        """Translate an Azure SDK error into a clean :class:`CloudDNSError`.

        Lazy-imports the SDK exception types so we recognise auth / HTTP
        failures even though the import lives inside a method. Any other
        exception is re-wrapped verbatim by the caller.
        """
        try:
            from azure.core.exceptions import (
                ClientAuthenticationError,
                HttpResponseError,
            )
        except ImportError:  # pragma: no cover — env-dependent
            return CloudDNSError(f"azure_dns API error: {exc}")
        if isinstance(exc, ClientAuthenticationError):
            return CloudDNSError(f"azure_dns authentication failed: {exc}")
        if isinstance(exc, HttpResponseError):
            return CloudDNSError(f"azure_dns API error: {exc}")
        return CloudDNSError(f"azure_dns error: {exc}")

    # ── Zone listing ─────────────────────────────────────────────────────
    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        client = self._client(creds)
        rg = self._resource_group(creds)

        def _list() -> list[Any]:
            # #1534 — always scoped by resource group, the same scope the
            # record paths use, so probe() (which lists zones) can no
            # longer pass for a server whose record ops would all fail.
            return list(client.zones.list_by_resource_group(rg))

        try:
            zones = await asyncio.to_thread(_list)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc

        out: list[CloudDNSZone] = []
        for z in zones:
            name = normalize_fqdn(z.name)
            out.append(
                CloudDNSZone(
                    name=name,
                    zone_id=z.name,
                    is_reverse=name.rstrip(".").endswith("arpa"),
                    record_count=getattr(z, "number_of_record_sets", None),
                )
            )
        return out

    # ── Record listing ───────────────────────────────────────────────────
    async def zone_signed(self, server: Any, zone: dict[str, Any]) -> bool | None:
        # ``azure-mgmt-dns`` has no DNSSEC operation, so read the zone's
        # configuration as a generic resource. The Reader role covers it.
        creds = self._load_credentials(server)
        client = self._resource_client(creds)
        resource_id = (
            f"/subscriptions/{quote(str(creds['subscription_id']), safe='')}"
            f"/resourceGroups/{quote(self._resource_group(creds), safe='')}"
            f"/providers/Microsoft.Network/dnsZones/{quote(str(zone['zone_id']), safe='')}"
            "/dnssecConfigs/default"
        )

        def _get() -> bool:
            from azure.core.exceptions import ResourceNotFoundError  # noqa: PLC0415

            try:
                client.resources.get_by_id(resource_id, api_version="2023-07-01-preview")
            except ResourceNotFoundError:
                return False
            return True

        return await asyncio.to_thread(_get)

    def _resource_client(self, creds: dict[str, Any]) -> Any:
        """A ``ResourceManagementClient``, for what ``_client`` cannot read."""
        self._validate_credentials(creds)
        from azure.identity import ClientSecretCredential  # noqa: PLC0415
        from azure.mgmt.resource.resources import ResourceManagementClient  # noqa: PLC0415

        credential = ClientSecretCredential(
            tenant_id=creds["tenant_id"],
            client_id=creds["client_id"],
            client_secret=creds["client_secret"],
        )
        return ResourceManagementClient(credential, creds["subscription_id"])

    async def pull_zone_for_import(
        self, server: Any, zone_name: str
    ) -> tuple[list[RecordData], list[tuple[str, str]]]:
        """An alias set has a target and no records, and a type that is not
        mapped is not read: both are named, not dropped (#7577)."""
        creds = self._load_credentials(server)
        client = self._client(creds)
        rg = self._resource_group(creds)

        def _list() -> list[Any]:
            return list(client.record_sets.list_by_dns_zone(rg, _zone_label(zone_name)))

        try:
            record_sets = await asyncio.to_thread(_list)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc
        records: list[RecordData] = []
        left_out: list[tuple[str, str]] = []
        for rs in record_sets:
            kind = str(getattr(rs, "type", "") or "").rsplit("/", 1)[-1].upper()
            expanded = self._expand_record_set(rs)
            records.extend(expanded)
            unread = getattr(rs, "type", "") not in _AZURE_TYPE_TO_RECORD_TYPE
            if not expanded and kind != "SOA" and (unread or _alias_target(rs)):
                left_out.append((_relative_name(getattr(rs, "name", "@")), kind))
        return records, left_out

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        client = self._client(creds)
        rg = self._resource_group(creds)
        zone_label = _zone_label(zone_name)

        def _list() -> list[Any]:
            return list(client.record_sets.list_by_dns_zone(rg, zone_label))

        try:
            record_sets = await asyncio.to_thread(_list)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc

        records: list[RecordData] = []
        for rs in record_sets:
            records.extend(self._expand_record_set(rs))
        return records

    def _expand_record_set(self, rs: Any) -> list[RecordData]:
        """Expand one Azure record set into per-record neutral rows.

        Skips SOA (apex, Azure-managed) and any record-set ``type`` we
        don't map. ``name`` is already relative to the apex (``"@"``).
        """
        rtype = _AZURE_TYPE_TO_RECORD_TYPE.get(getattr(rs, "type", "") or "")
        if rtype is None:
            return []  # SOA or an unmapped type — drop silently

        name = _relative_name(getattr(rs, "name", "@"))
        ttl = getattr(rs, "ttl", None)
        out: list[RecordData] = []

        def add(value: str) -> None:
            out.append(RecordData(name=name, record_type=rtype, value=value, ttl=ttl))

        if rtype == "A":
            for r in getattr(rs, "a_records", None) or []:
                add(r.ipv4_address)
        elif rtype == "AAAA":
            for r in getattr(rs, "aaaa_records", None) or []:
                add(r.ipv6_address)
        elif rtype == "CNAME":
            cname = getattr(rs, "cname_record", None)
            if cname is not None:
                add(cname.cname)
        elif rtype == "MX":
            for r in getattr(rs, "mx_records", None) or []:
                # Split form (#1526): bare exchange in value, preference in
                # its own column — NOT the composed "10 mail.example.com".
                out.append(
                    RecordData(
                        name=name,
                        record_type=rtype,
                        value=r.exchange,
                        ttl=ttl,
                        priority=int(r.preference),
                    )
                )
        elif rtype == "TXT":
            for r in getattr(rs, "txt_records", None) or []:
                add(txt_value([s.encode("utf-8") for s in r.value]))
        elif rtype == "NS":
            for r in getattr(rs, "ns_records", None) or []:
                add(r.nsdname)
        elif rtype == "SRV":
            for r in getattr(rs, "srv_records", None) or []:
                out.append(
                    RecordData(
                        name=name,
                        record_type=rtype,
                        value=r.target,
                        ttl=ttl,
                        priority=int(r.priority),
                        weight=int(r.weight),
                        port=int(r.port),
                    )
                )
        elif rtype == "PTR":
            for r in getattr(rs, "ptr_records", None) or []:
                add(r.ptrdname)
        elif rtype == "CAA":
            for r in getattr(rs, "caa_records", None) or []:
                add(f"{r.flags} {r.tag} {r.value}")
        return out

    # ── Record write ─────────────────────────────────────────────────────
    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        client = self._client(creds)
        rg = self._resource_group(creds)
        zone_label = _zone_label(change.zone_name)
        relative = _relative_name(change.record.name)
        rtype = change.record.record_type.upper()

        members = change.rrset.as_records(change.record) if change.rrset else []

        if change.op == "delete":
            await self._apply_delete(
                client, rg, zone_label, relative, rtype, change.record, members
            )
            return

        if change.op == "create":
            await self._apply_create(
                client, rg, zone_label, relative, rtype, change.record, members
            )
            return

        # update — replace the RRset. #783: with a resolved RRset the
        # replacement is the COMPLETE desired set, so editing one of two A
        # records at a name no longer retires the other. That used to be
        # described here as an inherent per-row→RRset limitation; it was
        # only inherent while the op carried a single value.
        #
        # Without a resolved set (a caller that opted out via
        # ``rrset_action``), or for a single-valued type with no typed list
        # to fill, the previous single-value replace is kept — right for the
        # common single-value RRset (CNAME, a host with one A/TXT).
        attr = _RECORD_TYPE_TO_AZURE_ATTR.get(rtype)
        if change.rrset is not None and change.rrset.members and attr is not None:
            if rtype == "TXT":
                held = await self._held_txt(client, rg, zone_label, relative)
                members = self._as_held(change.record, members, held, deleting=False)
            params = {
                "ttl": (
                    change.rrset.ttl
                    if change.rrset.ttl is not None
                    else (change.record.ttl if change.record.ttl is not None else 3600)
                ),
                attr: [self._build_record_entry(r) for r in _distinct(members)],
            }
        else:
            params = self._build_record_set_params(change.record)

        await self._put_unless_alias(client, rg, zone_label, relative, rtype, params)

    async def _held_txt(
        self, client: Any, rg: str, zone_label: str, relative: str
    ) -> list[list[bytes]]:
        """The strings of each TXT value Azure holds at ``relative``."""
        try:
            existing = await asyncio.to_thread(
                self._get_record_set, client, rg, zone_label, relative, "TXT"
            )
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc
        records = getattr(existing, "txt_records", None) or []
        return [[s.encode("utf-8") for s in r.value] for r in records]

    async def _put_unless_alias(
        self,
        client: Any,
        rg: str,
        zone_label: str,
        relative: str,
        rtype: str,
        params: dict[str, Any],
    ) -> None:
        """Write a whole record set, unless it is an alias (#7079)."""

        def _put() -> None:
            existing = self._get_record_set(client, rg, zone_label, relative, rtype)
            if _alias_target(existing):
                raise _alias_refusal(zone_label, relative, rtype)
            client.record_sets.create_or_update(rg, zone_label, relative, rtype, params)

        try:
            await asyncio.to_thread(_put)
        except CloudDNSError:
            raise
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc

    async def _apply_create(
        self,
        client: Any,
        rg: str,
        zone_label: str,
        relative: str,
        rtype: str,
        record: RecordData,
        members: Sequence[RecordData] = (),
    ) -> None:
        """Create one record value, read-merging into the live RRset.

        Cloud providers group every value under one RRset keyed by
        ``{name, type}`` (round-robin A, multiple MX/NS/TXT). SpatiumDDI
        emits one op per stored row, so we must read the provider's current
        RRset and write back the union — otherwise the first PUT would drop
        every sibling value already in the set.
        """
        # CNAME (and any non-listable type) is single-valued — there is no
        # set to merge into, so use the plain replace path.
        if rtype not in _RECORD_TYPE_TO_AZURE_ATTR:
            params = self._build_record_set_params(record)
            await self._put_unless_alias(client, rg, zone_label, relative, rtype, params)
            return

        new_entry = self._build_record_entry(record)

        def _merge_and_put() -> None:
            existing = self._get_record_set(client, rg, zone_label, relative, rtype)
            # An alias set has no entries, only a target: it would read as
            # empty and the write would replace it (#7079).
            if _alias_target(existing):
                raise _alias_refusal(zone_label, relative, rtype)
            entries = [] if existing is None else self._existing_entries(existing, rtype)
            # A TXT an older release wrote wrong for this value gives way.
            legacy = self._legacy_entry_keys(record, members)
            entries = [e for e in entries if self._entry_key(rtype, e) not in legacy]
            # Dedupe: if this value is already in the set, it's a no-op.
            new_key = self._entry_key(rtype, new_entry)
            if rtype == "CAA":
                # Replace rather than keep: a CAA entry a release before
                # #2943 wrote with its literal quotes keys as this one, and
                # keeping it would go on serving the quotes.
                entries = [e for e in entries if self._entry_key(rtype, e) != new_key]
                entries = entries + [new_entry]
            elif new_key not in {self._entry_key(rtype, e) for e in entries}:
                entries = entries + [new_entry]
            # TTL: prefer the change's ttl, fall back to the existing set's,
            # then the driver default.
            ttl = record.ttl
            if ttl is None and existing is not None:
                ttl = getattr(existing, "ttl", None)
            if ttl is None:
                ttl = 3600
            params = {"ttl": ttl, _RECORD_TYPE_TO_AZURE_ATTR[rtype]: entries}
            client.record_sets.create_or_update(rg, zone_label, relative, rtype, params)

        try:
            await asyncio.to_thread(_merge_and_put)
        except CloudDNSError:
            raise
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc

    async def _apply_delete(
        self,
        client: Any,
        rg: str,
        zone_label: str,
        relative: str,
        rtype: str,
        record: RecordData,
        members: Sequence[RecordData] = (),
    ) -> None:
        """Delete one record value, reducing the live RRset.

        Reads the current RRset, removes THIS value, and writes the reduced
        set. If the value was the last one (or the set is gone) the whole
        RRset is deleted. A missing value/RRset is an idempotent no-op.
        """

        def _read_and_reduce() -> None:
            existing = self._get_record_set(client, rg, zone_label, relative, rtype)
            if existing is None:
                # RRset already absent — idempotent no-op.
                return
            if _alias_target(existing):
                # Nothing of ours is in an alias set, and it is not ours to
                # delete (a CNAME row whose add was refused).
                return

            # CNAME / unlistable types: deleting the value deletes the set.
            if rtype not in _RECORD_TYPE_TO_AZURE_ATTR:
                client.record_sets.delete(rg, zone_label, relative, rtype)
                return

            target_key = self._entry_key(rtype, self._build_record_entry(record))
            entries = self._existing_entries(existing, rtype)
            doomed = self._legacy_entry_keys(record, members) | {target_key}
            # A value a record that stays also has is kept (#7328). Compared
            # string by string for TXT, unlike ``_entry_key``.
            spared = {record_key(m, "") for m in members}
            remaining = [
                e
                for e in entries
                if self._entry_key(rtype, e) not in doomed
                or record_key(_entry_record(rtype, e), "") in spared
            ]
            if len(remaining) == len(entries):
                # Value isn't present — idempotent no-op.
                return
            if rtype == "TXT":
                # A record that stays, stored joined by an older release, takes
                # the place of the other strings of its text (#7309).
                kept = {b"".join(txt_strings(_entry_record(rtype, e).value)) for e in remaining}
                text = b"".join(txt_strings(record.value))
                twin = next(
                    (
                        m
                        for m in members
                        if joined_form(txt_strings(m.value))
                        and b"".join(txt_strings(m.value)) == text
                    ),
                    None,
                )
                if twin is not None and text not in kept:
                    remaining.append(self._build_record_entry(twin))
            if not remaining:
                client.record_sets.delete(rg, zone_label, relative, rtype)
                return
            ttl = getattr(existing, "ttl", None)
            if ttl is None:
                ttl = 3600
            params = {"ttl": ttl, _RECORD_TYPE_TO_AZURE_ATTR[rtype]: remaining}
            client.record_sets.create_or_update(rg, zone_label, relative, rtype, params)

        try:
            await asyncio.to_thread(_read_and_reduce)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc

    def _get_record_set(
        self, client: Any, rg: str, zone_label: str, relative: str, rtype: str
    ) -> Any | None:
        """Read the live record set, or ``None`` when it doesn't exist.

        Azure raises ``ResourceNotFoundError`` (a ``HttpResponseError``
        subclass) for an absent set; we lazy-import both and treat either as
        "no existing set". Any other SDK error propagates to be wrapped.
        """
        not_found_types: tuple[type[Exception], ...] = ()
        http_error_type: type[Exception] | None = None
        try:
            from azure.core.exceptions import HttpResponseError, ResourceNotFoundError

            not_found_types = (ResourceNotFoundError,)
            http_error_type = HttpResponseError
        except ImportError:  # pragma: no cover — env-dependent
            pass
        try:
            return client.record_sets.get(rg, zone_label, relative, rtype)
        except Exception as exc:  # noqa: BLE001 — narrowed below
            if not_found_types and isinstance(exc, not_found_types):
                return None
            if (
                http_error_type is not None
                and isinstance(exc, http_error_type)
                and getattr(getattr(exc, "response", None), "status_code", None) == 404
            ):
                return None
            raise

    def _existing_entries(self, record_set: Any, rtype: str) -> list[dict[str, Any]]:
        """Normalise a live record set's typed records into entry dicts.

        Returns the same dict shape :meth:`_build_record_entry` produces so
        merge/dedupe/removal can compare with ``==`` / ``in``.
        """
        attr = _RECORD_TYPE_TO_AZURE_ATTR[rtype]
        records = getattr(record_set, attr, None) or []
        out: list[dict[str, Any]] = []
        for r in records:
            if rtype == "A":
                out.append({"ipv4_address": r.ipv4_address})
            elif rtype == "AAAA":
                out.append({"ipv6_address": r.ipv6_address})
            elif rtype == "MX":
                out.append({"preference": int(r.preference), "exchange": r.exchange})
            elif rtype == "TXT":
                out.append({"value": list(r.value)})
            elif rtype == "NS":
                out.append({"nsdname": r.nsdname})
            elif rtype == "SRV":
                out.append(
                    {
                        "priority": int(r.priority),
                        "weight": int(r.weight),
                        "port": int(r.port),
                        "target": r.target,
                    }
                )
            elif rtype == "PTR":
                out.append({"ptrdname": r.ptrdname})
            elif rtype == "CAA":
                out.append({"flags": int(r.flags), "tag": r.tag, "value": r.value})
        return out

    def _build_record_entry(self, record: RecordData) -> dict[str, Any]:
        """Build the single per-type record-entry dict for one neutral value.

        This is the element that lives inside the typed record list
        (``a_records[i]`` etc.); :meth:`_build_record_set_params` wraps it as
        a one-element list. Sharing this builder keeps the merge path's
        dedupe comparison identical to what a plain write would produce.
        """
        rtype = record.record_type.upper()
        params = self._build_record_set_params(record)
        attr = _RECORD_TYPE_TO_AZURE_ATTR.get(rtype)
        if attr is None:  # pragma: no cover — only listable types reach here
            raise CloudDNSError(f"azure_dns: {rtype!r} is not a multi-value record type")
        entry: dict[str, Any] = params[attr][0]
        return entry

    def _legacy_entry_keys(
        self, record: RecordData, members: Sequence[RecordData]
    ) -> set[tuple[Any, ...]]:
        """``_entry_key`` of ``record`` as an older release wrote it, unless
        that is another record at the name (``members``)."""
        if record.record_type.upper() != "TXT":
            return set()
        old = {("TXT", record.value.strip())}
        held = [record, *members]
        return old - {("TXT", "".join(_txt_list(m.value))) for m in held}

    def _entry_key(self, rtype: str, entry: dict[str, Any]) -> tuple[Any, ...]:
        """A hashable, comparison-stable identity for one record entry.

        Used for dedupe (create) and removal (delete) so the same value
        compares equal regardless of incidental representation: an address in
        any spelling, a host name or a CAA record's CA in any case, with or
        without its root dot (``record_key``, #7328). The TXT case
        joins the value chunks: Azure may store a long TXT string split into
        several 255-byte chunks (``["v=spf1 ", "-all"]``) while a freshly
        built entry has a single chunk (``["v=spf1 -all"]``) — both denote
        the same record and must dedupe / remove correctly.
        """
        if rtype == "TXT":
            return ("TXT", "".join(entry.get("value", [])))
        return record_key(_entry_record(rtype, entry), "")

    def _build_record_set_params(self, record: RecordData) -> dict[str, Any]:
        """Build the create_or_update body for one neutral record.

        Returns the loosely-typed dict form the SDK accepts (``ttl`` plus
        the type-specific record list). MX / SRV take their structured
        components from the record's own columns (#1526) — ``value`` is
        the bare target, never a composed string to split back apart.
        """
        rtype = record.record_type.upper()
        ttl = record.ttl if record.ttl is not None else 3600
        params: dict[str, Any] = {"ttl": ttl}
        value = (record.value or "").strip()

        if rtype == "A":
            params["a_records"] = [{"ipv4_address": value}]
        elif rtype == "AAAA":
            params["aaaa_records"] = [{"ipv6_address": value}]
        elif rtype == "CNAME":
            params["cname_record"] = {"cname": value}
        elif rtype == "MX":
            pref = record.priority if record.priority is not None else 10
            params["mx_records"] = [{"preference": pref, "exchange": value}]
        elif rtype == "TXT":
            # Not the stripped ``value``: blanks at either end are text.
            params["txt_records"] = [{"value": _txt_list(record.value)}]
        elif rtype == "NS":
            params["ns_records"] = [{"nsdname": value}]
        elif rtype == "SRV":
            params["srv_records"] = [
                {
                    "priority": record.priority if record.priority is not None else 0,
                    "weight": record.weight if record.weight is not None else 0,
                    "port": record.port if record.port is not None else 0,
                    "target": value,
                }
            ]
        elif rtype == "PTR":
            params["ptr_records"] = [{"ptrdname": value}]
        elif rtype == "CAA":
            # Azure takes the value itself, never its quoted presentation
            # form: a stored ``0 issue "ca.org"`` would otherwise be served
            # with the literal quotes (#2943).
            parsed = parse_caa(value)
            if parsed is None:
                flags, tag, caa_value = (value.split(None, 2) + ["", "", ""])[:3]
                params["caa_records"] = [
                    {"flags": int(flags), "tag": tag, "value": caa_value.strip()}
                ]
            else:
                params["caa_records"] = [
                    {
                        "flags": parsed[0],
                        "tag": parsed[1],
                        "value": parsed[2].decode("utf-8", errors="replace"),
                    }
                ]
        else:
            raise CloudDNSError(f"azure_dns: unsupported record type {rtype!r}")
        return params

    # ── Zone write ───────────────────────────────────────────────────────
    async def _live_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        """As ``_list_zone_records``, plus a placeholder for each record set it
        leaves out (an alias record, a type it does not map): the zone is not
        empty, and SpatiumDDI does not have what is in it."""
        client = self._client(creds)
        rg = self._resource_group(creds)

        def _list() -> list[Any]:
            return list(client.record_sets.list_by_dns_zone(rg, _zone_label(zone_name)))

        try:
            record_sets = await asyncio.to_thread(_list)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            raise self._wrap_errors(exc) from exc
        records: list[RecordData] = []
        for rs in record_sets:
            kind = str(getattr(rs, "type", "") or "").rsplit("/", 1)[-1].upper()
            records.extend(
                self._expand_record_set(rs)
                or [
                    RecordData(
                        name=_relative_name(getattr(rs, "name", "@")),
                        record_type=kind,
                        value="(not shown)",
                    )
                ]
            )
        return records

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
        client = self._client(creds)
        rg = self._resource_group(creds)
        zone_label = _zone_label(getattr(zone, "name", ""))

        if op == "create":

            # #1537 — ``If-None-Match: *`` makes the PUT create-only: an
            # existing zone of this name in this resource group answers
            # 412 Precondition Failed. Without it the PUT silently overwrote
            # the existing zone's tags / properties. Whether the zone found
            # may be taken over depends on what is in it (#7080).
            def _create() -> None:
                client.zones.create_or_update(
                    rg, zone_label, {"location": "global"}, if_none_match="*"
                )

            try:
                await asyncio.to_thread(_create)
            except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
                if _http_status(exc) == 412:
                    live = await self._live_records(server, creds, zone.name)
                    return self._take_existing_zone(server, zone.name, live, adopt_existing)
                raise self._wrap_errors(exc) from exc
            return True

        try:
            live = await self._live_records(server, creds, zone.name)
        except CloudDNSError as exc:
            # An absent zone: the delete below answers for it.
            if getattr(exc.__cause__, "status_code", None) != 404:
                raise
        else:
            self._refuse_unmanaged_delete(zone.name, live, managed_records)

        # delete — zone delete is a long-running operation; block on the
        # poller. Some SDK versions expose a synchronous ``delete`` instead.
        def _delete() -> None:
            if hasattr(client.zones, "begin_delete"):
                client.zones.begin_delete(rg, zone_label).result()
            else:
                client.zones.delete(rg, zone_label)

        try:
            await asyncio.to_thread(_delete)
        except Exception as exc:  # noqa: BLE001 — wrapped into CloudDNSError
            # #1537 — ResourceNotFound (HTTP 404) on delete means the zone
            # is already gone. Auth failures (401/403), throttling (429)
            # and 5xx are not this and still raise.
            if _http_status(exc) == 404:
                logger.info(
                    "azure_dns.apply_zone.delete_noop_absent",
                    server=str(getattr(server, "id", "")),
                    zone=zone_label,
                )
                return False
            raise self._wrap_errors(exc) from exc
        return True

    # ── Capabilities ─────────────────────────────────────────────────────
    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "azure_dns",
            "agentless": True,
            "manages_zones": True,
            "views": False,
            "rpz": False,
            "dnssec_online": False,
            # #29 — Azure DNS alias records target Azure resources and have no
            # apply path via the generic ALIAS type here; authoring deferred.
            "alias_records": False,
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
            "notes": "Azure DNS — online DNSSEC not supported via this driver.",
        }


__all__ = ["AzureDNSDriver"]
