"""Amazon Route 53 agentless cloud DNS driver (issue #37).

Route 53 is managed exactly like a local BIND9 / PowerDNS zone — same
Zones / Records / group surfaces — but the control plane drives the AWS
SDK (``boto3``) directly instead of an agent. See
``drivers/dns/_cloud_base.py`` for the agentless contract; this module
only implements the five provider hooks plus the ``name`` /
``credential_fields`` class attrs.

Credential dict shape (decrypted from ``DNSServer.credentials_encrypted``)::

    {"access_key_id": "AKIA...", "secret_access_key": "..."}

Route 53 is a global service — there is no region to configure. Each
hosted-zone API call is scoped by the opaque hosted-zone id (``Z...``),
which we resolve from the zone FQDN with ``list_hosted_zones_by_name``
when the caller only knows the name.

A couple of Route-53-specific wrinkles the hooks paper over:

* **MX / SRV structured fields are split in ``RecordData``.** Route 53's
  ``ResourceRecords[].Value`` for an MX record is the full
  ``"10 mail.example.com."`` string, so the driver composes it from
  ``priority`` / ``weight`` / ``port`` + the bare-target ``value`` on
  write and splits it back into those columns on read (#1526).
* **TXT** goes as quoted strings of at most 255 bytes, every byte outside
  printable ASCII as a three-digit OCTAL code, and is decoded on read (#7076).
* **ALIAS records** (``AliasTarget``) have no ``ResourceRecords`` and no
  TTL (Route 53 inherits the target's TTL). We surface them as a record
  whose ``value`` is the alias target DNS name and ``ttl`` is ``None``.
  They are read-only, as are routing-policy sets (weighted, latency,
  failover, geolocation, multivalue: the ones with a ``SetIdentifier``):
  no write here replaces or deletes one (#7079, #7082).
* **Escaped names.** Route 53 returns every character of a name outside
  ``a-z 0-9 - _ .`` as an octal escape (a wildcard is ``\\052``). Names are
  decoded where they come back (:func:`_fqdn`), so nothing else sees the
  escape (#7077).
"""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any

import structlog

from app.drivers.dns._cloud_base import (
    CloudDNSConflictError,
    CloudDNSDriverBase,
    CloudDNSError,
    CloudDNSZone,
    compose_structured_rdata,
    managed_value_index,
    normalize_fqdn,
    parse_txt_rdata,
    record_key,
    record_keys,
    split_structured_rdata,
)
from app.drivers.dns._txt import txt_value
from app.drivers.dns.base import RecordChange, RecordData

logger = structlog.get_logger(__name__)

_OCTAL_ESCAPE = re.compile(r"\\([0-7]{3})")


def _decode_name(name: str) -> str:
    """Undo Route 53's octal escapes in a record or zone name (#7077).

    Only printable ASCII is decoded. A dot or a backslash that is part of a
    label stays escaped: written bare it would read as something else.
    """

    def _char(match: re.Match[str]) -> str:
        code = int(match.group(1), 8)
        if 0x21 <= code <= 0x7E and chr(code) not in ".\\":
            return chr(code)
        return match.group(0)

    return _OCTAL_ESCAPE.sub(_char, name)


def _fqdn(name: Any) -> str:
    """A name as Route 53 returns it, decoded and normalised."""
    return normalize_fqdn(_decode_name(str(name)))


def _is_protected(rrset: dict[str, Any]) -> bool:
    """An alias or a routing-policy set: read-only here (#7079, #7082)."""
    return bool(rrset.get("AliasTarget") or rrset.get("SetIdentifier"))


def _exists_message(name: str, matches: list[dict[str, Any]]) -> str:
    existing = sorted(matches, key=lambda m: (m["private"], m["id"]))[0]
    return (
        f"route53: a hosted zone named {name!r} already exists in this "
        f"AWS account (hosted zone id {existing['id']}); SpatiumDDI will "
        "not adopt a zone it did not create. Use 'Import existing zones' "
        "(POST /api/v1/dns/import/cloud/preview, then "
        "POST /api/v1/dns/import/cloud/commit) to bring the existing "
        "zone under management, or delete it in the AWS console and retry."
    )


class Route53DNSDriver(CloudDNSDriverBase):
    """Agentless driver for Amazon Route 53 hosted zones."""

    name: str = "route53"
    zone_create_tells_ours = True
    zone_id_is_opaque = True
    txt_escape_base = 8

    def legacy_txt_strings(self, value: str) -> list[list[bytes]]:
        # Unquoted text was refused. Quoted text went as typed, so Route 53
        # read any escape in it as octal.
        v = value.strip()
        return [parse_txt_rdata(v, 8)] if v.startswith('"') else []

    def _account_identity(self, creds: dict[str, Any]) -> str | None:
        key = str(creds.get("access_key_id") or "").strip()
        return "key:" + key if key else None

    # Ordered credential fields the Add-DNS-server modal renders + the
    # probe validates as required. Route 53 is global — no region.
    credential_fields: tuple[str, ...] = ("access_key_id", "secret_access_key")

    # ── Client factory ──────────────────────────────────────────────────
    def _client(self, creds: dict[str, Any]) -> Any:
        """Build a boto3 Route 53 client from the decrypted creds.

        ``boto3`` is imported lazily so importing this module never fails
        on a host without the AWS SDK installed, and so tests can
        monkeypatch this factory without the wheel present.
        """
        # Deferred import: keeps worker startup light + lets agent-only
        # hosts skip the boto3 wheel entirely.
        import boto3  # noqa: PLC0415

        access_key_id = creds.get("access_key_id")
        secret_access_key = creds.get("secret_access_key")
        if not access_key_id or not secret_access_key:
            raise CloudDNSError(
                "route53 credentials require both 'access_key_id' and 'secret_access_key'."
            )
        # Route 53 is a global endpoint; pass a region anyway because some
        # boto3/botocore configurations refuse to construct a client
        # without one, even though the service ignores it.
        return boto3.client(
            "route53",
            aws_access_key_id=access_key_id,
            aws_secret_access_key=secret_access_key,
            region_name="us-east-1",
        )

    # ── Zone listing ────────────────────────────────────────────────────
    async def _list_zones(self, server: Any, creds: dict[str, Any]) -> list[CloudDNSZone]:
        client = self._client(creds)
        zones: list[CloudDNSZone] = []
        marker: str | None = None
        try:
            while True:
                kwargs: dict[str, Any] = {"MaxItems": "100"}
                if marker:
                    kwargs["Marker"] = marker
                resp = await asyncio.to_thread(client.list_hosted_zones, **kwargs)
                for z in resp.get("HostedZones", []):
                    name = _fqdn(z.get("Name", ""))
                    zones.append(
                        CloudDNSZone(
                            name=name,
                            # Route 53 hosted-zone ids arrive as
                            # ``/hostedzone/Z123ABC`` — keep only the bare id.
                            zone_id=str(z.get("Id", "")).split("/")[-1],
                            is_reverse=name.rstrip(".").endswith("arpa"),
                            record_count=z.get("ResourceRecordSetCount"),
                            private=bool((z.get("Config") or {}).get("PrivateZone")),
                        )
                    )
                if resp.get("IsTruncated"):
                    marker = resp.get("NextMarker")
                    continue
                break
        except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
            raise CloudDNSError(f"route53 list_hosted_zones failed: {exc}") from exc
        return zones

    # ── Record listing ──────────────────────────────────────────────────
    async def zone_signed(self, server: Any, zone: dict[str, Any]) -> bool | None:
        # A private hosted zone cannot be signed. GetDNSSEC needs
        # ``route53:GetDNSSEC``; a policy without it raises, i.e. unknown.
        if zone.get("private"):
            return False
        client = self._client(self._load_credentials(server))
        resp = await asyncio.to_thread(client.get_dnssec, HostedZoneId=zone["zone_id"])
        serving = (resp.get("Status") or {}).get("ServeSignature")
        if not serving:
            return None
        return serving != "NOT_SIGNING" or bool(resp.get("KeySigningKeys"))

    async def _list_zone_records(
        self, server: Any, creds: dict[str, Any], zone_name: str
    ) -> list[RecordData]:
        apex = normalize_fqdn(zone_name)
        records: list[RecordData] = []
        for rrset in await self._zone_rrsets(creds, zone_name):
            records.extend(self._expand_rrset(rrset, apex))
        return records

    async def _zone_rrsets(self, creds: dict[str, Any], zone_name: str) -> list[dict[str, Any]]:
        client = self._client(creds)
        zone_id = await self._resolve_zone_id(client, normalize_fqdn(zone_name))
        try:
            return await self._all_rrsets(client, zone_id)
        except CloudDNSError:
            raise
        except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
            raise CloudDNSError(
                f"route53 list_resource_record_sets failed for {zone_name!r}: {exc}"
            ) from exc

    async def _all_rrsets(self, client: Any, zone_id: str) -> list[dict[str, Any]]:
        """Every record set of the hosted zone, all pages. SDK errors propagate."""
        rrsets: list[dict[str, Any]] = []
        start: dict[str, str] = {}
        while True:
            resp = await asyncio.to_thread(
                client.list_resource_record_sets,
                HostedZoneId=zone_id,
                MaxItems="300",
                **start,
            )
            rrsets.extend(resp.get("ResourceRecordSets", []))
            if resp.get("IsTruncated") is not True:
                return rrsets
            start = _next_page(resp)
            if not start:
                return rrsets

    async def pull_zone_for_import(
        self, server: Any, zone_name: str
    ) -> tuple[list[RecordData], list[tuple[str, str]]]:
        """An alias holds a target name, not records. As a CNAME that name is
        right; as any other type it is not, so it is named instead (#7577)."""
        creds = self._load_credentials(server)
        apex = normalize_fqdn(zone_name)
        records: list[RecordData] = []
        left_out: list[tuple[str, str]] = []
        for rrset in await self._zone_rrsets(creds, zone_name):
            rtype = str(rrset.get("Type", "")).upper()
            if rtype == "SOA":
                continue
            if rrset.get("AliasTarget") and rtype != "CNAME":
                left_out.append((self._relativize(_fqdn(rrset.get("Name", "")), apex), rtype))
                continue
            records.extend(self._expand_rrset(rrset, apex))
        return records, sorted(set(left_out))

    def _expand_rrset(self, rrset: dict[str, Any], apex: str) -> list[RecordData]:
        """Expand one Route 53 ResourceRecordSet into ``RecordData`` rows.

        A normal rrset carries an ``ResourceRecords`` list — one
        ``RecordData`` per value (Route 53 groups same-name/same-type
        values into a single rrset; the rest of SpatiumDDI keys records
        per value). An ALIAS rrset carries ``AliasTarget`` instead and
        has no TTL — surface its ``DNSName`` as the value.
        """
        rtype = str(rrset.get("Type", "")).upper()
        name = self._relativize(_fqdn(rrset.get("Name", "")), apex)
        ttl = rrset.get("TTL")

        alias = rrset.get("AliasTarget")
        if alias:
            return [
                RecordData(
                    name=name,
                    record_type=rtype,
                    value=_fqdn(alias.get("DNSName", "")),
                    ttl=None,
                )
            ]

        out: list[RecordData] = []
        for rr in rrset.get("ResourceRecords", []):
            value = rr.get("Value")
            if value is None:
                continue
            # MX / SRV rdata arrives composed ("10 mail.example.com.") —
            # split it into the structured columns so the stored shape
            # matches the record API's split contract (#1526).
            bare, priority, weight, port = split_structured_rdata(rtype, str(value))
            if rtype == "TXT":
                bare = txt_value(parse_txt_rdata(str(value), 8))
            out.append(
                RecordData(
                    name=name,
                    record_type=rtype,
                    value=bare,
                    ttl=int(ttl) if ttl is not None else None,
                    priority=priority,
                    weight=weight,
                    port=port,
                )
            )
        return out

    def _relativize(self, fqdn: str, apex: str) -> str:
        """Return ``fqdn`` relative to ``apex`` (``"@"`` for the apex itself).

        Both inputs are normalised to trailing-dot FQDNs first. A name
        outside the apex (shouldn't happen for a zone's own rrsets) is
        returned as its normalised FQDN unchanged.
        """
        f = normalize_fqdn(fqdn)
        a = normalize_fqdn(apex)
        if f == a:
            return "@"
        suffix = "." + a
        if f.endswith(suffix):
            return f[: -len(suffix)]
        return f

    # ── Record write ────────────────────────────────────────────────────
    async def _apply_record(self, server: Any, creds: dict[str, Any], change: RecordChange) -> None:
        if change.op not in {"create", "update", "delete"}:
            raise CloudDNSError(f"route53._apply_record: bad op {change.op!r}")

        client = self._client(creds)
        apex = normalize_fqdn(change.zone_name)
        zone_id = await self._resolve_zone_id(client, apex)

        rr = change.record
        rtype = rr.record_type.upper()
        absolute = self._absolutize(rr.name, apex)
        default_ttl = int(rr.ttl) if rr.ttl is not None else 300

        # SpatiumDDI stores one DB row per record value and emits one
        # RecordChange per row, but Route 53 groups every value sharing the
        # same {Name, Type} into a single ResourceRecordSet. Writing only
        # this op's value would clobber the rrset's siblings (round-robin A,
        # multiple MX/NS/TXT). For create/delete we read the live rrset and
        # merge so siblings survive; update keeps the single-value replace
        # (see below).
        # What the provider holds at this name and type, for every op: an
        # alias or a routing-policy set must not be replaced or deleted.
        sets = await self._read_rrsets(server, client, zone_id, absolute, rtype)
        protected = [s for s in sets if _is_protected(s)]

        if change.op == "update":
            if protected:
                raise CloudDNSError(
                    self._refusal(protected, absolute, rtype, "so this change was not published")
                )
            # #783 — UPSERT the COMPLETE desired rrset when the control plane
            # resolved one. This used to write only the op's own value, which
            # is a whole-rrset replace against an API that has no other kind
            # of write: editing one of two A records at a name retired the
            # other. The comment here used to call that an inherent
            # per-row→RRset limitation; it was only inherent while the op
            # carried a single value.
            #
            # Without a resolved set (a caller that opted out via
            # ``rrset_action``) the single-value replace is kept — correct for
            # the common single-value rrset (CNAME, a host with one A/TXT),
            # and unchanged from before.
            # MX / SRV: compose the provider rdata from the split
            # structured columns + bare target (#1526).
            desired = (
                change.rrset.as_records(rr)
                if change.rrset is not None and change.rrset.members
                else [rr]
            )
            values = [
                {"Value": v}
                for v in self._distinct_rdata(rtype, [self._compose(m) for m in desired], apex)
            ]
            ttl = int(
                change.rrset.ttl
                if change.rrset is not None and change.rrset.ttl is not None
                else default_ttl
            )
            rrset: dict[str, Any] = {
                "Name": absolute,
                "Type": rtype,
                "TTL": ttl,
                "ResourceRecords": values,
            }
            await self._submit_change(server, client, zone_id, "UPSERT", rrset, change)
            return

        existing = next((s for s in sets if not _is_protected(s)), None)
        # The op's value in provider form — MX / SRV compose the structured
        # columns into the rdata string Route 53 stores (#1526), TXT is quoted
        # (#7076). Live values are compared through ``_live_key`` (#7328).
        composed = self._compose(rr)
        wanted = record_key(rr, apex)
        members = change.rrset.as_records(rr) if change.rrset else []
        legacy = self._legacy_live_keys(rr, members, apex)

        if change.op == "create":
            if protected:
                # A value the set already holds (a Sync push, a restore) is in
                # place; any other one would replace the set.
                if self._holds(protected, rr, apex):
                    return
                raise CloudDNSError(
                    self._refusal(protected, absolute, rtype, "so this record was not published")
                )
            existing_values = self._existing_values(existing)
            kept = [v for v in existing_values if self._live_key(rtype, v, apex) not in legacy]
            present = wanted in {self._live_key(rtype, v, apex) for v in kept}
            if present and kept == existing_values:
                # Value already present — the desired set is unchanged, so
                # this is an idempotent no-op.
                logger.info(
                    "route53.apply_record.create_noop",
                    server=str(getattr(server, "id", "")),
                    zone=change.zone_name,
                    name=rr.name,
                    rtype=rtype,
                )
                return
            merged_values = kept if present else kept + [composed]
            ttl = self._merge_ttl(rr.ttl, existing, default_ttl)
            rrset = {
                "Name": absolute,
                "Type": rtype,
                "TTL": ttl,
                "ResourceRecords": [{"Value": v} for v in merged_values],
            }
            await self._submit_change(server, client, zone_id, "UPSERT", rrset, change)
            return

        # op == "delete": remove this value from the live rrset.
        if self._holds(protected, rr, apex):
            raise CloudDNSError(
                self._refusal(protected, absolute, rtype, "so it was not deleted there")
            )
        if existing is None:
            # Nothing of ours to delete — idempotent no-op.
            logger.info(
                "route53.apply_record.delete_noop",
                server=str(getattr(server, "id", "")),
                zone=change.zone_name,
                name=rr.name,
                rtype=rtype,
            )
            return
        existing_values = self._existing_values(existing)
        doomed = self._doomed(rr, members, apex)
        remaining = [v for v in existing_values if not doomed(v)]
        if remaining == existing_values:
            # Value isn't in the rrset — idempotent no-op.
            logger.info(
                "route53.apply_record.delete_noop",
                server=str(getattr(server, "id", "")),
                zone=change.zone_name,
                name=rr.name,
                rtype=rtype,
            )
            return
        if remaining:
            # Other values survive — UPSERT the reduced set, keeping the
            # rrset's live TTL.
            live_ttl = existing.get("TTL")
            ttl = int(live_ttl) if live_ttl is not None else default_ttl
            rrset = {
                "Name": absolute,
                "Type": rtype,
                "TTL": ttl,
                "ResourceRecords": [{"Value": v} for v in remaining],
            }
            await self._submit_change(server, client, zone_id, "UPSERT", rrset, change)
            return
        # Last value removed — delete the whole rrset. Route 53 requires the
        # EXACT existing rrset (incl. its TTL + every value) to delete.
        await self._submit_change(server, client, zone_id, "DELETE", existing, change)

    async def _read_rrsets(
        self, server: Any, client: Any, zone_id: str, absolute: str, rtype: str
    ) -> list[dict[str, Any]]:
        """Return the live record sets for exactly ``{absolute, rtype}``.

        One set for an ordinary or alias name; one per ``SetIdentifier`` for a
        routing-policy name. ``list_resource_record_sets`` returns sets
        at-or-after the start key, so when no exact match exists Route 53 hands
        back the NEXT one — names + type are compared and a non-match ends the
        read.
        """
        found: list[dict[str, Any]] = []
        start = {"StartRecordName": absolute, "StartRecordType": rtype}
        limit = "1"
        while True:
            try:
                resp = await asyncio.to_thread(
                    client.list_resource_record_sets,
                    HostedZoneId=zone_id,
                    MaxItems=limit,
                    **start,
                )
            except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
                raise CloudDNSError(
                    f"route53 list_resource_record_sets (read-merge) failed for "
                    f"{absolute!r} {rtype} on {zone_id!r}: {exc}"
                ) from exc
            for candidate in resp.get("ResourceRecordSets", []):
                if (
                    _fqdn(candidate.get("Name", "")) != _fqdn(absolute)
                    or str(candidate.get("Type", "")).upper() != rtype
                ):
                    return found
                found.append(candidate)
            # Only a routing-policy name has further sets.
            if not (found and found[0].get("SetIdentifier") and resp.get("IsTruncated") is True):
                return found
            start = _next_page(resp)
            limit = "100"
            if not start:
                return found

    def _holds(self, rrsets: list[dict[str, Any]], record: RecordData, apex: str) -> bool:
        """Whether one of ``rrsets`` already answers with ``record``'s value."""
        candidates = record_keys(record, apex)
        for rrset in rrsets:
            alias = rrset.get("AliasTarget")
            if alias:
                if _fqdn(alias.get("DNSName", "")) == normalize_fqdn(record.value):
                    return True
            elif any(
                self._live_key(record.record_type, v, apex) in candidates
                for v in self._existing_values(rrset)
            ):
                return True
        return False

    @staticmethod
    def _refusal(rrsets: list[dict[str, Any]], absolute: str, rtype: str, outcome: str) -> str:
        """The words for a write that an alias or routing-policy set stops."""
        if any(s.get("SetIdentifier") for s in rrsets):
            what = "has weighted or other routing-policy records at Route 53"
        else:
            what = "is an alias of an AWS resource at Route 53"
        return (
            f"{absolute} {rtype} {what}, which SpatiumDDI does not change or delete, "
            f"{outcome}. Change it in the AWS console."
        )

    async def delete_refusals(
        self, server: Any, zone_name: str, records: list[RecordData]
    ) -> list[str | None]:
        creds = self._load_credentials(server)
        client = self._client(creds)
        apex = normalize_fqdn(zone_name)
        zone_id = await self._resolve_zone_id(client, apex)
        keys = [(_fqdn(self._absolutize(r.name, apex)), r.record_type.upper()) for r in records]
        protected: dict[tuple[str, str], list[dict[str, Any]]] = {}
        if len(set(keys)) == 1:
            sets = await self._read_rrsets(server, client, zone_id, *keys[0])
        else:
            # One listing of the zone, not one read per record: Route 53 allows
            # five requests a second.
            sets = await self._all_rrsets(client, zone_id)
        for rrset in sets:
            if _is_protected(rrset):
                key = (_fqdn(rrset.get("Name", "")), str(rrset.get("Type", "")).upper())
                protected.setdefault(key, []).append(rrset)
        out: list[str | None] = []
        for key, record in zip(keys, records, strict=True):
            held = protected.get(key, [])
            out.append(
                self._refusal(held, *key, "so it was not deleted")
                if self._holds(held, record, apex)
                else None
            )
        return out

    @staticmethod
    def _existing_values(rrset: dict[str, Any] | None) -> list[str]:
        """Return the rrset's current ``ResourceRecords[].Value`` list."""
        if not rrset:
            return []
        return [
            str(rr["Value"])
            for rr in rrset.get("ResourceRecords", [])
            if rr.get("Value") is not None
        ]

    @staticmethod
    def _merge_ttl(
        change_ttl: int | None, existing: dict[str, Any] | None, default_ttl: int
    ) -> int:
        """TTL for a merged rrset: the change's ttl, else the live rrset's,
        else the default."""
        if change_ttl is not None:
            return int(change_ttl)
        if existing and existing.get("TTL") is not None:
            return int(existing["TTL"])
        return default_ttl

    async def _submit_change(
        self,
        server: Any,
        client: Any,
        zone_id: str,
        action: str,
        rrset: dict[str, Any],
        change: RecordChange,
    ) -> None:
        """Submit a single-change ChangeBatch, wrapping errors + treating an
        InvalidChangeBatch on DELETE as an idempotent no-op."""
        change_batch = {"Changes": [{"Action": action, "ResourceRecordSet": rrset}]}
        try:
            await asyncio.to_thread(
                client.change_resource_record_sets,
                HostedZoneId=zone_id,
                ChangeBatch=change_batch,
            )
        except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
            # A DELETE of a non-existent rrset raises InvalidChangeBatch.
            # The desired end state (record gone) is already met, so treat
            # it as an idempotent no-op rather than a failed op.
            if change.op == "delete" and _is_invalid_change_batch(exc):
                logger.info(
                    "route53.apply_record.delete_noop",
                    server=str(getattr(server, "id", "")),
                    zone=change.zone_name,
                    name=change.record.name,
                    rtype=change.record.record_type.upper(),
                )
                return
            raise CloudDNSError(
                f"route53 change_resource_record_sets ({action}) failed for "
                f"{change.record.name!r} {change.record.record_type.upper()} "
                f"in {change.zone_name!r}: {exc}"
            ) from exc

    def _absolutize(self, name: str, apex: str) -> str:
        """Render a relative record label into an absolute FQDN for the apex."""
        apex = normalize_fqdn(apex)
        # A row an older release stored escaped names the same record (#7077).
        name = _decode_name(name)
        if name in ("", "@"):
            return apex
        label = normalize_fqdn(name)
        # Already absolute under the apex (or some other suffix) — leave it.
        if label.endswith("." + apex) or label == apex:
            return label
        return normalize_fqdn(name.rstrip(".") + "." + apex.rstrip("."))

    def _compose(self, record: RecordData) -> str:
        return compose_structured_rdata(record, self.txt_escape_base)

    def stored_record_name(self, name: str) -> str:
        return _decode_name(name)

    # ── Zone write ──────────────────────────────────────────────────────
    async def existing_zone_refusal(self, server: Any, zone_name: str) -> str | None:
        """Route 53 refuses any zone of the name, an empty one too (#7266)."""
        client = self._client(self._load_credentials(server))
        name = normalize_fqdn(zone_name)
        matches = await self._find_zones_by_name(client, name)
        return _exists_message(name, matches) if matches else None

    async def _apply_zone(
        self,
        server: Any,
        creds: dict[str, Any],
        zone: Any,
        op: str,
        *,
        managed_records: list[RecordData] | None = None,
    ) -> bool | None:
        client = self._client(creds)
        name = normalize_fqdn(getattr(zone, "name", "") or "")
        if name == ".":
            raise CloudDNSError("route53._apply_zone: zone name is required")

        if op == "create":
            # #1527 — derive CallerReference from the logical create (the
            # zone row id when the caller carries one, plus the zone name)
            # so AWS deduplicates a retried request under the same
            # reference instead of minting a second hosted zone.
            caller_reference = hashlib.sha256(
                f"{getattr(zone, 'id', '')}:{name}".encode()
            ).hexdigest()
            matches = await self._find_zones_by_name(client, name)
            for match in matches:
                if match["caller_reference"] == caller_reference:
                    # A retry of THIS zone row's create — the hosted zone
                    # already minted by the first attempt IS ours (same
                    # deterministic CallerReference), so the create is
                    # already done. Anything else with this name is not.
                    logger.info(
                        "route53.apply_zone.create_idempotent_retry",
                        server=str(getattr(server, "id", "")),
                        zone=name,
                        zone_id=match["id"],
                    )
                    return False
            if matches:
                # Never adopt a hosted zone SpatiumDDI did not create:
                # adopting it would put a foreign zone under management,
                # and a later delete here would tear it down. Refuse and
                # point at the explicit adoption path instead.
                raise CloudDNSConflictError(_exists_message(name, matches))
            try:
                await asyncio.to_thread(
                    client.create_hosted_zone,
                    Name=name,
                    CallerReference=caller_reference,
                )
            except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
                raise CloudDNSError(
                    f"route53 create_hosted_zone failed for {name!r}: {exc}"
                ) from exc
            return True

        if op == "delete":
            try:
                zone_id = await self._resolve_zone_id(client, name)
            except CloudDNSError as exc:
                # #1528 — an already-absent zone is the desired end state;
                # treat it as success so trash purge / permanent delete /
                # move don't retry forever.
                if "not found" in str(exc):
                    logger.info(
                        "route53.apply_zone.delete_noop_absent",
                        server=str(getattr(server, "id", "")),
                        zone=name,
                    )
                    return False
                raise
            # #7306 — whatever would stop the delete is looked for first, so
            # a refused one removes nothing.
            ours = self._refuse_unmanaged_delete(
                name, await self._list_zone_records(server, creds, name), managed_records
            )
            await self._refuse_signed_delete(client, zone_id, name)
            # #1528 — Route 53 refuses to delete a populated zone
            # (HostedZoneNotEmpty); empty OUR records first. Records the
            # provider holds that SpatiumDDI never managed are left in
            # place.
            await self._empty_zone(client, zone_id, name, managed_records)
            gone = f" {self.records_gone_note}" if ours else ""
            try:
                await asyncio.to_thread(client.delete_hosted_zone, Id=zone_id)
            except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
                if _is_no_such_hosted_zone(exc):
                    return False
                if _is_hosted_zone_not_empty(exc):
                    raise CloudDNSError(
                        f"route53 delete_hosted_zone failed for {name!r}: the zone "
                        "still contains records, so it was left in place. Remove "
                        f"them in the AWS console, then retry.{gone}"
                    ) from exc
                raise CloudDNSError(
                    f"route53 delete_hosted_zone failed for {name!r}: {exc}.{gone}"
                ) from exc
            return True

        raise CloudDNSError(f"route53._apply_zone: unsupported op {op!r}")

    async def _refuse_signed_delete(self, client: Any, zone_id: str, name: str) -> None:
        """Route 53 does not delete a zone it is signing (#7306). A status that
        cannot be read (no ``route53:GetDNSSEC``, a private zone) refuses
        nothing: the delete itself then answers."""
        try:
            resp = await asyncio.to_thread(client.get_dnssec, HostedZoneId=zone_id)
            signing = (resp.get("Status") or {}).get("ServeSignature") == "SIGNING"
        except Exception as exc:  # noqa: BLE001 — advisory read only
            logger.info("route53.apply_zone.delete_dnssec_unread", zone=name, error=str(exc))
            return
        if signing:
            raise CloudDNSError(
                f"route53: zone {name!r} has DNSSEC signing turned on, so it was left in "
                "place. Turn signing off in the AWS console (remove the DS record at the "
                "parent zone first), then retry."
            )

    async def _empty_zone(
        self,
        client: Any,
        zone_id: str,
        apex: str,
        managed_records: list[RecordData] | None,
    ) -> None:
        """Delete the rrsets SpatiumDDI manages ahead of a zone delete (#1528).

        Scoped to ``managed_records`` (the zone's records as our DB knows
        them): a live rrset value is removed only when SpatiumDDI manages
        it. An rrset whose values are ALL managed is deleted wholesale
        (the exact live rrset, as Route 53 requires for a DELETE); a
        mixed rrset is UPSERTed down to just its unmanaged values, so a
        foreign value sharing a name/type with ours survives. SOA and
        apex NS are always skipped — Route 53 owns them and allows the
        zone delete with only those present.

        ``managed_records is None`` means the caller supplied no scoping
        information: delete NOTHING. The subsequent ``delete_hosted_zone``
        then either succeeds (zone held only SOA / apex NS) or fails
        ``HostedZoneNotEmpty``, which the caller surfaces — an honest
        failure, never a guessed-at wipe.
        """
        if managed_records is None:
            logger.info(
                "route53.apply_zone.delete_unscoped_no_empty",
                zone=apex,
                zone_id=zone_id,
            )
            return
        index = managed_value_index(
            managed_records, apex, self._absolutize, self.legacy_txt_strings
        )
        apex_fqdn = normalize_fqdn(apex)
        changes: list[dict[str, Any]] = []
        next_name: str | None = None
        next_type: str | None = None
        try:
            while True:
                kwargs: dict[str, Any] = {"HostedZoneId": zone_id, "MaxItems": "300"}
                if next_name:
                    kwargs["StartRecordName"] = next_name
                if next_type:
                    kwargs["StartRecordType"] = next_type
                resp = await asyncio.to_thread(client.list_resource_record_sets, **kwargs)
                for rrset in resp.get("ResourceRecordSets", []):
                    rtype = str(rrset.get("Type", "")).upper()
                    if rtype == "SOA":
                        continue
                    if rtype == "NS" and _fqdn(rrset.get("Name", "")) == apex_fqdn:
                        continue
                    change = self._scoped_empty_change(rrset, index, apex_fqdn)
                    if change is not None:
                        changes.append(change)
                if resp.get("IsTruncated") is not True:
                    break
                next_name = resp.get("NextRecordName")
                next_type = resp.get("NextRecordType")
                if next_name is None and next_type is None:
                    break
        except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
            raise CloudDNSError(
                f"route53 list_resource_record_sets (zone empty) failed for " f"{apex!r}: {exc}"
            ) from exc

        for start in range(0, len(changes), 100):
            change_batch = {"Changes": changes[start : start + 100]}
            try:
                await asyncio.to_thread(
                    client.change_resource_record_sets,
                    HostedZoneId=zone_id,
                    ChangeBatch=change_batch,
                )
            except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
                gone = f". {self.records_gone_note}" if start else ""
                raise CloudDNSError(
                    f"route53 change_resource_record_sets (zone empty) failed "
                    f"for {apex!r}: {exc}{gone}"
                ) from exc

    def _scoped_empty_change(
        self,
        rrset: dict[str, Any],
        index: dict[tuple[str, str], set[tuple[Any, ...]]],
        apex: str,
    ) -> dict[str, Any] | None:
        """Build the change removing one live rrset's managed values.

        Returns ``None`` when SpatiumDDI manages none of the rrset's
        values (the rrset is foreign — leave it exactly as it is).
        """
        rtype = str(rrset.get("Type", "")).upper()
        key = (_fqdn(rrset.get("Name", "")), rtype)
        candidates = index.get(key)
        if not candidates:
            return None

        alias = rrset.get("AliasTarget")
        if alias:
            # ALIAS rrsets are single-valued: delete whole or leave whole.
            target = _decode_name(str(alias.get("DNSName", "")))
            # An alias target is a name, whatever the set's type says.
            if self._live_key(rtype, target, apex) in candidates:
                return {"Action": "DELETE", "ResourceRecordSet": rrset}
            return None

        values = self._existing_values(rrset)
        managed = [v for v in values if self._live_key(rtype, v, apex) in candidates]
        if not managed:
            return None
        if len(managed) == len(values):
            # Every value is ours — delete the exact live rrset.
            return {"Action": "DELETE", "ResourceRecordSet": rrset}
        # Mixed rrset — reduce it to just the unmanaged values.
        remaining = [v for v in values if v not in managed]
        return {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": rrset.get("Name"),
                "Type": rtype,
                "TTL": int(rrset.get("TTL", 300) or 300),
                "ResourceRecords": [{"Value": v} for v in remaining],
            },
        }

    # ── Hosted-zone id resolution ───────────────────────────────────────
    async def _find_zones_by_name(self, client: Any, zone_name: str) -> list[dict[str, Any]]:
        """Return every hosted zone whose name exactly matches ``zone_name``.

        Each entry is ``{"id", "caller_reference", "private"}``. Route 53
        happily holds several zones under one name (a public zone and a
        VPC-associated private zone, duplicates from console creates),
        so callers that care WHICH zone they act on need the full match
        set, not a first-hit.

        ``list_hosted_zones_by_name`` returns hosted zones in Route 53's
        name sort order starting at-or-after ``DNSName``. A single
        ``MaxItems='1'`` result can be a *neighbouring* zone (one that
        sorts at-or-after the queried name but isn't the exact match —
        common when the account holds sibling / sub-zones), so we page
        through the result set via the ``IsTruncated`` / ``NextDNSName``
        / ``NextHostedZoneId`` continuation tokens, scanning each page
        for exact apex matches. A modest page size keeps the common case
        (the match is the first row) to a single round-trip.
        """
        apex = normalize_fqdn(zone_name)
        matches: list[dict[str, Any]] = []
        next_dns_name: str | None = apex
        next_zone_id: str | None = None
        while True:
            kwargs: dict[str, Any] = {"MaxItems": "100"}
            if next_dns_name is not None:
                kwargs["DNSName"] = next_dns_name
            if next_zone_id is not None:
                kwargs["HostedZoneId"] = next_zone_id
            try:
                resp = await asyncio.to_thread(client.list_hosted_zones_by_name, **kwargs)
            except Exception as exc:  # noqa: BLE001 — wrap any botocore/SDK error
                raise CloudDNSError(
                    f"route53 list_hosted_zones_by_name failed for {zone_name!r}: {exc}"
                ) from exc
            for z in resp.get("HostedZones", []):
                if _fqdn(z.get("Name", "")) == apex:
                    matches.append(
                        {
                            "id": str(z.get("Id", "")).split("/")[-1],
                            "caller_reference": str(z.get("CallerReference", "")),
                            "private": bool((z.get("Config") or {}).get("PrivateZone")),
                        }
                    )
                elif matches:
                    # Zones arrive in name sort order, so every exact-name
                    # match is contiguous: the first different name after
                    # the match run means the run is complete — no later
                    # page can hold another match.
                    return matches
            if not resp.get("IsTruncated"):
                break
            # Route 53 hands back the start key for the NEXT page. Without
            # both tokens advancing we'd re-request the same page forever, so
            # bail out (treat as exhausted) if the API omits them.
            next_dns_name = resp.get("NextDNSName")
            next_zone_id = resp.get("NextHostedZoneId")
            if next_dns_name is None and next_zone_id is None:
                break
        return matches

    async def _resolve_zone_id(self, client: Any, zone_name: str) -> str:
        """Resolve a hosted-zone id from a zone FQDN.

        Same-name ambiguity is resolved deterministically: when the
        account holds several zones under this exact name, prefer the
        PUBLIC zone over a private (VPC-associated) one — SpatiumDDI
        manages authoritative zones, and a same-name private zone is
        almost never the managed one — then the lowest hosted-zone id,
        so every caller lands on the same zone every time. (Zones
        SpatiumDDI itself created are created exactly once per name;
        duplicates only enter the picture via import / console, where
        this rule is the documented tie-break.)
        """
        matches = await self._find_zones_by_name(client, zone_name)
        if not matches:
            raise CloudDNSError(f"route53: hosted zone {zone_name!r} not found")
        return sorted(matches, key=lambda m: (m["private"], m["id"]))[0]["id"]

    # ── Capabilities ────────────────────────────────────────────────────
    def capabilities(self) -> dict[str, Any]:
        return {
            "name": "route53",
            "agentless": True,
            "manages_zones": True,
            "views": False,
            "rpz": False,
            # #29 — cloud DNSSEC is a provider zone-toggle (Route 53 needs a
            # KMS asymmetric key), not the per-record online signing the
            # dnssec_sign/unsign ops model; gated to powerdns/bind9. Deferred.
            "dnssec_online": False,
            # #29 — Route 53 ALIAS targets need an AWS resource + HostedZoneId
            # the generic ALIAS record type can't express, so authoring is not
            # supported via this driver yet (existing alias rrsets still read
            # back). Deferred.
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
            "notes": (
                "Agentless Amazon Route 53 driver. Zone + record CRUD via "
                "the boto3 SDK from the control plane (no agent). Route 53 "
                "is a global service — no region to configure. MX/SRV "
                "structured fields are composed into the provider rdata on "
                "write and split back out on read; ALIAS records "
                "(AliasTarget) surface with a null TTL. Aliases and "
                "routing-policy records are read-only."
            ),
        }


def _next_page(resp: dict[str, Any]) -> dict[str, str]:
    """The start keys of the page after ``resp``, as Route 53 spelled them."""
    keys = {
        "StartRecordName": resp.get("NextRecordName"),
        "StartRecordType": resp.get("NextRecordType"),
        "StartRecordIdentifier": resp.get("NextRecordIdentifier"),
    }
    return {k: str(v) for k, v in keys.items() if v}


def _is_invalid_change_batch(exc: Exception) -> bool:
    """True when ``exc`` is a Route 53 InvalidChangeBatch (e.g. delete of a
    record that doesn't exist).

    botocore raises ``ClientError`` with the AWS error code under
    ``response["Error"]["Code"]``. We sniff that without importing
    botocore (which may not be installed) and fall back to a substring
    check on the message so the behaviour holds for stubbed SDKs in tests.
    """
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code", ""))
        if code in {"InvalidChangeBatch", "NoSuchChange"}:
            return True
    return "InvalidChangeBatch" in str(exc)


def _is_no_such_hosted_zone(exc: Exception) -> bool:
    """True when ``exc`` is a Route 53 NoSuchHostedZone error (#1528)."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code", ""))
        if code == "NoSuchHostedZone":
            return True
    return "NoSuchHostedZone" in str(exc)


def _is_hosted_zone_not_empty(exc: Exception) -> bool:
    """True when ``exc`` is a Route 53 HostedZoneNotEmpty error — the
    zone still holds records (after managed-only emptying, records
    SpatiumDDI does not manage)."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = str(response.get("Error", {}).get("Code", ""))
        if code == "HostedZoneNotEmpty":
            return True
    return "HostedZoneNotEmpty" in str(exc)


__all__ = ["Route53DNSDriver"]
