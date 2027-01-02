# DNS Driver Specification

## Overview

DNS drivers implement the `DNSDriver` abstract base class in [`app/drivers/dns/base.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/base.py). They are responsible for translating SpatiumDDI's internal DNS model into backend-neutral config + per-record ops. The critical constraint: **no DNS driver may restart the DNS daemon** as part of normal record or zone operations.

The control-plane driver is a *thin* translator (CLAUDE.md non-negotiable #10): it takes SpatiumDDI DB models and emits a canonical `ConfigBundle` (plus per-record `RecordChange` ops) in neutral types. For agent-managed drivers (BIND9, PowerDNS) the actual daemon lifecycle — `nsupdate`, `rndc`, the PowerDNS REST API — runs inside the agent container; the control-plane `apply_record_change` is a formulate-only no-op that logs the op. For agentless drivers (Windows DNS, an operator's own Technitium, the cloud providers) `apply_record_change` runs from the control plane, after the request's database transaction commits (#1539).

---

## 1. Abstract Base Class

The neutral data shapes and the ABC both live in [`app/drivers/dns/base.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/base.py). The driver speaks only in these frozen dataclasses — `RecordData`, `ZoneData`, `RecordChange`, `RecordChangeResult`, `ConfigBundle`, `ServerOptions`, plus the BIND9 config pieces (`ViewData`, `AclData`, `TsigKey`, `TrustAnchorData`, `DNSSECPolicyData`, `EffectiveBlocklistData`). A couple of the central ones:

```python
@dataclass(frozen=True)
class RecordData:
    name: str             # relative label ("@" = apex)
    record_type: str      # A | AAAA | CNAME | MX | TXT | NS | PTR | SRV | CAA | ...
    value: str
    ttl: int | None = None
    priority: int | None = None   # MX, SRV
    weight: int | None = None     # SRV
    port: int | None = None       # SRV

@dataclass(frozen=True)
class RecordChange:
    op: Literal["create", "update", "delete"]
    zone_name: str
    record: RecordData
    target_serial: int
    tsig_key_name: str | None = None
    op_id: str = ""               # caller-supplied UUID for ACK tracking

@dataclass(frozen=True)
class RecordChangeResult:
    ok: bool
    change: RecordChange          # original input echoed back verbatim
    error: str | None = None
```

The ABC itself:

```python
from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import Any

class DNSDriver(ABC):
    """Abstract base class for DNS backend drivers.

    Drivers are pure renderers + single-record appliers. They do not manage
    daemon lifecycle (the agent does that). They must be stateless and safe
    to instantiate per call.
    """

    name: str = "abstract"

    # ── Rendering ──────────────────────────────────────────────────────────
    @abstractmethod
    def render_server_config(
        self, server: Any, options: ServerOptions, *, bundle: ConfigBundle | None = None
    ) -> str:
        """Render the daemon's top-level config (e.g. ``named.conf``)."""

    @abstractmethod
    def render_zone_config(self, zone: ZoneData) -> str:
        """Render the per-zone stanza to be included in the server config."""

    @abstractmethod
    def render_zone_file(self, zone: ZoneData, records: list[RecordData]) -> str:
        """Render an RFC 1035-format zone file."""

    @abstractmethod
    def render_rpz_zone(self, blocklist: EffectiveBlocklistData) -> str:
        """Render an RPZ zone file (or equivalent) from an effective blocklist."""

    # ── Runtime (agent-side; control plane only *formulates* these) ────────
    @abstractmethod
    async def apply_record_change(self, server: Any, change: RecordChange) -> None:
        """Apply a single record change to the daemon (loopback RFC 2136 / API)."""

    async def apply_record_changes(
        self, server: Any, changes: Sequence[RecordChange]
    ) -> list[RecordChangeResult]:
        """Apply many record changes in as few round trips as possible.

        Default impl: sequential loop over apply_record_change, catching each
        per-op exception into a RecordChangeResult(ok=False) so one bad record
        doesn't abort the batch. BIND9 + PowerDNS inherit it unchanged;
        Windows DNS overrides it with a real WinRM batch (§3.7)."""

    @abstractmethod
    async def reload_config(self, server: Any) -> None:
        """Instruct the daemon to re-read its full config (e.g. ``rndc reconfig``)."""

    @abstractmethod
    async def reload_zone(self, server: Any, zone_name: str) -> None:
        """Instruct the daemon to reload a single zone."""

    # ── Validation / introspection ─────────────────────────────────────────
    @abstractmethod
    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        """Validate a bundle before apply. Returns (ok, errors)."""

    @abstractmethod
    def capabilities(self) -> dict[str, Any]:
        """Return a dict describing what this driver supports."""
```

`apply_record_changes` is the only concrete method on the ABC — every other method is `@abstractmethod`. There is no `health_check` / `get_zones` / `create_zone` / `create_record` style CRUD surface on the driver: zone reads/writes for agentless drivers go through their own `pull_zones_from_server` / `pull_zone_records` / `apply_zone_change` helpers (§3, §4A), not the ABC. Incremental updates only — drivers must never restart the daemon for normal operations (see the per-driver update-strategy tables below).

---

## 1A. Group options each driver applies ([#4562](https://github.com/spatiumnorth/spatiumddi/issues/4562))

The Options tab and `PUT /dns/groups/{id}/options` are driver-agnostic, and every driver applies only a subset of them. `backend/app/services/dns/option_support.py` is the one table of that subset: each (driver, option) pair is **applied**, **partial** (applied with the stated limit) or **not applied**. The Technitium column is built from `technitium_options.UNSUPPORTED_OPTIONS`.

| Option | BIND9 | PowerDNS | Technitium (agent) |
|---|---|---|---|
| `forwarders` | yes | partial: PowerDNS uses forwarders only to expand ALIAS records; it does not forward client queries | yes |
| `forward_policy` | yes | no | partial: Technitium resolves only through its forwarders ('only'); it never falls back to recursion |
| `recursion_enabled` | yes | no | yes |
| `allow_recursion` | yes | no | yes |
| `dnssec_validation` | yes | no | yes |
| `trust_anchor_telemetry` | yes | no | no |
| `notify_enabled` | yes | yes | yes |
| `also_notify` | yes | yes | partial: Technitium notifies bare IP addresses only |
| `allow_notify` | yes | no | no |
| `allow_query` | yes | no | partial: applied per zone, for the address-match grammar Technitium can express |
| `allow_query_cache` | yes | no | no |
| `allow_transfer` | yes | partial: PowerDNS applies addresses and keys; a negated element is dropped | partial: applied per zone, for the address-match grammar Technitium can express |
| `blackhole` | yes | no | no |
| `allow_update_forwarding` | yes | no | no |
| `query_log_enabled` | yes | yes | no |
| `query_log_channel` | no | no | no |
| `query_log_file` | no | no | no |
| `query_log_severity` | yes | no | no |
| `query_log_print_category` | yes | no | no |
| `query_log_print_severity` | yes | no | no |
| `query_log_print_time` | no | no | no |
| `response_log_enabled` | yes | no | no |
| `query_log_sample_rate` | yes | yes | no |
| `rrl_enabled` | yes | no | yes |
| `rrl_responses_per_second` | yes | no | yes |
| `rrl_window` | yes | no | yes |
| `rrl_slip` | yes | no | yes |
| `rrl_qps_scale` | yes | no | no |
| `rrl_exempt_clients` | yes | no | yes |
| `rrl_log_only` | yes | no | no |
| `minimal_responses` | yes | no | no |
| `tcp_clients` | yes | no | no |
| `clients_per_query` | yes | no | no |
| `max_clients_per_query` | yes | no | no |
| `recursive_clients` | yes | no | no |
| `serve_stale_enabled` | yes | no | no |
| `dnstap` | yes | no | no |
| `stale_answer_ttl` | yes | no | no |
| `max_stale_ttl` | yes | no | no |
| `ixfr_from_differences` | yes | no | no |
| `max_journal_size` | yes | no | no |
| `notify_defer` | yes | no | no |
| `stale_refresh_time` | yes | no | no |
| `max_recursion_queries` | yes | no | no |
| `max_query_count` | yes | no | no |
| `dnsdist_enabled` | no | yes | no |
| `dnsdist_max_qps_per_client` | no | yes | no |
| `dnsdist_action` | no | yes | no |
| `dnsdist_dynblock_qps` | no | yes | no |
| `dnsdist_dynblock_seconds` | no | yes | no |
| `dot_enabled` | yes | yes | yes |
| `dot_port` | yes | yes | yes |
| `doh_enabled` | yes | yes | yes |
| `doh_port` | yes | yes | yes |
| `doh_path` | yes | yes | no (`/dns-query` only) |
| `doq_enabled` | no | no | yes |
| `doq_port` | no | no | yes |
| `tls_certificate_id` | yes | yes | yes |
| `forward_transport` | partial: BIND9 forwards over do53 or tls only (no https or quic) | partial: only plain-DNS (do53) forwarders feed PowerDNS ALIAS expansion | partial: an encrypted transport needs forward_tls_hostname on Technitium |
| `forward_tls_hostname` | yes | no | yes |
| `forward_tls_verify` | yes | no | no |
| `is_recursive` (group field) | yes | no | yes |

`query_log_channel`, `query_log_file` and `query_log_print_time` are fixed on every driver (#2265). Trust anchors are BIND9 only and have their own endpoints and refusal.

**Windows DNS, the hosted providers (Cloudflare, Route 53, Azure DNS, Google Cloud DNS, DigitalOcean, Hetzner, Linode, Vultr) and the agentless `technitium_api` driver apply no group option**: SpatiumDDI writes zones and records to them, not server settings. The Options tab shows one line saying so in place of the form.

What the table drives:

- **The API refuses a change** to an option a driver in the group does not apply, with a 422 naming the option and the driver. This covers the options PUT and the group's `is_recursive` (which folds into `recursion_enabled`).
- **Transition-only.** Re-saving the stored value passes, because the form posts every field on every save, and so does putting an option back to its default. A value stored before the gate therefore never blocks an unrelated save, and can always be cleared.
- **`recursion_enabled` and `is_recursive` default to on.** On PowerDNS and the hosted providers, which never recurse, "off" is the value a change may set: a fresh group re-saves untouched, turning recursion off is accepted, turning it back on is refused. On Windows DNS and agentless Technitium the server keeps whatever recursion it is configured with, so neither value is true and any real change is refused.
- **A mixed-driver group gets what every driver applies.** An empty group has no driver, so nothing is refused.
- **A server joining a group that already stores a value** does not pass through the PUT. The options response lists such values in `unapplied_warnings` (`technitium_warnings` for Technitium).
- **The Options tab reads the table from the options response** (`option_support`: per option the `state`, the `drivers`, a `note` and `locked`) and disables a locked control with the note. The group response carries the same shape for `is_recursive` in `unapplied_fields`. There is no copy of the table in the frontend.
- **`backend/tests/test_dns_option_support_4562.py` fails** when an options column or a registered driver has no decision, so a new option or driver has to pick one. "Applied" is a named decision too (the `_*_APPLIED` sets), not what a column gets by being left out.

---

## 2. BIND9 Driver

### Update Strategy: RFC 2136 + rndc (never named restart)

| Operation | Mechanism | Notes |
|---|---|---|
| Add/update/delete record | RFC 2136 `nsupdate` (via `dnspython`) | Incremental, instant, TSIG-signed; consecutive ops of a zone share one message ([batching](#batched-record-ops-5025)) |
| Create zone | A `zone` stanza in the rendered `named.conf`, then `rndc reconfig` | No restart; no `rndc addzone` |
| Delete zone | The stanza is dropped from the rendered `named.conf`, then `rndc reconfig` | No restart; no `rndc delzone` |
| Update zone options (SOA, TTL) | `nsupdate` SOA record replacement | Incremental |
| Add/update view | Agent re-renders `named.conf`, checks it with `named-checkconf`, swaps the tree in, `rndc reconfig` | No restart; new config loaded in-place |
| Update forwarders, options | Same: re-render, check, swap, `rndc reconfig` | No restart |
| Update RPZ (blocking), small change | RFC 2136 update of the added / removed names to the RPZ zone ([#4191](https://github.com/spatiumnorth/spatiumddi/issues/4191)) | No reload, no second copy of the zone in memory |
| Update RPZ (blocking), large change | `rndc reload <rpz-zone>` after writing RPZ zone file | Zone-level reload only |
| **Full daemon restart** | ❌ NEVER for normal operations | Only for: initial install, major version upgrade |

### Batched record ops (#5025)

The agent drains the op queue a page (5,000 ops) at a time. For each page the
BIND9 driver's `plan_op_batches` groups the ops of each zone into runs, and
`apply_record_op_batch` sends a run as **one** RFC 2136 UPDATE: each op's
whole-RRset write (delete the RRset, add its members) in order, one SOA serial
(the latest `target_serial`), one connection and one pair of SOA reads for the
run, instead of one of each per op. A message applies in order and
all-or-nothing, so the zone ends as it would after the ops one by one. A zone's
ops keep their order; an op may move ahead of another zone's ops to join its
zone's run (#5251), and an op that cannot batch (below) is a barrier for its
zone.

**A change reaches `named` in one update (#5251).** `named` numbers each update
that carries no later SOA itself (`serial-update-method increment`), and the
agent sends a change's `target_serial` only while it is later than the served
one (#2835). A change (the ops of one zone with one `target_serial`) that
reached `named` in two updates was therefore served one serial past the control
plane's, and read as drift. So:

- a message is closed at about 200 ops or 40 KB only **between** two changes; a
  change larger than that goes in a message of its own, cut only past about
  60 KB to stay under the 65,535 bytes a DNS message over TCP can carry;
- a lease's forward and reverse ops, which arrive interleaved (A, PTR, A, …),
  make one message per zone, not one per op;
- a full page carries the rest of every change the transaction it ends in
  writes: the following ops of that transaction, per zone, while they continue
  the zone's last change in the page.

What still splits a change: one larger than a single message (about 60 KB of
records in one zone), and a run that fails and is replayed op by op (below).
Such a zone serves a serial past the control plane's. Sending explicit
intermediate serials cannot help: within a UTC day the target is usually the
served serial plus one, so there is no number left between them for a first
part to land on. The server reads as drift until a change on a later UTC day
numbers the zone past it.

An op applies on its own, exactly as before, when it is a DNSSEC op, carries
the older per-value payload (no `rrset`), or can change the zone's apex (an
apex NS RRset, or the address of the placeholder or `primary_ns` name server):
the apex bookkeeping reads what `named` serves between ops. A run that fails
(named refuses the message, a value will not parse, the message is too large)
is not reported as failed: its ops are applied one at a time, so each op's ack,
error text and order are what they always were. Other drivers keep the per-op
path (`plan_op_batches` on the driver base returns one run per op). The TSIG key
file is parsed once and re-read only when it changes.

Because an apex NS goes to `named` in a message of its own, the order of the ops
matters: `named` refuses an apex NS whose in-zone name server has no address
yet, or no longer. So the control plane queues one change's ops for a BIND9
server with the apex NS behind the addresses the change adds and ahead of the
addresses it removes ([#6388](https://github.com/spatiumnorth/spatiumddi/issues/6388)).

The served-serial sweep (every 60 s, one SOA read per primary zone, #2835) no
longer holds the next page back: while ops are being drained it waits, for at
most 10 minutes, and the sweep that then runs leaves out the zones an op
touched since the last one, whose serial the op already read back and
reported.

### RPZ zones are updated incrementally ([#4191](https://github.com/spatiumnorth/spatiumddi/issues/4191))

A blocklist refresh used to re-render the RPZ zone and `rndc reload` it, so `named` held the old and the new copy at once: on BIND 9.20 a 350k-name zone went from 315 MB resident to a 484 MB peak for a three-line change, which is what an agent pod's memory limit has to be sized for. When only a few names changed, the BIND9 agent now sends the difference to `named` as RFC 2136 updates instead (315 MB to a 321 MB peak) and does not freeze, reload or thaw the zone.

- **What makes it possible.** The RPZ `zone` stanza carries `allow-update { key "<key>"; }` for the agent's own key only: the group's loopback key, or under views that view's transfer key (which selects exactly that view from loopback, so each view's RPZ gets its own diff). A bundle with no usable key renders a static zone and always reloads. The `response-policy` entry also gets `min-update-interval 0`: `named` applies an update to its policy summary at most once per interval, default 60 s, and a name added by update was measured not blocked for ~50 s without it.
- **What is diffed.** The agent keeps `<state>/rpz-applied/<zone file>`, a hard link of the render `named` last took (sidecar-verified, like every RPZ file). The diff is new render against it, record lines only, as a set of 128-bit hashes (about 100 bytes a line). It is a snapshot rather than the live file because `named` writes a dynamic zone over its file, in its own format, within ~15 minutes of an update. The same snapshot lets the render link the file forward when the bundle did not change, so that dump never makes an unchanged list reload.
- **The file is always the full render.** The new tree gets the complete zone file either way, so a restart, a fallback or a #882 revert never depends on `named`'s journal.
- **When it falls back to the reload.** No snapshot (the first apply after an upgrade, a restart of the agent's state, a zone that is new); a diff over `min(5000, max(50, 10 % of the zone's lines))` added + removed lines; a header that moved; any update the server refuses; or a sample of four added and four removed names that does not read back as sent (an update `named` cannot apply still answers NOERROR). 5000 lines is about ten update messages: each makes `named` re-scan the zone to refresh its policy summary, so past it the one-off reload peak is the cheaper price. The 10 % cap sends a small list that is mostly replaced through the reload, which is cheap for it.
- **Manual reloads.** The blocklist RPZ zone is dynamic now, so `rndc reload <zone>` does not re-read its file (named leaves a dynamic zone's file alone on a plain reload). To force a re-read run `rndc freeze <zone>`, `rndc reload <zone>`, `rndc thaw <zone>` (add `in <view>` under views), or change the list and let the agent's full-render fallback do it.
- **Journal.** Updates are journalled beside the zone file (`<file>.jnl`) in the live tree; the swap sets that tree aside with its journal and the new file already holds the content, so the journal never grows past one apply's changes.
- **If the apply then fails.** `named` holds content the reverted tree does not, so the zone's snapshot is dropped and the zone is marked unloaded: the next apply reloads it instead of trusting it.

### Record ops carry the whole RRset ([#773](https://github.com/spatiumnorth/spatiumddi/issues/773))

A record op names one record, but none of the three agent wire protocols
can express "change this RR and leave its siblings alone" from a payload
that only carries the NEW value. Each driver therefore had to perform a
whole-RRset write, and each lost the siblings doing it: BIND9 used
`upd.replace(...)`, Technitium `overwrite=true`, and PowerDNS — which
read-merged and so kept siblings — could not remove the *old* value on an
edit. A name with several values at one type (round-robin A, a backup MX,
SPF beside a verification TXT, multiple apex NS) ended up serving only
whichever op landed last.

The control plane is the only place that knows the complete set, so it
ships it. Every agent-bound `create` / `update` / `delete` op payload
carries:

```json
"rrset": {"ttl": 3600,
          "members": [{"value": "10.20.7.21"},
                      {"value": "10.20.7.22"}]}
```

`members` is the desired state **after** the op — an empty list means the
RRset should not exist. Members carry `priority` / `weight` / `port` so
each driver composes their wire form exactly as it composes the op's own.
Per RFC 2181 an RRset has one TTL, resolved control-plane-side (lowest of
the members, with a NULL falling back to the zone default rather than a
hardcoded 3600).

Each driver applies it atomically where it can: BIND9 as a single
`upd.replace(name, ttl, rtype, *values)` — dnspython emits one
delete-RRset plus N adds in ONE update message — and PowerDNS as one
`REPLACE` PATCH with no preceding GET. Technitium's REST API is one
record per call, so a create/update is N calls (member 0 with
`overwrite=true`, the rest `false`) while a delete stays a single
value-scoped call. Ops are therefore idempotent: replaying one converges
the server to the database rather than depending on what ran before it.

Ops enqueued together all carry the RRset as it should be once the WHOLE
batch has landed, not a running prefix — so they are order-independent
too. That matters because `bulk_delete_records` builds its ops from live
rows and only removes them once the wire result comes back: reconciling
each op against the raw snapshot in isolation would have two deletes at
one name ship contradictory sets, and whichever landed last would
reinstate a value the operator deleted.

`rrset_action` (`add` / `delete_value`) is the older per-op override.
Setting it **opts an op out** of the stamping above, and it remains the
fallback for an op enqueued by a control plane that predates `rrset`. Two
callers use it: DNS pools and the Windows-cutover TTL pre-flight. Pools
opt out deliberately — a pool re-points a member as a `delete_value` plus
an `add` across two separate enqueue calls on one serial, and whole-RRset
writes would make that pair order-dependent, since the delete's set is
computed before the row is mutated.

The **agentless** drivers get the same set (#783), through
`RecordChange.rrset` rather than the wire payload — `record_ops` stamps the
op, then lifts it into the neutral `RRsetData` the drivers consume. Windows
DNS applies it as one remove-all-then-add-each-member write on both its
PowerShell paths and as an RFC 2136 `replace` on its Path A path; Route 53,
Azure DNS and Google Cloud DNS apply it on their `update` path, which
previously replaced the whole RRset with the op's single value (their
create/delete paths already read-merged and were never affected).
Cloudflare, DigitalOcean, Linode and Vultr store one row per value and share
one set of writes (`drivers/dns/_rows.py`, #1494, #7075, #7078). The rows at a
name + type are read, all pages, and compared with the wanted values in one
canonical form, because a provider does not spell a value as it was typed: host
names with or without the root dot and in any case, SRV and MX parts, TXT with
or without quotation marks, CAA values quoted or split. On create and update,
rows matching a member are kept (TTL corrected in place), missing members are
created, and then the remaining rows at that name + type are deleted, so the
name is never left empty. A CNAME holds one value, so its row is rewritten in
place. The deleted rows include one added at the provider's own console, by
design: SpatiumDDI owns the RRsets it manages, so a value it does not know is
removed on the next create or update at that name + type, as with the other
drivers that write whole RRsets. That holds whoever makes the change, an
operator or IPAM publishing an address. To keep such a value, bring it in first
with *Sync with Servers*; the zone's Drift lists them as extra on the server. The provider's own name servers at the apex
are left in place. A delete removes only the rows that hold the deleted value,
and logs any other rows it found there. Without a resolved set (`rrset=None`)
a driver changes only the op's own value.

### TSIG Authentication

All RFC 2136 updates are TSIG-signed:
```python
keyring = dns.tsigkeyring.from_text({
    self.tsig_keyname: self.tsig_secret   # stored encrypted in DB
})
update = dns.update.Update(zone, keyring=keyring, keyalgorithm=dns.tsig.HMAC_SHA256)
```

### Zone creation and `named.conf` management

The BIND9 driver runs in the DNS agent next to `named` ([DNS_AGENT.md](../deployment/DNS_AGENT.md) §1 and §3). The control plane never runs `rndc` and never copies files to the host: its driver only renders and builds the config bundle (`backend/app/drivers/dns/bind9.py`), and `reload_config` / `reload_zone` there only log.

`named.conf` is **never edited by hand** when SpatiumDDI manages BIND9. On each new config bundle the agent:

1. Renders `named.conf` and every zone file into a fresh tree under `/var/lib/spatium-dns-agent/rendered`. A new zone is a `zone` stanza in that `named.conf`, with its file under `zones/`; there is no `named.conf.spatiumddi` and no `rndc addzone`.
2. Checks the tree with `named-checkconf` and declines the whole bundle if that fails.
3. Swaps the new tree in and reloads: `rndc reconfig` for config changes and added or removed zones, then freeze / reload / thaw for zones whose file changed (a plain reload does not re-read a dynamic zone's file).
4. Reads each changed zone's serial back with `rndc zonestatus` to confirm it loaded.

Record changes do not go through this path: they reach `named` as RFC 2136 updates over loopback, signed with the TSIG key the bundle carries.

**Geo-steering views (issue #530).** GSLB pool members that carry a
*serving scope* (client CIDRs and/or a Site) render as synthesized
`view { match-clients … }` blocks — a "geo view". The driver renders
these exactly like operator split-horizon views (`ViewData` +
per-`view_name` `ZoneData`); the geo synthesis lives in the bundle
builders (`app.services.dns.pool_geo`), so the driver itself needs no
special-casing. A catch-all `spatium-geo-default` view (`match-clients
{ any; }`) renders last so non-matching clients get the default member
set. v1 steers on **resolver source IP**; ECS (RFC 7871) is a
documented future improvement. A geo view and the catch-all have no RPZ
zone of their own: the driver gives them the group's (`view_name` null,
#6081). See DNS.md §17.

### Serial Number Management

Zone serial follows `YYYYMMDDnn` format:
- On each record change via `nsupdate`, serial auto-increments (BIND handles this)
- The agent reads the serial back from `rndc zonestatus` after a reload

**Serial adoption ([#5297](https://github.com/spatiumnorth/spatiumddi/issues/5297)).** Every record op carries the control plane's serial (`target_serial`), and the agent puts it in the same RFC 2136 message as the records whenever it is later than the one named serves, so named serves exactly that serial (#2835). A change that still reaches named in several updates (one larger than about 60 KB, or a failed batch replayed one op at a time) cannot do that: named numbers each update that carries no later SOA itself, so the zone ends one or more past our serial, and there is no free serial between the updates to set explicitly. The zone-state report then moves the zone's `last_serial` up to what the group serves, so the next change is numbered from there (adopted + 1, which the agent carries into named as usual) and the zone reads in sync. For BIND9 the serial taken is the **lowest** one served across the group's servers that receive record ops (enabled, not being removed, agent-managed; a paused server counts), and only when every one of them runs an agent that reports the serial named serves (`served-serials`), has reported the zone since it last changed (`reported_at` after the zone's `modified_at`, both database time), and serves it ahead of ours in RFC 1982 terms. So a server the change has not reached yet holds the serial where it is, a server that has not reported since the change (down, or behind) does too, and a group with an older agent never adopts. A server left above the adopted serial (it took more updates than the others) is counted as **ahead** in its per-server zone-state summary (`summary.ahead`, a subset of `drift`) and the group's *Zone serials* line names it ahead, not behind. Primary zones only; an inline-signed zone serves the signed copy's serial, which signing moves on its own, and is never adopted; a primary zone of a group with views reports the rendered serial (never ahead of ours), so adoption does not apply there. The zone row is locked before it is read again, so two servers reporting at once adopt once and the serial never moves backwards. Each adoption writes a `dns.zone.serial_adopted` audit row and is bounded the way PowerDNS's is (one year of `YYYYMMDDNN` headroom; see §4.1). PowerDNS adopts per server, as described in §4.1 *Serial ownership*: its agent floors the serial itself, so any PowerDNS server ahead of ours is taken.

### BIND9 Driver Configuration

There is no driver-config dataclass, and a BIND9 server row carries no SSH, host or remote-`rndc` settings: the product has no SSH transport for DNS. The agent runs `rndc` against `named` on the same host, and takes its own settings (control-plane URL, key, state directory) from its environment (`agent/dns/spatium_dns_agent/config.py`).

### 2.5 DNSSEC — inline-signing (issue #49)

BIND9 9.16+ `dnssec-policy` inline-signing. **BIND owns + auto-rotates the
private keys**; the control plane stores only public state. The flow is
config-driven, not op-driven (unlike PowerDNS's REST sign):

1. **Control plane.** A signed zone (`DNSZone.dnssec_enabled`) carries an
   optional `dnssec_policy_id` → a `DNSSECPolicy` row (algorithm / NSEC3 /
   KSK+ZSK lifetimes). The bundle assembler stamps `dnssec_enabled` +
   `dnssec_policy_name` onto each zone and ships referenced custom policies
   in `dnssec_policies` (the built-in `default` carries no block). Both flow
   into the structural ETag, so a sign/policy change triggers a re-render.
2. **Agent render.** `named.conf` gets `key-directory "/var/cache/bind/keys"`,
   a top-level `dnssec-policy "<name>" { keys { ksk … ; zsk … ; }; nsec3param … ; };`
   per custom policy, and each signed primary zone's stanza gets
   `dnssec-policy "<name>"; inline-signing yes;`. BIND auto-generates keys in
   the key-directory and signs on load.
3. **DS + key-state report.** After a reload the agent's `collect_dnssec_state`
   runs `rndc dnssec -status <zone>` (parsed by the version-tolerant
   `_parse_dnssec_status`) + a DS computed in-process (dnspython `make_ds`,
   SHA-256) from the KSK key files — no `dnssec-dsfromkey` binary, which the
   Alpine image does not carry — and POSTs the DS rrset + per-key state to
   `/dns/agents/dnssec-state`. Only KSKs whose `.state` file says `DSState:
   rumoured` or `omnipresent` get a DS, which is BIND's own CDS rule
   (`syncpublish` in `lib/dns/dnssec.c`); a key with no `.state` file is
   included. The sync loop re-collects every 5 minutes and posts only a
   change, because those transitions happen hours after the reload. After a
   report, a manual rollover op, or a read that could not finish (`rndc`
   not answering for the zone yet, a zone with no key yet, a report the
   control plane did not take) it looks again after 20 s (checked between
   config long-polls, which hold up to 30 s, so within about a minute),
   doubling up to the 5 minutes while the zone stays unreadable, so keys BIND changes on its
   own (a re-key after the key directory was lost, a rollover) reach the
   control plane without a structural reload. A zone `rndc` cannot answer
   for is left out of the report, keeping its last reported keys, rather
   than reported as having none (#1934). The
   control plane mirrors it into `DNSZone.dnssec_ds_records` + `DNSKey` rows
   (replace-per-zone) for the operator's DS-export + key-status view.
4. **Manual rollover.** `POST .../dnssec/rollover` enqueues a
   `dnssec_rollover` op (key tag); the agent runs
   `rndc dnssec -rollover -key <tag> <zone>` and re-reports. Sign/unsign ops
   are no-ops on the BIND9 agent (the config render drives signing).

Gating: `_DRIVER_GATED_OPERATIONS` allows `dnssec_sign` on `{powerdns, bind9}`
(`dnssec_signers.SIGNING_DRIVERS`, the one list the router, zone move and the
single-signer rule all read; Technitium joined it again in #1767),
`dnssec_unsign` on the same set, and `dnssec_rollover` on `{bind9, technitium}`.

**One signer per group ([#1762](https://github.com/spatiumnorth/spatiumddi/issues/1762)).**
Keys are node-local on every agent engine — BIND9's `K*` files in the agent
state dir, PowerDNS's LMDB cryptokeys, Technitium's own key store — and the
control plane holds none of them, so two agent servers in one group serve a
signed zone with two DNSKEY sets against one published DS. BIND9 is the
sharpest case: signing is config-driven, so *every* server that receives the
bundle renders `inline-signing yes;` for a `dnssec_enabled` zone — there is no
sign op to withhold, and `is_enabled` does not stop a server receiving the
bundle. `services/dns/dnssec_signers.py` therefore counts every agent server
of a signing driver (enabled or not; agentless drivers excluded) and the
`dnssec_sign` gate refuses when there is more than one; a server joining a
group that holds signed zones is refused on every operator path (create,
move, Fleet, Copilot). Existing multi-signer zones keep rendering signed on
every server — unsigning them automatically would be its own outage — and are
surfaced instead (`dnssec_multi_signer` on the zone, the UI badge + DNSSEC
card, and the `dnssec_multi_signer` alert). The `/dnssec-state` report is
matched within the reporting server's group, and on a multi-signer group only
one server's report (the primary's, else the oldest signer's) is stored. See
[`DNS.md`](../features/DNS.md) ("One signing server per group").

### 2.6 Rate limiting (RRL) + amplification (issue #146)

Group-level `DNSServerOptions` fields flow through the standard
`ServerOptions` → `ConfigBundle` → ETag → long-poll path (so a UI change
shifts the etag and re-renders `named.conf` with no extra wake plumbing) and
land in the `options {}` block of both renderers — the agent's
`NAMED_CONF_SKELETON` (the live config; see `_render_rate_limit_block`) and
the control-plane preview template `named.conf.j2`.

- `rrl_enabled` gates a `rate-limit { responses-per-second; window; slip;
  [qps-scale]; [exempt-clients]; [log-only]; }` stanza. `log-only` is BIND's
  dry-run (count + log drops, drop nothing) for sizing the limit safely.
- `minimal_responses`, `tcp_clients`, `clients_per_query`,
  `max_clients_per_query`, `recursive_clients` each render only when set.
- `serve_stale_enabled` renders `stale-cache-enable yes;` (keep expired
  records; without it nothing stale is ever served, #6419) and `stale-answer-enable yes;`; `stale_answer_ttl`
  and `max_stale_ttl` (`stale-answer-ttl`, `max-stale-ttl`) render only while
  it is on (#3567), as does `stale_refresh_time` (`stale-refresh-time`, #3570).
  `max_recursion_queries` and `max_query_count` (`max-recursion-queries`,
  `max-query-count`; BIND 9.20.5+, below the pinned floor) render when set.
- `allow_update_forwarding` renders `allow-update-forwarding { … };` in
  `options {}` (#3570): who a secondary may forward RFC 2136 updates for to
  the primary. It is a grant, so it is empty (not rendered; BIND's own
  `none`) until an operator lists someone, and it is an address-match list, so
  the API refuses an undefined ACL or key and anything outside the grammar. A
  secondary zone carries its own list (`DNSZone.allow_update_forwarding`,
  `null` inherits); BIND refuses the clause in any other zone type, so the API
  does too. The bundle carries both keys only when set, so a group that does
  not use them keeps its etag. PowerDNS and Technitium groups, and a zone in
  such a group, refuse them.
- `ixfr_from_differences` (`yes` / `no` / `primary` / `secondary`),
  `max_journal_size` (bytes, 4096 to 1 TiB) and `notify_defer` (seconds,
  `notify-defer`, BIND 9.20.10+; the shipped image is newer) render in
  `options {}` next to `notify`, each only when set (#3576). `yes` makes named
  build IXFR journals from the diff of a reload, so external secondaries get
  IXFR rather than AXFR. Group scope only; a per-zone override is not built.
- **Every field defaults to a no-op**, so adding the feature renders
  byte-identical config for groups that haven't opted in (the bundle etag
  shifts once on upgrade, causing a single graceful `rndc reconfig`).
- BIND9-only. PowerDNS authoritative has no RRL equivalent; the planned
  answer there is a dnsdist front (#146 Phase 2 — shipped; see below). RRL
  drop counters (`RateDropped`/`RateSlipped` → `dns_metric_sample` →
  Stats-tab "RRL drops/s" line) + the default-off `dns_rate_limit_dropping`
  alert are #146 Phase 3 (shipped).

### 2.6a dnstap and per-zone statistics (issue #5974)

The bundle carries `options.dnstap` and a zone's `statistics: true` only while switched on, so other groups' bundles and ETags do not change. The agent renders `dnstap { … };`, `dnstap-output unix "/var/run/named/dnstap.sock";` and `dnstap-version none;` (only if `named -V` shows `--enable-dnstap`), and for statistics `zone-statistics none;` in `options` plus `zone-statistics full;` per selected zone. `telemetry.json` in the rendered tree records what was rendered; the agent's watcher starts and stops the Frame Streams reader from it, so a revert to the last good config and an agent restart follow too. `dnstap-output` is global and cannot change until `named` restarts, which is why the path is fixed. The metrics poller reads `/xml/v3/zones` only while a zone is selected and sends per-zone deltas in the `zones` field of `POST /dns/agents/metrics`.

### 2.7 dnsdist front for PowerDNS (issue #146 Phase 2)

PowerDNS Authoritative has no RRL, so rate limiting in front of a PowerDNS
group is an opt-in **dnsdist front** (`ghcr.io/spatiumnorth/dns-dnsdist`, Alpine
+ dnsdist) — a **separate container** that forwards to pdns:53 over the
network. **pdns never moves port** (no shared netns, no restart race): the
front owns the published `:53` and forwards to `dns-powerdns:53`.

The PowerDNS agent's `render_dnsdist_conf(opts)` compiles ONLY the operator's
rate-limit **rules** (`MaxQPSIPRule` + `TCAction`/`DropAction`,
`dynBlockRulesGroup:setQueryRate`) from the group's `dnsdist_*`
`DNSServerOptions` into a shared `dnsdist-rules.conf`. The front container's
entrypoint composes those rules onto its env-driven base (`setLocal(:53)` +
`newServer({address=$DNSDIST_BACKEND})`), `--check-config`-validates, and
(re)starts dnsdist on rule-file change (dnsdist has no clean full-config hot
reload). With dnsdist disabled the rules file is absent and the front runs as
a plain pass-through — so the per-group toggle is decoupled from the deploy
and can't break pdns. Default-off; deploy via the `dns-powerdns-with-dnsdist`
compose profile. **docker-compose only for now** — the k8s/appliance front (a
dnsdist Deployment fronting the hostNetwork pdns DaemonSet) is a follow-up.

**Real client address through the front (#4576).** By default pdns sees every
query as coming from the front's address, so `ALLOW-AXFR-FROM`,
`ALLOW-DNSUPDATE-FROM` and the query log all name the front. Opt in to PROXY
protocol v2 by setting `PDNS_PROXY_PROTOCOL_FROM` in `.env` to the front's
address or the compose network's CIDR (`docker network inspect
<project>_spatiumddi`; a single IP is safest, a CIDR trusts every container on
that network, and a hostname is resolved once, when pdns.conf is rendered).
The one variable does both halves: the pdns agent writes
`proxy-protocol-from=<value>` and the front's `newServer` gets
`useProxyProtocol=true`. They must go together. A pdns trusting the front
drops headerless queries from it, and a front sending headers to a pdns that
is not expecting them is dropped as well, so recreate both containers after
changing it. Clients not in the trusted list still reach pdns directly with
plain DNS. Unset (the default) = unchanged behaviour. The front's own health
check queries `spatium-healthcheck.invalid.` every 5 s
(`DNSDIST_CHECK_NAME` / `DNSDIST_CHECK_INTERVAL`) instead of `. NS` every
second, so it no longer fills the query log. Compose has no fixed address for
the front, which is why this is not on by default.

---

**Unparseable records are skipped, not fatal (#2510).** Each stored record is checked with dnspython before it is written to the zone file. A row whose rdata does not parse (for example a CAA without a tag, or an MX with extra tokens, stored before the API refused them) is left out, because one such line makes `named-checkzone` refuse the whole zone. The rest of the zone renders, and every skipped record is named (zone, owner, type, value) in a `partial apply:` config-apply error on the server and in the `zone_record_unparseable_skipped` log line. Editing the row to valid rdata clears it on the next apply.

### 2.8 Catalog zones (RFC 9432) — producer only ([#3764](https://github.com/spatiumnorth/spatiumddi/issues/3764))

When `DNSServerGroup.catalog_zones_enabled` is on, the group primary's bundle carries `catalog: {"mode": "producer", "zone_name", "members"}` and the agent renders `zone "<catalog>" { type master; file "…"; allow-transfer { any; }; notify yes; };` plus an RFC 9432 zone file (SOA + NS `invalid.` + `version "2"` + one SHA-1-hashed PTR per primary zone). Flat render only: a group with views renders no catalog. Every other member's bundle carries `catalog: null`, because every agent already gets every zone in its own bundle; a member that also consumed the catalog held each zone twice, and named refused the next `rndc reconfig` ("zone … already exists"), its revert too. A `mode: "consumer"` block, which only a control plane older than #3764 sends, is ignored with a `bind9_catalog_consumer_ignored` warning and renders exactly what no catalog renders.

The catalog is for BIND secondaries outside the group. They point `catalog-zones { zone "<catalog>" default-masters { <primary IP> key "<group key>"; } in-memory yes; };` (plus a `type secondary` stanza for the catalog zone) at the primary; `default-masters` takes addresses only. Member transfers need a key the group grants, normally the group key, because member zones keep the options-level `allow-transfer` (#734). No NOTIFY reaches them (the only NS is `invalid.`), so they follow the catalog's 24 h refresh or `rndc refresh`. `agent/dns/tests/live_catalog_producer_check.py` runs the producer config and catalog zone through the image's real `named-checkconf` / `named-checkzone` in CI. See [`DNS.md` §1](../features/DNS.md).

## 3. Windows DNS Driver

Located at [`app/drivers/dns/windows.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/windows.py). Class: `WindowsDNSDriver`. Two capability tiers coexist on the same driver class; which one applies at runtime depends on whether `DNSServer.credentials_encrypted` is set.

### 3.1 Path A — RFC 2136 (no credentials)

| Operation | Mechanism | Notes |
|---|---|---|
| Add / update / delete record | RFC 2136 via `dnspython` (`dns.update.Update`) | TSIG-signed when configured, unsigned when allowed. |
| Zone record pull | AXFR via `dns.query.xfr` + `dns.zone.from_xfr` | Requires AXFR ACL on the Windows zone. |
| Create / delete zone | Not available in Path A | Zones must be created in Windows DNS Manager (or via Path B when credentials are set). |
| Rendering (`render_server_config`, etc.) | Returns empty string | SpatiumDDI does not write named.conf-style config for Windows DNS. |
| `reload_*` | No-op | AD replication handles zone propagation across DCs. |

Supported record types: `A`, `AAAA`, `CNAME`, `MX`, `TXT`, `PTR`, `SRV`, `NS`, `TLSA`, `CAA`, `SSHFP`, `NAPTR`.

### 3.2 Path B — WinRM + PowerShell (credentials required)

Activated when `DNSServer.credentials_encrypted` is set. Record writes then go over WinRM instead of Path A.

| Operation | Mechanism | Notes |
|---|---|---|
| List zones | `Get-DnsServerZone \| Where { -not $_.IsAutoCreated }` | Feeds the group-level "Sync with Servers" step 1. |
| Create zone | `Add-DnsServerPrimaryZone -Name <n> -ReplicationScope Domain -DynamicUpdate Secure`; `-ZoneFile` when that reports 9901 (not a domain controller). Primary only: other types are refused (#6170). | Guarded by a strict `Get-DnsServerZone -ErrorAction Stop` probe: only Win32 9601 (zone does not exist) reads as absent, so access-denied and other probe failures fail the op instead of passing as converged (#1537). An existing zone, or a lost create race (Win32 9609), is success. |
| Delete zone | `Remove-DnsServerZone -Name <n> -Force`, only if the server holds it as Primary (#6164). For a forward, stub or secondary zone in SpatiumDDI, also only if that primary zone holds nothing but its apex SOA and NS (#7388); what is left is named in the delete's answer and audit row | Same probe — no-op when the zone is already absent (9601, including a zone that vanishes between probe and remove). |
| Pull records | `Get-DnsServerResourceRecord -ZoneName <n>` | Sidesteps AXFR ACLs on AD-integrated zones. Returns JSON that the driver normalises into `RecordData`. |
| Test connection | `(Get-DnsServerSetting -All).BuildNumber` | Cheap probe used by the `POST /dns/test-windows-credentials` endpoint and the UI's Test button. |
| Record writes | `Add-` / `Remove-DnsServerResourceRecord`, batched per zone | See below for TXT, NAPTR, CAA, SSHFP, TLSA and the apex NS. |

**Writes never leave less than they found (#6163).** A write reads the records at `(name, type)`, removes them and adds the new set; if an add is refused it removes what it added and puts the old records back, then reports the failure.

**Types the cmdlets cannot carry** live in [`drivers/dns/_windows_rrset.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/_windows_rrset.py), verified on Windows Server 2025:

* `Get-DnsServerResourceRecord` returns only the **first string** of a TXT record, so TXT is read with `Resolve-DnsName` against the server itself; if the answer count does not match, the names are marked partial and never overwritten (#6166).
* `-DescriptiveText` takes one string of at most 254 bytes. Longer TXT and NAPTR are added with `dnscmd /RecordAdd` and removed with `Remove-DnsServerResourceRecord -Name -RRType` (piping the records into `Remove-` silently does nothing for them).
* CAA, SSHFP and TLSA are added with `-Type <n> -RecordData <hex>` and read back from the raw record data (#6167).
* The apex NS set is only added to, and a deleted value removed, never the last one (#6156).
* A single-label target is qualified against the zone before writing (#6162).

### 3.3 Credentials

Fernet-encrypted JSON dict, same shape as Windows DHCP:

```json
{
  "username": "CORP\\spatium-dns",
  "password": "…",
  "winrm_port": 5986,
  "transport": "ntlm",
  "use_tls": true,
  "verify_tls": true
}
```

Required security group for the service account: `DnsAdmins` on the domain (or a delegated group with equivalent rights). See [WINDOWS.md](../deployment/WINDOWS.md).

### 3.4 Driver registry classification

In [`app/drivers/dns/__init__.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/__init__.py):

```python
AGENTLESS_DRIVERS: frozenset[str] = frozenset(
    {"windows_dns", "technitium_api", "cloudflare", "route53", "azure_dns",
     "google_dns", "digitalocean", "hetzner", "linode", "vultr"}
)
```

Agentless drivers don't emit a `ConfigBundle`; the API's `record_ops.enqueue_record_op` short-circuits them and calls `apply_record_change` directly instead of queueing for a co-located agent. The cloud-hosted DNS providers (§4A) joined this set in issue #37 (Cloudflare, Route 53, Azure DNS and Google Cloud DNS; of these only Route 53, Azure DNS and Google Cloud DNS import a provider SDK, Cloudflare calls its HTTP API through `httpx`) and issue #327 (the token-only tier: DigitalOcean / Hetzner / Linode / Vultr).

### 3.5 Write-through pattern

Zone CRUD is pushed through the Windows server **before** the SpatiumDDI DB commit:

```python
await _push_zone_to_agentless_servers(db, zone, op="create")
await db.commit()
```

If the push fails, the 502 response prevents the DB commit — the Windows DNS state and SpatiumDDI state stay consistent. Record ops follow the same pattern via the agent-side op queue for agented drivers and direct calls for agentless.

**Zone create / delete converge on retry (#1537).** Because a multi-server push can fail partway (the DB rolls back, servers already done are not), the agentless drivers treat the end state as success: a zone create that finds the zone already there, and a zone delete that finds it already gone, return normally. Only the provider's own "exists" / "not found" signal counts, never auth, throttling or 5xx errors: Windows Win32 9609 / 9601; Cloudflare error code 1061 on create, confirmed by a name lookup scoped to the configured `account_id` (Cloudflare also returns 1061 when a different account holds the domain), and an empty scoped lookup or HTTP 404 on delete; Route 53 a hosted zone carrying this zone row's deterministic `CallerReference` on create (a same-named zone SpatiumDDI did not create is refused with a 409, never adopted) and `NoSuchHostedZone` on delete; Azure a create-only PUT (`If-None-Match: *`, 412 = exists) and 404 on delete; Google Cloud DNS a public managed zone of that `dns_name` in the zone list, or HTTP 409 on create with one visible, and 404 on delete; Technitium API `Zone already exists: <zone>` on create and `No such zone was found` on delete; Hetzner HTTP 404 on delete; DigitalOcean HTTP 404 carrying `{"id": "not_found"}`, Linode HTTP 404 carrying its `errors` envelope or a domain absent from the account's `X-Filter`ed domain list, and Vultr HTTP 404, all on delete (#1889). DigitalOcean, Linode, Vultr and Hetzner look the zone up in the account after a refused create ([#7114](https://github.com/spatiumnorth/spatiumddi/issues/7114)); the refusal's words alone are not taken, as they can mean another customer's account.

**Zones created outside the zone endpoints (#1771).** A DNS import commit queues the zone's create for the group's agentless servers the same way an auto-created reverse zone does (#1932): marked in the importing transaction, sent after the commit and ahead of the imported records. Sync with Servers' "push missing zones" step is skipped when the server's zone list could not be read (the error is reported), and a zone the server already held is not counted as pushed.

**Retiring an auto reverse zone deletes only what SpatiumDDI created ([#1771](https://github.com/spatiumnorth/spatiumddi/issues/1771)).** `dns_zone.agentless_created_server_ids` lists the agentless servers where the provider create *reported a change*. A same-named zone the operator already had there (Technitium adopts an empty one, a cloud provider refuses a foreign one) is not listed. Retiring the zone with its subnet, or purging it from the Trash, sends `delete` only to the listed servers; every other server keeps its copy. Zones created before the column existed have no list, so they are treated as not ours: retiring one deletes nothing at the provider, and a leftover zone there has to be removed by hand. A zone delete the operator asks for explicitly is sent to every server, subject to the delete check below.

**A zone that is at the provider already ([#7080](https://github.com/spatiumnorth/spatiumddi/issues/7080)).** Azure, Cloudflare, Google, DigitalOcean, Linode, Vultr and Hetzner take over a same-named zone on create only when it holds no records (apex NS and SOA do not count), or when a zone move reaches SpatiumDDI's own copy through another server of the same account; otherwise the create is refused with a 409 that names *Import existing zones*. The background create (imports, auto reverse zones) reads that refusal as "the zone is there" and writes records into it. Their zone delete, and Route 53's, is refused while the zone holds a record SpatiumDDI does not have, so neither *Delete permanently* nor the nightly purge destroys it. All of them check before anything is touched, and the refusal names the records. Route 53 and Google do not delete a zone that holds records, so after that check SpatiumDDI removes its own records and then the zone ([#7306](https://github.com/spatiumnorth/spatiumddi/issues/7306)); Route 53 also refuses up front a zone it is signing with DNSSEC, where the credentials can read that (`route53:GetDNSSEC`). If the zone delete still fails after the records are gone, the error says so: restore the zone from the Trash if it is there, then use *Sync with Servers*. A cloud import does not queue a create for the server it read the zone from. Windows adopts a same-named zone whoever created it. Technitium (agentless) adopts only an empty Primary (§4C), and the agent-managed Technitium driver adopts a same-named zone only if it is in its own ledger of zones it created, carries the owner marker (the comment `managed by SpatiumDDI agent` on the apex SOA, stamped on every Primary the agent creates and, as a self-heal, on a ledger zone that lacks it; it survives a lost state dir; Secondary / Stub / Forwarder zones rest on the ledger alone), or `TECHNITIUM_ADOPT_EXISTING_ZONES=true` is set on the agent; otherwise the zone is left untouched and reported as a refused zone (#1775).

`apply_zone_change` returns whether it changed anything (`False` = already in the requested state; a driver returning `None` counts as a change). `_push_zone_to_agentless_servers` compensates only the servers it changed, so a partial failure never deletes a zone the create merely found, nor re-creates one the delete found already gone; those servers are named in the error as "Left as found".

### 3.6 Shared AXFR helper

[`drivers/dns/_axfr.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/_axfr.py) extracts the AXFR → `RecordData` logic used by both BIND9 and Windows Path A. Filters SOA + apex NS; absolutises CNAME / NS / PTR / MX / SRV targets.

### 3.7 Batched WinRM dispatch

Record CRUD against a Windows DNS server used to round-trip WinRM **per record** — a 40-record Sync DNS took 2-3 minutes of wall time. The driver now ships one PowerShell script per zone-chunk with every op inside: each chunk does every op server-side with a per-op `try / catch` and returns a JSON result array so one bad record doesn't abort the batch.

**Driver surface.** New plural method on the ABC:

```python
class DNSDriver(ABC):
    async def apply_record_changes(
        self, server: Any, changes: Sequence[RecordChange]
    ) -> list[RecordChangeResult]:
        """Apply many record changes in as few round trips as possible.

        Default impl calls apply_record_change in a loop — BIND9
        inherits it. Windows overrides with a real batch."""
```

BIND9 + any future driver gets the plural interface for free via the default loop.

**Windows batch sizing.** `pywinrm.run_ps` ships a script as UTF-16-LE → base64 → `powershell.exe -EncodedCommand <b64>`, a **single CMD.EXE command line capped at ~8191 chars by Windows**, about 2 900 characters of script (#426). The DNS driver packs `_WINRM_MAX_BATCH_OPS = 25` record sets into each script whatever its size, and a script over `MAX_ENCODED_COMMAND` (7800, in [`drivers/_winrm.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/_winrm.py)) is handed to PowerShell on **stdin** instead (`stdin_if_too_long`), so a long zone name, a name with many values or a long TXT is never refused for its size. Windows DHCP still packs its batches under the command-line budget.

**Script layout.** One invocation carries data-only JSON with short keys (`i/op/z/n/t/v/ttl/pr/w/p`) and a single dispatch wrapper:

```
$ErrorActionPreference='Continue'
$p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64>'))
$r = @()
($p | ConvertFrom-Json) | % {
    $e = [ordered]@{change_index=[int]$_.i; ...; ok=$false}
    try {
        $ze = [bool](Get-DnsServerZone -Name $_.z -EA SilentlyContinue)
        if ($_.op -eq 'delete') { ... }
        elseif ($_.op -eq 'create' -or $_.op -eq 'update') {
            switch ($_.t) { 'A' { ... }; 'AAAA' { ... }; 'CNAME' { ... }; ... }
        } else { throw "Unsupported op" }
        $e.ok = $true
    } catch { $e.error = "$($_.Exception.Message)" }
    $r += (New-Object PSObject -Property $e)
}
$r | ConvertTo-Json -Compress -Depth 3
```

`$ErrorActionPreference = 'Continue'` ensures a per-op `throw` doesn't abort the enclosing script; the try/catch per op records the error into the result array. Chunk-wide script errors (syntax, base64 decode) still raise from `_run_ps` and propagate to the caller.

**Lifting the ceiling — pypsrp.** Future upgrade path: swap `pywinrm` for `pypsrp`. PSRP uses the WSMan Runspace protocol instead of CMD.EXE and removes the 8K limit entirely — would yield ~100 ops/batch on the same envelope settings. Tracked as a TODO comment in [`drivers/dns/windows.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/windows.py).

**RFC 2136 path — `asyncio.gather`.** The 2136 write path is cheap per-op but was still serial. Record ops now run in parallel via `asyncio.gather`; no batching needed because the dnspython update framing is already compact.

**Dispatch.** `enqueue_record_ops_batch(db, zone, ops)` in [`services/dns/record_ops.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dns/record_ops.py) groups pending ops by zone and calls `apply_record_changes` once per group. Zone serial bumps once per batch instead of N times. **State-aware commit**: the caller zips through the returned op rows and keeps the DB row only when the op came back `state == "failed"` — a server rejected the delete, so the record is still published and reporting "deleted" would leave a zombie the next "Sync with server" pulls back. Every other outcome deletes locally: `applied`, `pending` (agentless: the provider is called after the commit, #1539, and a refusal is retried from the op row), `pending` (agent-based — the agent applies it on its next long-poll; gating on `applied` here was the #950 / #962 defect, which reported every agent-side delete as failed) and `None` (no enabled server in the group to push to — DB-only cruft, #623; a group that merely lacks the `is_primary` flag still writes through the server its election would pick, #2276).

**Results.**

| Path | Before | After |
|---|---|---|
| Sync DNS / 40 records | ~3 min | ~5 s |
| Bulk delete / 80 records on one zone | 80 HTTP calls | 1 HTTP call, a handful of length-packed WinRM round trips |

---

## 4. PowerDNS Driver

> **Known issues in 1.0.0:** the agent does not delete a zone from PowerDNS when it leaves the bundle ([#4564](https://github.com/spatiumnorth/spatiumddi/issues/4564)), so the "Delete zone" row in §4.1 does not hold yet, and views are merged into one zone ([#4565](https://github.com/spatiumnorth/spatiumddi/issues/4565)). See [DNS.md §0](../features/DNS.md) for the workarounds.

Located at [`app/drivers/dns/powerdns.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/powerdns.py). Class: `PowerDNSDriver`. Shipped in issue #127.

PowerDNS is a second authoritative driver running side-by-side with BIND9. It is **agent-managed** the same way BIND9 is — there is one DNS agent per server, the agent owns the local PowerDNS daemon (`pdns_server`), and the control plane never opens a connection to PowerDNS directly. The agent talks to PowerDNS's REST API on `127.0.0.1:8081`; the control plane talks to the agent through the existing long-poll `/config` channel.

The shipped image (`ghcr.io/spatiumnorth/dns-powerdns`) bundles `pdns 5.0.x` with the `pdns-backend-lmdb` backend. **Upgrading this image across the 4.x → 5.x boundary migrates the LMDB schema one way** — see §4.9. LMDB is a single-file embedded zone store — no external Postgres, no shared credentials, full operational symmetry with BIND9's "zone files on local disk" model. A `gpgsql`-backend image variant is on the Phase 5+ wishlist for operators who want PowerDNS-pod-replicas-against-shared-Postgres HA, but is not the default.

### 4.1 Update Strategy: REST API (never daemon restart)

| Operation | Mechanism | Notes |
|---|---|---|
| Add / update / delete record | `PATCH /api/v1/servers/localhost/zones/<zone>` rrset patch | Idempotent; one HTTP call per rrset. **The control plane owns the serial** (#1965): every op carries `target_serial`, and the agent REPLACEs the apex SOA in the same PATCH with that serial. PowerDNS must not edit it, so a zone has `SOA-EDIT-API` empty (see *Serial ownership* below). A secondary zone's SOA is the transfer's and is never written. After a change that moved the serial of a primary (kind Master) zone the agent also queues a NOTIFY (`PUT .../zones/<zone>/notify`, #1967). |
| Create zone | `POST /api/v1/servers/localhost/zones` | LMDB row created; available to query immediately. A primary is created with `soa_edit_api: ""`; a new secondary is then asked to transfer at once (`PUT .../axfr-retrieve`) instead of at the next refresh cycle. |
| Delete zone | `DELETE /api/v1/servers/localhost/zones/<zone>` | Sent for a zone the agent manages once the bundle no longer carries it (#4564): a zone deleted or moved to another group, a zone converted to `forward`, a secondary left without primaries, a switched-off catalog zone, and every zone of the group a moved server left. LMDB row removed, with the zone's records, keys and metadata; a 404 counts as done. See *Zone removal* below. |
| Reconcile zone (full sync) | `GET .../zones/<zone>`, then one `PATCH` that `DELETE`s rrsets absent from the bundle and `REPLACE`s every rrset it carries (a `POST .../zones` for a zone PowerDNS does not have yet) | Runs on agent start and every structural change. Verdict is per zone: a zone whose data PowerDNS refuses (400/409/422) keeps what it held and is reported as a degraded apply (`reverted`, with PowerDNS's reason), every other zone is still served, and nothing is rolled back. Identical records in one rrset are sent once (#1379). The absent-rrset sweep never touches the apex SOA/NS or DNSSEC types, and skips zones with a dynamic-update ACL (#1380). A primary zone's apex NS is rendered like the SOA (#1985), by the BIND9 renderer's rule: the zone's own apex NS records, else its Primary NS when it can resolve, else the `ns1.<zone>` placeholder. PowerDNS makes no apex NS itself and a BIND9 secondary refuses a zone without one. The placeholder carries no loopback glue: a BIND9 secondary only warns about an in-zone NS with no address. A record op that deletes the zone's last apex NS sends a REPLACE with the default instead, so the zone never serves without one. |
| Online DNSSEC sign | `POST .../zones/<zone>/cryptokeys` (KSK + ZSK) + `PUT .../zones/<zone>/rectify` | Idempotent — re-sign skips when keys exist. No `PRESIGNED` metadata (see §4.5). |
| Online DNSSEC unsign | `DELETE .../cryptokeys/<id>` per key | Same idempotent shape. |
| Catalog zone (RFC 9432) producer | Render apex SOA + NS + `version` TXT + per-member SHA-1-hashed PTR via the same rrset PATCH path | Producer-only; consumer mode is not wired up in the agent (Phase 5 polish). |
| **Full daemon restart** | ❌ NEVER for normal operations | Only for: image bump, zone-storage backend swap (LMDB → gpgsql). |

**Serial ownership, and NOTIFY / transfers (#1965, #1967, #1968).** Verified against `pdns-auth` 5.0.7.

- *PowerDNS rewrites a serial unless told not to.* A zone created through the API without `soa_edit_api` gets `SOA-EDIT-API: DEFAULT`, which rewrites the serial of every change made through the API (below `YYYYMMDD01` it becomes `YYYYMMDD01`, otherwise serial + 1). The zone then never serves the control plane's serial, an SOA-only edit can be served under a serial a secondary already holds, and `GET .../server-state` never reads in sync. So the agent creates a primary with `soa_edit_api: ""` and, on a zone that still carries `DEFAULT`, clears it (`PUT .../zones/<zone>` with `{"soa_edit_api": ""}`, the metadata `DELETE` is refused with 422) before the first PATCH. PowerDNS then stores exactly the serial it is sent, **including a lower one**, so the floor below is the agent's job. The catalog zone keeps `DEFAULT`: its serial is the agent's own timestamp, not the control plane's.
- *A serial is never sent lower than the one served (RFC 1982).* Before a reconcile REPLACEs a primary's SOA, the agent reads the served one. If the control plane's serial is later it is sent as is. If not, and the Primary NS / Admin Email / timers are unchanged, the served SOA stays (nothing to publish, so no serial creep per reconcile). If they differ, which is the first reconcile after the upgrade from a build that served PowerDNS's own default SOA, the served serial + 1 is sent so a secondary sees a change. A record op whose `target_serial` the zone already reached (an op made before the control plane adopted the served serial) moves the zone to the served serial + 1 and NOTIFYs, in the same PATCH: leaving the SOA alone would publish the change under a serial the secondaries already hold, and they would never transfer it. Only when PowerDNS already serves exactly the rrset the op asks for (a retried op, or one a reconcile beat) is the SOA left alone. The agent reports the serial it actually reached, and the control plane moves `last_serial` forward to a serial a **PowerDNS** server reports ahead of it (forward only, primary zones only, audited as `dns.zone.serial_adopted`; a zone created at 0 and first served at the agent's placeholder 1 is adopted without an audit row), so the next bump starts above what the server holds. The served serials are reported after every structural apply **and after the apply at agent start** (the cached bundle, as after a slot upgrade), retried at the top of each poll until a report lands (at most 10 polls), so the upgrade's floored serials are adopted within a poll or two rather than at the group's next structural change. The one-time effect of the upgrade is therefore a serial that moves forward by one past what PowerDNS served; it never goes backwards.
- *`primary=yes` and `secondary=yes`* are rendered in `pdns.conf` (both the agent's and the control-plane mirror). With `primary=no`, the default, PowerDNS sends no NOTIFY at all, whatever a zone's kind and `ALSO-NOTIFY` say; with `secondary=no` it never refreshes or transfers a `Slave` zone, which answers REFUSED for everything in it. The file is read at start, so the upgrade restarts PowerDNS once. NOTIFY otherwise goes out on PowerDNS's own cycle (`xfr-cycle-interval`, 60 s); the explicit `/notify` and `/axfr-retrieve` calls make it seconds. Both are best-effort. A secondary's serial is its primary's, so `server-state` never compares it with `last_serial`: on PowerDNS (which reports what it serves) a secondary is in sync once it serves a transferred serial and not while it reports 0 (nothing transferred, REFUSED); on BIND9, which reports the bundle's serial, a secondary that has reported reads in sync, as it always has. After `PUT .../axfr-retrieve` PowerDNS transfers straight away with no SOA query first; its own SOA checks then come on the `xfr-cycle-interval` (60 s) tick once the primary SOA's refresh has elapsed since the last check, so the first one lands between `refresh` and `refresh` + 60 s after the transfer.
- *Who may transfer.* PowerDNS answers an AXFR only to `allow-axfr-ips` (loopback, left at its default), a zone's `ALLOW-AXFR-FROM` subnets, a TSIG key named in its `TSIG-ALLOW-AXFR`, or an address it notified seconds earlier. So the agent writes both metadata kinds on every zone, from the source BIND9's `allow-transfer` is rendered from (#734): the zone's `allow_transfer` when set, else the server options'; `any` becomes `0.0.0.0/0` + `::/0`, and `key <name>` grants that TSIG key (imported into pdns first). A key the list does not name is **not** granted ([#4568](https://github.com/spatiumnorth/spatiumddi/issues/4568)), unlike on BIND9: PowerDNS signs every outgoing NOTIFY for a zone with the first key in its `TSIG-ALLOW-AXFR` (`send-signed-notify`, on by default), and a secondary that does not hold that key rejects the NOTIFY and catches up only at its SOA refresh. The control plane does not need the grant, since it never signs a transfer from a PowerDNS server. PowerDNS has one NOTIFY key per zone, not per target, so a zone that names a key is NOTIFY-ed signed to every target: give each of its secondaries the key, or grant them all by address. `ALLOW-AXFR-FROM` has no negation and no named ACLs: a named ACL or an unknown key is dropped (narrower), and a negated entry drops **every** address grant for the zone (dropping only it would widen the rest) — both logged. Without this a secondary on another host was NOTIFY-ed and then REFUSED (`NOTAUTH`) at its transfer; verified against a BIND 9.20 secondary.
- *An address-only secondary is not NOTIFY-ed, on either engine* ([#4671](https://github.com/spatiumnorth/spatiumddi/issues/4671)). An address in `allow_transfer` grants a transfer and nothing else. NOTIFY goes to the zone's NS records and to its explicit `also_notify` list, and neither driver derives targets from `allow_transfer`: BIND9 renders `also-notify` from `also_notify` only, and the PowerDNS agent writes `ALSO-NOTIFY` metadata from the same list, on a zone it keeps kind `Master` so it notifies at all (#1523). A secondary allowed by address that is not an NS of the zone follows the SOA refresh timer unless its address is also listed in the zone's (or server options') **Also Notify**. Deriving targets from `allow_transfer` was rejected: it holds prefixes, `any`, negations and key grants that name no host, and a prefix would NOTIFY every address in it.
- *What PowerDNS accepts as a secondary.* `secondary=yes` does not enable `autosecondary`: a NOTIFY for a zone this server does not hold is refused and creates nothing, and a NOTIFY for a `Slave` zone from anything but its primaries is refused (`which is not a primary`). Verified against pdns-auth 5.0.7.
- *Adopting a served serial is bounded.* The control plane adopts a reported serial only up to one year of `YYYYMMDDNN` above the later of its own serial and today's `YYYYMMDD00`, and never into the last such stretch of the signed 32-bit `last_serial` column, so a wrong or compromised agent cannot push the zone to where the next bump overflows (`dns_zone_serial_adoption_refused` is logged instead).

**Zone removal (#4564).** The reconcile creates and updates; removal is a separate pass with its own rules, because a deleted zone cannot be brought back from the agent's side.

- *What may be deleted.* Only zones in the agent's ledger (`pdns-managed-zones.json` in the agent state dir, so it survives a restart): every zone the agent created or reconciled from a bundle. A zone made behind the agent (`pdnsutil create-zone`) after the ledger exists is never in it and is never touched. A ledger that exists but cannot be read or parsed is not a first run: it counts as empty, so nothing is deleted or adopted on its strength (a zone the bundle names is claimed again by the next reconcile).
- *The first run adopts what is there.* A state dir with no ledger (an agent upgraded from a build without one) records every zone PowerDNS holds at that moment, so the zones orphaned before the upgrade are removed too. This is safe to assume because the daemon is the agent's own: its API listens on loopback inside the container behind a key only the agent holds, and writing zones with `pdnsutil` is unsupported (below). **The first run after the upgrade therefore removes every zone on the PowerDNS server that SpatiumDDI does not manage, including any created there by hand.** A zone that was nevertheless made by hand before the upgrade, and is not in SpatiumDDI, is removed with the orphans; create it in SpatiumDDI first to keep it.
- *When.* Only after an apply whose reconcile attempted every zone of the bundle, and only once the control plane has confirmed that bundle is its current one in the same poll (a 200 that applied or matches the live structure, or a 304 for the live bundle). An agent serving its cached bundle while the control plane is unreachable deletes nothing, nor does one that reverted to the last-known-good, nor one whose bundle carries no zone list at all. An explicit empty zone list is a real answer (a group with no zones), but it is **held** like any pass that would delete every managed zone: nothing is deleted, the ledger is unchanged, the server row shows a warning (`holding deletion of all N managed zones; the bundle carries none`), and removal resumes once a later bundle carries a zone. A ledger holding one zone that the bundle drops counts as "all". Deleting only some zones is never held. `PDNS_ALLOW_EMPTY_RETIRE=1` in the agent env lets the pass empty the server.
- *What is kept.* A zone PowerDNS refused data for is still in the bundle and stays. A delete PowerDNS refuses keeps the zone in the ledger and is retried on the next confirmation. Each removal is logged (`powerdns_zone_retired`).
- *Nothing else to update.* The dnsdist front forwards every query to `pdns_server` and holds no per-zone state, and the catalog zone's member list comes from the same bundle, so a removed zone leaves both with the apply that dropped it.

The agent never reads `pdns.conf` to figure out what to do — it queries PowerDNS over REST and reconciles against the `ConfigBundle` shipped from the control plane. This is the same conceptual loop as the BIND9 driver, but the wire protocol is HTTP+JSON instead of RFC 2136+rndc.

> ⚠️ **Never write zones with `pdnsutil` against a running daemon** (issue #132).
> `pdnsutil` writes straight to LMDB, behind `pdns_server`'s back.
> `pdns_server` caches the set of zones it is authoritative for
> (`zone-cache-refresh-interval`, default **300 s**), so a zone created
> after startup by `pdnsutil` is missing from that cache and the daemon
> answers as **non-authoritative** — the records are genuinely in the
> database and `dig` still returns nothing, with no error anywhere.
> `pdns_control purge` does *not* help: it flushes the query/packet
> cache, not the zone cache. Reproduced identically on 4.9.5 and 5.0.5.
>
> Writes through the REST API go through `pdns_server` itself, so the
> zone cache updates as a side effect and the zone is served immediately
> — no purge, no `rediscover`, no restart. That is why every write path
> in the agent is REST, and why the `agent-e2e.yml` DNSSEC smoke was
> rewritten onto the API in #132 (it had driven `pdnsutil`, and had
> therefore never passed since the day it was added).
>
> `pdnsutil` remains fine for **read-only** inspection (`list-zone`,
> `show-zone`) — which is exactly what makes it useful as a failure
> diagnostic: if `list-zone` shows a record that `dig` won't return,
> you are looking at this cache.

### 4.2 PowerDNS API key

PowerDNS gates its REST API with a static API key (`api-key=...` in `pdns.conf`). The container's entrypoint generates a key on first boot into **`/var/lib/spatium-dns-agent/pdns-api.key`** (mode `0600`, owned `spatium:spatium`) and the agent renders it into `pdns.conf` on every config sync. **Operators never touch this key.**

The key **persists** in the agent state dir — the entrypoint only generates when the file is absent (`if [ ! -f "$API_KEY_FILE" ]`), so it survives container restarts and is stable for the life of the volume. The agent's `_load_or_generate_api_key` reads the same path and refuses to overwrite a file it cannot read, rather than silently minting a second key while `pdns_server` is already running with the first (issue #253). Anything that needs to talk to the local API — including the `agent-e2e` DNSSEC smoke — reads that file rather than inventing a key.

The control plane has no knowledge of the API key — the trust boundary is between the agent and its co-located PowerDNS daemon, not between the control plane and PowerDNS.

### 4.3 Capabilities

```python
class PowerDNSDriver(DNSDriver):
    @classmethod
    def capabilities(cls) -> dict[str, Any]:
        return {
            "alias_records": True,         # CNAME-at-apex via PATCH
            "lua_records": True,           # global enable-lua-records=yes in pdns.conf
            "dnssec_inline_signing": True, # online sign / unsign / re-sign
            "catalog_zones": "producer-only",  # consumer not wired up in the agent
            "views": False,                # pdns-auth has no views; refused by the API (#4565)
            "rpz": False,                  # authoritative-only — RPZ is a recursor feature
        }
```

`alias_records: True` and `lua_records: True` are PowerDNS-only: the `ALIAS` / `LUA` record types are gated server-side by the API's `_DRIVER_GATED_RECORD_TYPES` map to `{powerdns}`, so creating them against a non-PowerDNS group returns 422 with a remediation message ("move to a PowerDNS-only group"). Online DNSSEC sign/unsign is no longer PowerDNS-only — BIND9 ships inline-signing via `dnssec-policy` (§2.5), so `_DRIVER_GATED_OPERATIONS` allows `dnssec_sign`/`dnssec_unsign` on both `{powerdns, bind9}` (and `dnssec_rollover` on `{bind9}`); only the *mechanism* differs (PowerDNS signs online via REST, BIND9 via config-driven inline-signing).

**Views (#4565).** `views: False` is enforced, not advisory: the API reads it for every driver and refuses a view, a view-scoped zone or record, and a server joining a group that has views (see [DNS.md §2](../features/DNS.md)). BIND9 is the only driver that returns `True`. A bundle can still carry views for a group that held them before the refusal, and the agent's rule for it is fixed (`_resolve_view_copies`): the bundle ships one copy of a zone per view it renders in, and PowerDNS holds one zone per name, so

- copies that render the same payload are one zone, reconciled once and served to every client;
- copies that differ are reduced to the rrsets identical (name, type, TTL, records) in every copy and sent as one zone, so no client is answered from another view's data and the reconcile sweeps what an earlier merged render left. The zone is named in `refused_zones()` as `"<zone> views: …"`, and the apply is reported as partial, like a zone PowerDNS itself refused. It is also left out of the zone-state report, so it never reads converged.

`powerdns_views_unsupported` is logged on every render of such a bundle. Removing the views, or making the zone the same in each, clears it on the next render.

### 4.4 LUA records

LUA records are PowerDNS's mechanism for computed responses — geo-routing, weighted answers, conditional `pickrandom` / `ifportup` / `createReverse` snippets. The frontend exposes a `<textarea>` for the LUA value when the operator selects record type `LUA`; the agent renders the global `enable-lua-records=yes` into `pdns.conf` for every zone. The per-zone `ENABLE-LUA-RECORDS` metadata is not used: pdns refuses it over the REST API.

**Security note.** LUA records execute server-side at query time. Treat them as code. The frontend's contextual banner explains this; restrict who can create LUA records via the existing RBAC `dns.record.create` permission scoped to PowerDNS groups only.

### 4.5 Online DNSSEC

PowerDNS does the full DNSSEC dance internally:

1. `POST /cryptokeys` with `keytype: ksk` (Algorithm 13 / ECDSAP256SHA256, pinned explicitly). PowerDNS generates the key and starts publishing DNSKEY rrsets.
2. `POST /cryptokeys` with `keytype: zsk` (same algorithm). PowerDNS now signs all rrsets in the zone with the ZSK on every query.
3. `PUT /zones/<zone>/rectify` — recomputes NSEC / NSEC3 chain. The agent deliberately does **not** set the `PRESIGNED` zone metadata: that flag is for externally-signed zones loaded as already-signed, whereas pdns derives online-signing intent from the presence of active/published cryptokeys (and pdns rejects setting `PRESIGNED` with "Unsupported metadata kind" — re-verified on 5.0.5 in #638).

After signing, the agent enumerates DS records via `GET /cryptokeys` and POSTs them back to the control plane through the new `POST /api/v1/dns/agents/dnssec-state` endpoint. The control plane caches them in `dns_zone.dnssec_ds_records` (JSONB) so the operator-facing zone-edit page renders them without round-tripping the agent. The cryptokeys are per container, so signing is refused on a group with more than one PowerDNS server (§2.5, #1762).

**Backup integration.** DNSSEC keys live in the agent's LMDB store, **not** in the control-plane backup. Restoring a DNSSEC-signed zone to a fresh agent regenerates keys and produces NEW DS records, which must be re-published to the parent registrar. The restore endpoint surfaces this as a `RestoreOutcomeResponse.warnings[]` advisory. See [issue #127 Phase 4d](https://github.com/spatiumnorth/spatiumddi/issues/127).

### 4.6 Catalog zones (RFC 9432)

Producer-side only. When `DNSServerGroup.catalog_zones_enabled` is on and this server is the group primary, the agent renders the catalog zone alongside regular zones via the same PATCH rrset path used for normal zones:

- Apex SOA + NS
- `version` TXT pinned to `"2"` (RFC 9432 §4.1)
- One PTR per primary zone under `<sha1>.zones.<catalog-zone>.` using the canonical RFC 9432 wire-format hash. **Identical bytes to BIND9's catalog renderer** — a SpatiumDDI catalog can be served from either driver and consumed by either.

Consumer mode logs a structured warning at agent startup: the agent does not wire up PowerDNS catalog-consumer mode. Operators with PowerDNS secondaries pull via plain AXFR against the producer; full consumer-side support is still a Phase 5 polish item.

### 4.7 PowerDNS agent configuration

There is no driver-config dataclass. The agent talks to its co-located PowerDNS on `http://127.0.0.1:8081` (a module constant in `agent/dns/spatium_dns_agent/drivers/powerdns.py`) and reads the API key from the file `pdns-api.key` in its state directory, `/var/lib/spatium-dns-agent/pdns-api.key` by default (§4.2); the container entrypoint creates it on first boot, and only the directory can be moved, with `AGENT_STATE_DIR`. The key is never read from the agent's environment. PowerDNS configuration is entirely REST-driven and the REST endpoint is bound to loopback; neither agent driver carries SSH settings.

**Listen addresses (#2307).** The agent renders `local-address=0.0.0.0, ::` so the authoritative server answers on IPv4 and IPv6, matching BIND9's `listen-on` / `listen-on-v6 { any; }`. Setting the option replaces pdns's own default, so the IPv6 entry has to be named. On a host with no IPv6 stack at all (kernel `ipv6.disable=1`, no `AF_INET6` sockets) pdns aborts on a `::` entry, so the agent probes for an `AF_INET6` socket and renders `0.0.0.0` alone there. `net.ipv6.conf.*.disable_ipv6=1` is not that case: pdns still binds `::`.

### 4.8 LMDB cache + recovery

LMDB is a single mmap'd file at `/var/lib/powerdns/pdns.lmdb`. The shipped Helm chart and standalone Compose file mount it on a persistent PVC / volume:

```yaml
# charts/spatiumddi/templates/dns-agent.yaml — flavor: powerdns branch
volumeMounts:
  - { name: dns-state, mountPath: /var/lib/powerdns }
```

```yaml
# docker-compose.agent-dns-powerdns.yml
volumes:
  dns_powerdns_lmdb: {}
services:
  dns-powerdns:
    volumes:
      - dns_powerdns_lmdb:/var/lib/powerdns
```

On a fresh install the LMDB backend **self-initialises on first `pdns_server` start** — the daemon mmaps the configured `lmdb-filename` (and its sharded siblings) and writes the env header itself, so the entrypoint deliberately does **not** pre-create the file (an empty 0-byte `pdns.lmdb` would be rejected by `mdb_env_open`; the entrypoint only removes a stale 0-byte leftover from a prior bad start). Once pdns is up, the long-poll picks up the first ConfigBundle and reconciles the zones. If the LMDB file is already populated (restart on existing volume), `pdns_server` boots straight into serving and the agent reconciles any DB drift on the next ConfigBundle ETag flip.

LMDB cache survives control-plane outages — non-negotiable #5 in `CLAUDE.md`. The daemon keeps answering queries from the on-disk LMDB store regardless of whether the agent can reach the control plane.

### 4.9 The LMDB schema guard — rollback is a two-step operation (issue #638)

**PowerDNS 5.0 migrates the LMDB schema from v5 to v6 the first time it opens the database.** A read is enough to trigger it, it is silent, and upstream ships no downgrade. The documented `lmdb-schema-version=5` escape hatch is a docs bug — setting it makes pdns refuse to boot outright. Afterwards, pdns 4.9 cannot open the database at all:

```
Caught an exception instantiating a backend (lmdb), cleaning up
Error: Somehow, we are not at schema version 5. Giving up
```

This matters because **rolling back the image does not roll back the database.** The LMDB is persisted in every deployment shape (Compose named volume / appliance hostPath / chart PVC), and the appliance A/B slot rollback swaps the *rootfs* while `/var` — where the database lives — is the shared persistent partition and is untouched. Phase 8c's health-gated auto-revert lands in that state on its own, without an operator ever choosing it.

**What the image does about it.** `agent/dns/images/powerdns/lmdb-guard.sh` is installed as `spatium-pdns-lmdb-guard` and the entrypoint runs `snapshot` before the agent spawns `pdns_server`:

1. It records which pdns version last owned the database in `/var/lib/powerdns/.pdns-version`.
2. When the running binary's **major** is *higher* than the recorded one, it copies the database — the main env plus the lazily-created shards, but **not** the `-lock` reader tables, which LMDB recreates on open — into `/var/lib/powerdns/snapshots/<UTC>-pdns<from>-to-<to>/` with a `MANIFEST`, **before** the daemon can open, and therefore migrate, anything. The timestamp leads the directory name so that lexical order is always chronological. A *downgrade* is deliberately not snapshotted: the database is already at the newer schema, so the copy would be worthless and would sort ahead of the real pre-upgrade snapshot.
3. It **fails closed.** If the snapshot cannot be taken (no free space, copy error), the container refuses to start. That is deliberate: a container that won't start is recoverable by redeploying the previous image, while a migrated database is not. `PDNS_LMDB_ALLOW_UNPROTECTED_UPGRADE=1` overrides for operators who have their own backup.
4. Both kinds of snapshot — automatic pre-upgrade copies and the `pre-restore-*` undo copies a restore leaves behind — are independently pruned to the newest `PDNS_LMDB_SNAPSHOT_KEEP` (default 3). Neither is exempt: the undo copies are generated by exactly the recovery path most likely to be retried, and an unbounded pile of them fills the partition the daemon needs to write to.

**Rolling a node back.** Two steps, not one:

```sh
# 1. redeploy the older dns-powerdns image (slot rollback / image tag / helm)
# 2. put the database back, from a shell in the DNS container:
spatium-pdns-lmdb-guard list                 # inspect available snapshots
spatium-pdns-lmdb-guard restore latest       # daemon must be stopped
```

`restore` stages the incoming copy before touching the live database and saves the current one to a `pre-restore-*` snapshot first, so a failed or wrong restore is itself recoverable. For a node whose pdns is already crash-looping, set `PDNS_LMDB_RESTORE=latest` in the container environment instead — the entrypoint restores before starting the agent (`dnsPowerdns.lmdbRestore` in the appliance chart). It is safe to leave set: the guard records which snapshot the database came from, so later restarts are a no-op rather than a repeated restore over live changes.

**Multi-node rolling upgrades are safe.** During a #296 rolling upgrade node A can be on pdns 5.0 while node B is still on 4.9. They do not share a database: post-#170 every agent renders its zones as `type master` (an independent authoritative copy) and record ops fan out per-server, so each node migrates its own LMDB independently and neither can see the other's schema. A mixed-major window is a normal steady state for the duration of the run.

**The operator is warned before Start.** The rolling-upgrade preflight check `powerdns_lmdb_migration` (`backend/app/services/upgrades/preflight.py`) warns — never fails — when any appliance node still reports pdns 4.x, and names the restore command in the message. It reads `dns_server.daemon_version`, which the agent reports on every heartbeat. Once every node reports ≥ 5.0 the check goes green and stops firing.

---

## 4A. Cloud DNS drivers (agentless) — issue #37 Part B

Cloud-hosted authoritative-DNS providers ship as a driver family. The four SDK-backed ones documented in detail here are **Cloudflare**, **Amazon Route 53** (`route53`), **Azure DNS** (`azure_dns`), and **Google Cloud DNS** (`google_dns`); a token-only tier (**DigitalOcean**, **Hetzner**, **Linode**, **Vultr**) followed in issue #327 with the same agentless `CloudDNSDriverBase` shape. SpatiumDDI manages their zones and records exactly like a local BIND9 / PowerDNS / Technitium / Windows zone — same Zones / Records / group surfaces — except the control plane calls the provider's REST/SDK API directly. There is **no agent**.

These are infrastructure-DNS drivers, distinct from the *Cloud (AWS / Azure / GCP)* read-only infrastructure mirror (issue #37 Part A, in [INTEGRATIONS.md](../features/INTEGRATIONS.md)). A cloud DNS server is added through the normal Add DNS server flow and lives in a `DNSServerGroup`; it has no `CloudEndpoint` row.

### 4A.1 Agentless shape (reuses Windows-DNS Path B)

The shared base [`drivers/dns/_cloud_base.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/_cloud_base.py) (`CloudDNSDriverBase`) mirrors how `windows_dns` Path B already works (§3 above):

- **No ConfigBundle / long-poll.** The `render_*` methods return `""` and the `reload_*` methods are no-ops — agentless drivers never render daemon config. `validate_config` accepts anything.
- **Credentials in the existing column.** The per-provider credential dict is Fernet-encrypted in the existing `DNSServer.credentials_encrypted` column — no new credential store. `_load_credentials` decrypts it, raising a clean `CloudDNSError` when unset vs. when the API rejects the key.
- **Record writes run from the control plane.** Once the driver name is listed in `AGENTLESS_DRIVERS` (registry §5), the API's `record_ops._apply_agentless` writes a `pending` `DNSRecordOp` row inside the request's transaction and calls `apply_record_change` from an after-commit hook (#1539), recording each op as `applied`, or rescheduled with backoff on an error — exactly the path Windows DNS uses. A zone auto-created in the group (a subnet's reverse zone) is marked `agentless_create_due_at` and created at the provider in that same after-commit dispatch, ahead of its record ops (#1932); any dispatch of an op whose zone is still marked, inline or from the retry sweep, creates the zone first, and the sweep retries a marked zone every 5 minutes. The mark clears once the zone is at the provider, so a zone deleted at the provider afterwards is not re-created. **Cloud groups opt in:** a provider bills per hosted zone and a subnet gets one reverse zone per /24 it spans (a /17 makes 128), so in a group running a cloud driver (`CLOUD_DNS_DRIVERS`) reverse zones are auto-created only when the group's `auto_reverse_zones_at_provider` is on (Edit Server Group → *Auto-create reverse zones at the provider*; off by default, and every group existing at the upgrade starts off). Opted out, the subnet gets no reverse zone and its PTRs are skipped, logged as `reverse_zone_skipped_cloud_optout` and named in the subnet's IPAM DNS sync report (`reverse_zone_skipped_reason`); forward records are unaffected, and reverse zones the group already holds are kept. Turning it on takes effect at the next IPAM DNS sync of each subnet, or the reverse-zone backfill. `technitium_api` and Windows DNS groups ignore the setting. The default batch loop in `DNSDriver` isolates a per-op failure into a `RecordChangeResult(ok=False)`.
- **Zone create / delete via `apply_zone_change(server, zone, op)`** (`op` ∈ `create` / `delete`) — cloud providers have no rename, so the caller sends delete+create. Routed through the same write-through pattern as Windows zone CRUD (§3.5): pushed to the provider before the SpatiumDDI DB commit so the two states stay consistent.
- **Reads via `pull_zones_from_server` / `pull_zone_records`** — the same method names Windows DNS exposes, returning the same neutral dict / `RecordData` shape (record names relative to the apex, `@` for apex). So the existing `sync-from-server` drift path *and* the cloud import service (§ MIGRATION.md) both work against any cloud driver with no per-provider glue.

A concrete provider subclasses `CloudDNSDriverBase` and implements only five cloud-specific hooks — `_list_zones`, `_list_zone_records`, `_apply_record`, `_apply_zone`, `capabilities` — plus the `name` / `credential_fields` class attrs. Everything DNSDriver-shaped lives in the base.

### 4A.2 Per-driver credential dict shapes

`credential_fields` is an ordered tuple the Add-DNS-server modal renders and the probe validates as required:

| Driver | `name` | Credential dict (decrypted from `DNSServer.credentials_encrypted`) | SDK / transport |
|---|---|---|---|
| Cloudflare | `cloudflare` | `{api_token}` — `account_id` optional, only consulted on zone create | plain `httpx` REST against `api.cloudflare.com/client/v4` (no vendor SDK) |
| Route 53 | `route53` | `{access_key_id, secret_access_key}` — global service, no region | `boto3` |
| Azure DNS | `azure_dns` | `{tenant_id, client_id, client_secret, subscription_id, resource_group}` | `azure-identity` + `azure-mgmt-dns` |
| Google Cloud DNS | `google_dns` | `{service_account_json, project_id}` | `google-cloud-dns` |

All SDK imports are lazy (inside the client factory) so the modules import cleanly without the optional wheel, and tests can patch the factory; blocking SDK calls run under `asyncio.to_thread`. Cloudflare is the exception — pure JSON over HTTPS, so it uses `httpx` directly.

### 4A.3 Capabilities + online-DNSSEC matrix

Each driver's `capabilities()` returns the same dict shape Windows / PowerDNS use (`agentless: True`, `manages_zones: True`, `views: False`, `rpz: False`, a `record_types` list, a `notes` blurb). The operator-visible differences:

| | Cloudflare | Route 53 | Azure DNS | Google Cloud DNS |
|---|:---:|:---:|:---:|:---:|
| `dnssec_online` | ❌ | ❌ | ❌ | ❌ |
| ALIAS records | apex CNAME auto-flattened | read-only (`AliasTarget`, null TTL; authoring deferred) | protected, not listed (`targetResource`; authoring deferred) | — |
| Apex handling | Cloudflare flattens CNAME-at-apex | apex SOA / NS provider-managed | apex SOA Azure-managed (skipped on read) | apex SOA provider-managed |

**No cloud driver advertises online DNSSEC sign/unsign (#29).** Cloud DNSSEC is a zone-level *provider* toggle — Route 53 needs a KMS asymmetric key, Cloudflare/Google a managed-zone enable — not the per-record online signing the `dnssec_sign`/`unsign` ops model, so every cloud driver's capability dict carries `dnssec_online: False` and the DNSSEC sign/unsign operations stay gated server-side by `_DRIVER_GATED_OPERATIONS` to BIND9 / PowerDNS (rollover to BIND9 alone). Likewise **cloud ALIAS authoring is deferred** — Route 53 / Azure alias targets need a provider resource id the generic `ALIAS` record type can't express (so `alias_records: False` and `ALIAS` is gated to PowerDNS), though existing Route 53 alias rrsets are still read back (Azure alias record sets are not listed: they hold a resource id, no values). Wiring real cloud DNSSEC (provider enable + DS retrieval) and cloud ALIAS authoring is a #29 follow-up.

### 4A.4 Provider-specific wrinkles the hooks paper over

- **Cloudflare** — every reply is wrapped in a `{success, errors, result, result_info}` envelope; `_unwrap` raises `CloudDNSError` on non-2xx *or* a `success: false` (the API returns 200 with `success: false` for some validation failures). The opaque zone id is resolved by name per call. "Automatic" TTL is the sentinel `1`, surfaced as `ttl=None`. A create or update with its RRset is a set write (see the #783 section above; dashboard-added rows at that name + type are removed); without one, `update` is create-on-miss. A CAA record is sent as `data` (`flags` / `tag` / `value`), since `content` is read-only for that type. SpatiumDDI does not model `proxied`, but no write drops it: a PUT carries the row's own flag, a proxied row's TTL (always auto) is never "corrected", and a row created at a name whose rows are proxied is created proxied.
- **Route 53** — MX / SRV priority is baked into the record value (`"10 mail.example.com."`), kept raw so it isn't double-encoded on write. ALIAS rrsets (`AliasTarget`) have no TTL → surfaced with `ttl=None`. Writes are `UPSERT`/`DELETE` change batches; a `DELETE` of a non-existent rrset (`InvalidChangeBatch`) is treated as an idempotent no-op. Hosted-zone id resolved from the FQDN via `list_hosted_zones_by_name` with an exact-name match. **Aliases and routing-policy records** (weighted, latency, failover, geolocation, multivalue: a set with a `SetIdentifier`) are read-only. A write at such a name and type fails with a message and leaves the set as it is (#7079); a delete or an edit of a row that is one of them is refused with a 422 before anything changes, and bulk delete lists it under `skipped` (#7082). If Route 53 cannot be asked at that moment (or the server is turned off or paused), the delete is queued and the refusal shows on the op instead. A value the set already answers with is a no-op, and an `AAAA` beside an `A` alias is an ordinary record. **Escaped names** (#7077): Route 53 returns a wildcard as `\052` and other characters outside `a-z 0-9 - _ .` the same way; the driver decodes them where names come back. A row an earlier release stored under the escaped name is renamed by the next Sync with Servers, or moved to the Trash if the same record is already listed under the real name.
- **Azure DNS** — records live in *record sets*, one per `(name, type)`, each with a typed list (`a_records`, `mx_records`, …); each set expands into one neutral `RecordData` per contained record. Create and update are both a `create_or_update` PUT of the full set. SOA is Azure-managed and dropped on read. An alias record set (`targetResource`: a public IP, Traffic Manager, a CDN endpoint) has no values. A create or update at its name and type fails with a message instead of replacing it, and a delete leaves it in place (#7079). An address saved in IPAM is kept; the reason it was not published is on the record op (`agentless_push_failed` in the audit log).
- **Google Cloud DNS** — calls scope by the managed-zone *id* (a slug like `example-com`), not the DNS name, so the hooks re-resolve the managed zone by matching `dns_name`. Google allows a public and private zones of one name: the public one is worked on (then the id SpatiumDDI gives, then the lowest id), a forwarding or peering zone never, and only one entry per name is listed for import ([#7081](https://github.com/spatiumnorth/spatiumddi/issues/7081)). SpatiumDDI only creates public zones; a private zone is deleted only when it holds records SpatiumDDI has. A single rrset carries one or more `rrdatas` (one `RecordData` each on read, collapsed to a single-value rrset on write). Writes are transactional change sets (`changes.create()`); the op polls `changes.status` until `done` (bounded ~60 s) so it only returns once Cloud DNS has applied it.
- **Hetzner** — talks to the **Hetzner Cloud API** (`https://api.hetzner.cloud/v1`, `Authorization: Bearer` with a Cloud *project* token, Read & Write to apply changes). Hetzner retired the standalone DNS Console API (`dns.hetzner.com/api/v1`), which now answers every call with a `301` to the Cloud Console; `_unwrap` names that case instead of reporting a bare "HTTP 301". The API is RRset-oriented like Route 53 / Azure: an op carrying a resolved `RRsetData` (#783) becomes one `set_records` (plus `change_ttl` when the TTL moved), an empty set deletes the RRset, a delete keeps the values made there by hand, and the per-value fallback uses `add_records` / `remove_records` against the live set. Every write returns an `action` that may still be `running`; the driver polls `/zones/actions/{id}` (backing off from 1 s to 5 s, bounded at ~60 s) before reporting success, so a change the API later rejects is not reported as applied. The backoff matters because the Cloud API allows 3600 requests per hour per project: a write answered `423 locked` (another action still running on the zone) is retried for up to 60 s, and a `429` is reported with the time the limit resets. Values are zone-file presentation format: TXT is quoted (split into 255-byte strings) on write and read back with its strings (joined before [#7307](https://github.com/spatiumnorth/spatiumddi/issues/7307)), and CNAME / NS / PTR / MX / SRV targets are absolutised so a value stored without the trailing dot is not read as zone-relative. Only `mode: primary` zones are listed — a secondary zone is AXFR'd by Hetzner from the operator's primaries and has no RRsets to manage.

**TXT ([#7076](https://github.com/spatiumnorth/spatiumddi/issues/7076)).** A stored value means what `drivers/dns/_txt.py` says: unquoted text is one string, quoted text keeps its strings, and no string is over 255 bytes (a UTF-8 character is not cut). Route 53 and Google Cloud DNS get quoted strings; bytes outside printable ASCII go as three-digit escapes, **octal** at Route 53 and decimal (RFC 1035) at Google. Azure gets the list of strings without quotation marks, and a quoted value holding bytes that are not UTF-8 is refused. Vultr gets the text without quotation marks and adds its own. Cloudflare, DigitalOcean and Linode get the value as typed. On read, Route 53, Google, Azure and Hetzner give the bare text back, or the quoted form where the strings differ from the 255-byte cut. Releases before #7076 could leave a TXT at Google cut at every blank, at Azure with literal quotation marks, and at Route 53 with octal codes read from a quoted value. A delete or a zone delete removes those, and an add, an edit or Sync with Servers replaces them; Sync does not import them as new records.

**What an older release stored ([#7309](https://github.com/spatiumnorth/spatiumddi/issues/7309)).** Azure (before #7076) and Hetzner (before #7307) read a TXT of several strings as one, so SpatiumDDI may hold it joined. Such a record counts as the same as the held one of the same text: it is not drift and is not pushed, and a write of the whole set for another value sends the strings that are held. A different text never matches. Route 53 codes that are numbers under 256 either way (`\251`) were octal there: Sync with Servers rewrites the stored value to what the zone serves. Where two saved records may be one that was stored twice (the same text in other strings at Azure or Hetzner, or a value beside its cut form at Google), Sync with Servers names the pair in the result's `notes` (not in `push_errors`); neither is removed.

### 4A.5 Probe

`CloudDNSDriverBase.probe(server)` is the cheap credential check behind the Add-DNS-server **Test** button — by default it lists zones and reports the count, never raising for an expected failure (returns `ok=False` with the provider message). The Cloudflare driver's `_unwrap`, Route 53's `_is_invalid_change_batch`, Azure's `_wrap_errors`, and Google's `_wrap_call` all normalise raw SDK faults into operator-facing `CloudDNSError` messages first.

---

## 4B. Technitium Driver (v1)

Third authoritative driver, alongside BIND9 and PowerDNS. Same agent-colocated shape as PowerDNS (control-plane driver is a thin/no-op translator; the real work — reconcile, auth, lifecycle — lives in the agent-side driver talking to the daemon over `127.0.0.1`), but even thinner: Technitium has **no config file for zone/record state at all**. The daemon persists its own config under `/etc/dns` and is configured entirely through its HTTP API (`http://127.0.0.1:5380/api/...`, called by the agent; the daemon itself listens on loopback only, see §4B.3b below).

**Clustering is unsupported on agent-managed nodes ([#1781](https://github.com/spatiumnorth/spatiumddi/issues/1781)).** Technitium cluster parameters (forwarders, blocking, TSIG, recursion) replicate between peer nodes, so two agents in different groups on clustered nodes would overwrite each other. Do not initialise Technitium clustering on a node the agent manages. The TSIG sync does keep any `cluster-catalog.*` key the daemon holds, so an apply is not refused on such a node, but that is tolerance, not support.

### 4B.1 Update Strategy: REST API, full-zone diff reconcile

Unlike PowerDNS's rrset-REPLACE PATCH semantics, Technitium's `/api/zones/records/add` **appends** at a given `(name, type)` by default (round-robin A records coexist without a GET-merge-PATCH dance) and only wipes the rrset when `overwrite=true` is passed explicitly. The agent driver exploits this:

- **Bulk reconcile** (`swap_and_reload`, fired on structural config changes): fetch the zone's full record set via `GET /api/zones/records/get?listZone=true`, diff by `(domain, type, params)` fingerprint against the desired bundle state, then `POST` deletes for what's extra and adds for what's missing; a changed value is delete-old + add-new. A record whose value is unchanged but whose TTL or `disabled` flag differs (a record disabled in the console is not served, so it is not converged) is `POST`ed to `zones/records/update` instead, in place ([#1768](https://github.com/spatiumnorth/spatiumddi/issues/1768)): `AuthZone.UpdateRecord` is a zone-level delete + add without the web API's PTR cleanup, whereas the web API's A/AAAA **delete** also deletes the matching PTR in a reverse zone on the same server, with no flag to switch it off. So reverse zones are reconciled after forward zones, which re-adds any PTR the bundle owns that a delete took, and the agent never sends `ptr=true`, leaving PTRs to SpatiumDDI. Both sides of the fingerprint are normalised to what Technitium reads back: one TTL per RRset (`render()` stamps the set minimum, Technitium only, as the op path does), the derived `*Idn` keys dropped and name targets sent as punycode, CAA tags lower-cased, URIs as `Uri.AbsoluteUri` (lower-case scheme and host, default port dropped, dot segments resolved, percent-escapes canonicalised per RFC 3986 §6.2.2). A second pass over an unchanged bundle issues no writes.
- **Dropped zones** ([#1496](https://github.com/spatiumnorth/spatiumddi/issues/1496)): after the reconcile, `_retire_dropped_zones` deletes the zones this agent created from a bundle that the current bundle no longer has. The agent keeps their names in `technitium-managed-zones.json` in its state directory, and only names in that ledger are ever deleted, so a zone created on the daemon directly is left alone. The first run after an upgrade seeds the ledger from the previous render. A delete that fails stays in the ledger and is retried on the next pass. Retirement follows the zone list the control plane sent, not what the driver could render: an explicit empty `zones` list (a group with no zones, which is the only way the control plane produces one) retires every ledger zone, the same as BIND9 emptying `named.conf`; a bundle with no zone list at all (key absent, `null` or not a list) retires nothing and keeps the ledger; and a zone the bundle still names but the driver skipped (a secondary with no primaries, a forwarder with no upstream, an unsupported type) is kept. Both hold-backs log `technitium_zone_retire_held_back` with a `reason`.
- **Incremental ops** (`apply_record_op`, fired per live edit): the op carries the complete desired `rrset` (see §2, [#773](https://github.com/spatiumnorth/spatiumddi/issues/773)), so `create`/`update` is member 0 with `overwrite=true` — which clears — followed by an `add` per remaining member with `overwrite=false`, and `delete` is a single value-scoped `delete` of the op's own value (the survivors are already on the server; wiping and rebuilding them would open a window where the name serves less than it should). Before #773 this path was one `add` with `overwrite=true`, which is what collapsed every multi-value RRset to its last value.

  **A/AAAA delete and PTRs ([#1800](https://github.com/spatiumnorth/spatiumddi/issues/1800)).** Technitium's web API deletes the matching PTR together with an A/AAAA when the reverse zone is on the same server (`WebServiceZonesApi.DeleteRecord`, v15.4.0; no parameter turns it off). `add` with `overwrite=true` and `zones/records/update` do not, so an edit that rides an `update` op never loses its PTR (v15.4.0 `AuthZone.UpdateRecord` is a zone-level delete + add with no reverse-zone lookup), and only a real `delete` op is affected. The control plane (`record_ops.reassert_ptrs_after_a_deletes`, for the `technitium` and `technitium_api` drivers, from every entry point: single, batch, bulk) therefore queues a PTR `create` after each A/AAAA `delete` for any PTR it still owns in a reverse zone of the same group. It is the control plane and not the agent that decides, because the database is the source of truth: re-asserting from the agent's cached bundle in the same call would resurrect a PTR that an earlier delete op removed and whose bundle has not been re-rendered. A PTR is re-asserted only while its row is live, points at the deleted owner (the only PTR Technitium removes), and has no newer delete queued or written in the same transaction. The create is inserted after the delete, so every server applies them in that order. The agent keeps going past a failed op, so a delete that fails while its PTR create applies is retried *after* the create and takes the PTR again; the ack of a retried A/AAAA delete therefore re-runs the same re-assert, under the same guards. IPAM retracts an address's PTR before its A (and a subnet purge does its reverse zones first), so a deleted address queues no create that the PTR's own delete would then undo.

  **PTRs in a reverse zone SpatiumDDI does not manage.** The same Technitium behaviour deletes a PTR in a reverse zone that exists on the same server but is not a SpatiumDDI zone (a zone you created in the Technitium console, an unmanaged zone on a `technitium_api` server, or a zone of a different SpatiumDDI server group when one Technitium instance is registered in two groups) whenever SpatiumDDI deletes the A/AAAA it points from. Nothing re-adds that PTR, because SpatiumDDI has no record of it. If you keep PTRs in unmanaged reverse zones on the same server, expect them to disappear with the forward record; either bring the reverse zone under SpatiumDDI (import it) or keep those PTRs on a different server.
- **A parent zone's record inside a child zone on the same daemon is not written** ([#1712](https://github.com/spatiumnorth/spatiumddi/issues/1712)). Technitium keeps one tree node per name, and a node below a zone apex holds a single sub-domain zone that the parent and the child both write through (`AuthZoneTree.GetOrAddSubDomainZone` → `AuthZoneNode.GetOrAddParentSideZone`, 15.4.0). So `www.kid` added to `p2` while `kid.p2` is on the same server lands in the child's data, and the op path's `overwrite=true` clears the child's own `www` RRset. The child owns that name, as it does on BIND9 (the deepest zone answers), so the structural render and `apply_record_op` both skip such a record and log `technitium_record_shadowed_by_child_zone` / `technitium_record_op_shadowed_by_child_zone` with the child's name; `config_apply_status` stays `ok`, because the daemon serves exactly what the zones say. Only zones the render actually creates count (a forwarder with no forwarders does not), and the child's **apex** is not affected when the child is one label below the parent: there Technitium keeps the parent's side apart, so a delegation NS at the cut is written as before. From 15.6.2 Technitium refuses such a write instead of misfiling it ("The domain name '<d>' does not belong to the zone: <z>", `AuthZoneManager.GetOrAddSubDomainZone`), and the same check also refuses the apex of a hosted child **two or more** labels below the parent (`a.b.p2` in `p2`), which 15.4.0 accepted ([#2238](https://github.com/spatiumnorth/spatiumddi/issues/2238), verified live). The agent skips that case too, with the same log line, since the child answers the name on this daemon either way; a record written there before the upgrade is no longer listed or served from the parent side. The agentless `technitium_api` driver has no such skip, so there the op fails with Technitium's message. The structural pass that retires the child then writes the record into the parent (the parent's reconcile runs after the retire, #1497).
- **A new Primary is held until its apex is in place** ([#1758](https://github.com/spatiumnorth/spatiumddi/issues/1758)). `zones/create` accepts no SOA fields and no options (`WebServiceZonesApi.CreateZoneAsync`, 15.4.0), so a zone it creates answers under Technitium's default SOA (TTL and minimum 900 s) until `_reconcile_zone_apex` runs. Right after a create that succeeded for a Primary, or a `zones/convert` of a Forwarder into one (#1457), the agent sets the zone's `queryAccess` to `Deny`, reconciles records and apex, and only then sends the zone's options, whose `queryAccess` releases the hold (`Allow`, the create default, when the group's `allow_query` cannot be expressed). An active zone that denies the client answers REFUSED from `AuthZoneManager.QueryAsync` before recursion or a locally served special zone is consulted, and RFC 2308 caches no REFUSED. `zones/disable` was rejected for this: a disabled zone is not authoritative (`QueryAsync` returns null for `!IsActive`), so `DnsServer.ProcessRequestAsync` recurses whenever RD is set and recursion is allowed, and the window would then serve the root's NXDOMAIN (negative TTL 86400) for an internal TLD, or the public answers for an internal copy of a public zone. A new zone has no catalog membership yet (`_apply_catalog` runs after every zone), so its own `queryAccess` is the one in force. A zone that already existed is never held. A zone left held (agent killed before the release, or the release refused) is recorded in `technitium-zones-held.json` under the agent state dir and released on the next pass. The one remaining gap is the create-to-hold round trip.
- Zone apex `NS`/`SOA` are **reconciled as an apex, not record by record** ([#1490](https://github.com/spatiumnorth/spatiumddi/issues/1490)). Technitium auto-creates its own SOA + one NS pointing at its own host name on `/api/zones/create` (under the DNS VIP that is the pod name). `_reconcile_zone_apex` then applies the zone's own apex with the BIND9 precedence ([#1153](https://github.com/spatiumnorth/spatiumddi/issues/1153)): the NS set is the zone's apex NS records, else its Primary NS; the SOA takes MNAME (Primary NS, else the first NS), RNAME (Admin Email) and the timers the bundle ships, at the zone's TTL. The apex NS set carries one TTL, the minimum of the zone's apex NS records (else the zone TTL), and a target already present at a different TTL is updated in place ([#1768](https://github.com/spatiumnorth/spatiumddi/issues/1768)). Each is written only when it differs from what the daemon serves, because a SOA write bumps the serial (`zones/records/update` requires the current serial and stores current + 1). New NS targets are added before the old ones are removed. A primary zone that sets neither Primary NS nor Admin Email nor apex NS keeps the daemon's apex untouched (the bundle ships every zone's timers since [#1171](https://github.com/spatiumnorth/spatiumddi/issues/1171), so they alone do not count as set). Off-apex `NS` (delegations) reconcile normally.

### 4B.2 Auth — agent-provisioned bearer token

Technitium has no static local secret file the entrypoint pre-seeds (unlike PowerDNS's API key). Instead:

1. The agent generates a random admin bootstrap password once, persisted the same atomic `O_NOFOLLOW`/0600 way as PowerDNS's API key.
2. `start_daemon()` passes it via the `DNS_SERVER_ADMIN_PASSWORD` env var on every daemon start — Technitium only consumes it the very first time `/etc/dns` is empty, so this is a harmless no-op on every subsequent start.
3. On first-ever config apply, the driver calls `POST /api/user/createToken` with `user=admin`, `pass=<bootstrap-pw>` and `tokenName=spatiumddi-agent` as a form body (never a query string, because request URLs are logged) **exactly once** and persists the resulting bearer token. Confirmed empirically: `createToken` is **not idempotent on tokenName** — calling it again mints a brand-new token and leaves the old one orphaned on the server — so the local token file's mere presence is the "already provisioned" signal, not an API-side check.
4. All subsequent calls carry `Authorization: Bearer <token>`. **Auth failure surfaces as HTTP 200** with `{"status": "invalid-token", ...}` in the body — confirmed empirically — so every caller must inspect the JSON `status` field, never the HTTP status code alone.

5. **When the bootstrap password stops working** (state volume lost while `/etc/dns` survives, admin password changed, TOTP enabled on `admin`) a re-mint is impossible. The driver recognises Technitium's `Invalid username or password` error and the `2fa-required` status (APIDOCS.md, "API Response Format"), raises `TechnitiumCredentialsError` with a specific `bad-credentials` / `2fa-required` reason — it becomes the #882 apply-status `error` — and records `technitium-credentials-rejected.json` in the state dir. While that marker is fresh and the password file unchanged, the agent does not call `createToken` again; it retries at most once per 15 minutes. Technitium (`AuthManager.cs`) counts failed logins per client address — the agent's is loopback — with no time window: the count resets only on a successful login or when a block expires, and every fifth failure blocks that address for 5 minutes. One attempt per 15 minutes therefore costs at most one 5-minute block every ~75 minutes, never a standing one; a login refused *because* of a block (`Max limit of 5 attempts exceeded`) is reported as `locked-out`. A failed apply reports `reverted` (`no_previous` on a first-ever apply) rather than `revert_failed`: no authenticated call went through, so the daemon is still serving what it had and re-applying the previous bundle would only repeat the refused login. Recover by disabling TOTP or making the passwords agree — write Technitium's current `admin` password into `technitium-admin-password` in the state dir (after a lost state volume that file holds a freshly generated password the daemon has never seen), or set `admin`'s password in Technitium to the file's. Changing the file or deleting the marker retries immediately.

The token never reaches the control plane — same agent-local trust boundary as PowerDNS's API key and BIND9's TSIG/rndc key.

### 4B.3 Capabilities

```python
{
    "name": "technitium",
    "views": False,
    "rpz": False,
    "dnssec_inline_signing": True,    # #1767 - agent reconciles signing; see 4B.3b
    "incremental_updates": "rest_api",
    "zone_types": ["forward", "primary", "secondary", "stub"],
    "record_types": [...],            # A/AAAA/CNAME/MX/TXT/NS/PTR/SRV/CAA/
                                       # TLSA/SSHFP/NAPTR/SOA/SVCB/HTTPS/DNAME (no LOC, no URI:
                                       # LOC is 422-gated off, URI is unmodelled, #1778)
    "alias_records": False,           # Technitium has ANAME/APP instead —
                                       # a different shape, not a drop-in
    "lua_records": False,
    "catalog_zones": True,
}
```

`dynamic_update_caps` is the all-False default (no RFC 2136 client-facing UPDATE listener wired in v1 — all mutation flows through the agent's queued record-op reconciler).

### 4B.3a Zone types, transfer and catalog (issue #743)

Neutral `zone_type` → Technitium's `/api/zones/create` `type`:

| SpatiumDDI | Technitium | Extra create param |
|---|---|---|
| `primary` | `Primary` | — |
| `secondary` | `Secondary` | `primaryNameServerAddresses` (comma-joined `masters`) |
| `stub` | `Stub` | `primaryNameServerAddresses` |
| `forward` | `Forwarder` | `forwarder` + `protocol` + `dnssecValidation` (first upstream); the rest as apex FWD records |

Three behaviours worth knowing, all confirmed against a live daemon:

- **Only a primary's records are reconciled.** A secondary and a stub fill themselves from the transfer and a forwarder holds none, so diffing them would delete whatever the daemon just pulled down. `_RECORD_MANAGED_ZONE_TYPES` gates this on both the render and the reconcile side.
- **A secondary/stub create is not guaranteed to succeed, and is not safely retryable-forever.** Technitium resolves SOA against the configured primaries at create time and errors if none answer (`DNS Server did not receive SOA record in response from any of the primary name servers`). An unreachable primary therefore fails on *every* reconcile pass. The control-plane driver rejects a secondary/stub with no `masters` up front so the operator gets a 422 on save instead of a zone that silently never appears.
- **A Forwarder zone's upstreams are its apex FWD records** (#1764; parameters from APIDOCS.md "Create Zone" / "Add Record" / "Update Record", v15.4.0). The first upstream rides `zones/create` as `forwarder` + `protocol`; every further one is a `zones/records/add type=FWD` with `forwarderPriority` set to its list position (lower value is queried first, equal values concurrently). `protocol` is derived from the address, because without it Technitium assumes `Udp` and re-derives the address from that (`https://dns.quad9.net/dns-query` became cleartext `dns.quad9.net:53`): `https://` (also `h3://`, `http://`) is `Https`, `tls://` or a `:853` port is `Tls`, `quic://` is `Quic`, `tcp://` is `Tcp`, anything else `Udp`. `dnssecValidation` follows the group's `dnssec_validation` (`no` is false, `auto`/`yes` true), per record. As on BIND9, the ZONE's own `forward_transport` applies to its plain-IP upstreams, not the group's (#2121; before that the group's was inherited): with `tls` / `https` / `quic` and the zone's `forward_tls_hostname`, `9.9.9.9` becomes `tls://dns.quad9.net (9.9.9.9)` (or the DoH / DoQ form); an address that names its own scheme, port or host is left as written, and that includes an explicit `@53`, which is always plain DNS. A repeated upstream is one record (identity is protocol + forwarder). The forwarder string is stored verbatim and compared case-insensitively (`DnsForwarderRecordData`), so a second pass reads back exactly what was sent and writes nothing. An existing zone is converged the same way: a missing record is added, one with a different priority or DNSSEC flag is updated in place, a stale one is deleted last so the zone never has no upstream. (`zones/options/set` has no `forwarder` parameter, so it cannot be used for this.)

**Zone transfer.** BIND declares `allow-transfer` once per server; Technitium has no global equivalent, so the same policy is stamped onto each primary. The BIND address-match list is **translated, never guessed at** ([#1765](https://github.com/spatiumnorth/spatiumddi/issues/1765)): addresses and CIDRs keep their order, a `!` exclusion stays in the `UseSpecifiedNetworkACL` list (Technitium's ACL is first-match too, and no match denies), `any` becomes `0.0.0.0/0,::/0` rather than `Allow` (so `["!10.1.0.0/16", "any"]` keeps its exclusion), `localhost` becomes `127.0.0.1/32,::1/128`, a named ACL is expanded inline from the bundle's `acls`, and `key X` becomes the zone's `zoneTransferTsigKeyNames`. Technitium **ANDs** the network ACL with the key set, where BIND ORs a key with an address, so a key is exact only on its own or after `!` exclusions; an address listed beside a key, a negated key or ACL, `localnets`, `!localhost` and an undefined name have no exact equivalent and are **refused with a 422 at the API** for a group with a Technitium server (group options and zone `allow_transfer`, when changed). A value stored before that gate is left as the daemon has it, reported as an apply failure, and listed in the options response's `technitium_warnings`. `["none"]`/empty → `Deny` (or the signed `Allow` of #734 when the group has keys). Inside a list, `none` is what BIND compiles it to, `!any` — a deny-everyone match that ends the list — and `!none` is `any`; an IPv4-mapped prefix is refused, because Technitium matches a mapped client as IPv4 and the entry could never fire. TSIG key names are attached only where transfer is actually permitted, and only for keys the agent really installed: naming keys on a `Deny` zone would read as if signed transfer were enabled when nothing can transfer at all, and naming a key the daemon does not hold would refuse every signed transfer.

**Secondary zones sign their transfer** ([#1765](https://github.com/spatiumnorth/spatiumddi/issues/1765)). A SpatiumDDI primary grants transfer to the keys of *its own* group, so a Technitium secondary has to sign with one of them. When a secondary zone's master is an agent-managed server (matched by address), the bundle names, in the zone's `masters_tsig_key`, a key the master grants **that the secondary's own group already holds** with the same name, algorithm and secret (Technitium bundles only; BIND9 and PowerDNS bundles are unchanged). A master in the same group signs with the group key. A master in **another group** needs a TSIG key the operator adds to both groups; the master group's own key is never shipped to another group, because on a BIND9 master it is also the unrestricted `allow-update` grant on every zone, and shipping it would hand write access to the whole master group to anyone able to create a secondary zone elsewhere. Without a shared key the zone carries `masters_tsig_unresolved` and the agent reports, as an apply failure, that its transfers will be refused. The agent sends `tsigKeyName` on `zones/create` and `primaryZoneTransferTsigKeyName` on reapply (empty clears it). A master SpatiumDDI does not manage gets no key: signing a request to a server that has never heard of the key turns a working address-authorised transfer into NOTAUTH. Technitium takes the key for `Secondary` and `SecondaryCatalog` zones only; a **Stub** zone does not transfer, so it carries none.

**TSIG keys** live in *global* settings, not per zone. The wire format is a **flat pipe-delimited token list read in triples** — `name|secret|algorithm|name2|secret2|algorithm2|…`. Not JSON, and not `name|algorithm|secret` (that fails with "TSIG algorithm is not supported", because it reads the secret as the algorithm). `settings/set` **replaces the whole list**, so keys an operator added directly in the Technitium console are dropped on the next sync — the same control-plane-is-truth stance the rest of the driver takes, but worth knowing. Note also that `zoneTransferTsigKeyNames` accepts a key the server does not have, so keys are pushed *before* anything references them. Technitium's usable algorithms are `hmac-md5`, `hmac-sha1`, `hmac-sha256`, `hmac-sha256-128`, `hmac-sha384`, `hmac-sha384-192`, `hmac-sha512` and `hmac-sha512-256`. **`hmac-sha224` is not usable** ([#1858](https://github.com/spatiumnorth/spatiumddi/issues/1858)): `TsigKey.cs` lists it and the settings API stores it, but `DnsDatagram.GetTsigMacSize` has no case for it, so every request signed with it answers TSIG BADKEY. A sha224 key is therefore refused with a 422 naming the algorithm for a `technitium` / `technitium_api` group (SpatiumDDI accepts hmac-sha1 / sha224 / sha256 / sha384 / sha512 on a key; BIND9 and PowerDNS take all five, and Windows DNS and the cloud drivers use no group TSIG keys, so Technitium is the only gap): on key create, on an algorithm change, when a Technitium server joins a group that holds one (server create, driver change, move, Fleet role assignment, Copilot), and when a zone that uses one moves into such a group (the move preview reports it as `tsig_algorithm_refusal`). An agent that auto-registers into such a group is not refused (it would loop) and logs `dns_agent_tsig_algorithm_unsupported`. A key stored before the gate is not installed, is left out of every zone's pinned names, and is reported as an apply failure (which raises the `agent_config_rejected` alert), as is any key the agent cannot install (no secret, another algorithm).

**Catalog zones (RFC 9432), producer only** ([#1766](https://github.com/spatiumnorth/spatiumddi/issues/1766), closing #1782). Only the group primary gets a catalog block (no consumer role, #3764). `_apply_catalog` creates the `Catalog` zone and stamps `catalog=<name>` on each Primary. Two Technitium behaviours made the first version of this harmful, and both are handled: (1) a new `Catalog` zone is created with `ZoneTransfer=Deny` and `Notify=None`, and a member takes its transfer, notify and query access from the catalog zone unless its `overrideCatalogZoneTransfer` / `overrideCatalogNotify` / `overrideCatalogQueryAccess` are set (`DnsServer` transfer check, `AuthZoneInfo` notify), so the catalog silently replaced the #734 TSIG transfer grant on every zone. The agent now sends all three override flags together with `catalog=`, so each member keeps the options the reconcile applied; un-enrolling sends `catalog=""` only. (2) The catalog zone's own options were never set, so no external consumer could transfer it. `render` resolves them like a Primary's (`zoneTransfer` + `zoneTransferTsigKeyNames` from the group's `allow_transfer` and keys) and the agent applies them after creating the zone. Notify on the catalog zone goes to the group's also-notify addresses only (`SpecifiedNameServers`); with none it is `None`, because the catalog's own NS is not a real server (RFC 9432 `invalid.`). The agentless `technitium_api` driver writes no catalog state and still refuses `catalog_zones_enabled` (422, also on server create / driver change / move). `GET /dns/groups` carries a `catalog_unsupported_warning` for an existing group that has it on with such a server. The retired consumer role is as before: an agent that receives a `mode: "consumer"` block from an older control plane treats it as catalog off, deleting a `SecondaryCatalog` it created earlier and logging `technitium_catalog_consumer_ignored`.

### 4B.3b DNSSEC (issue #740; withdrawn in #1783, restored in #1767)

> **Signing on agent-managed `technitium` is supported (#1767).** `technitium` is in `dnssec_signers.SIGNING_DRIVERS`, so the sign endpoint, `dnssec_enabled` on zone create or update, zone move and the Copilot accept it, and `capabilities()` reports `dnssec_inline_signing: True`. The agentless `technitium_api` driver stays refused with a 422 (#3806): it has no agent to keep a zone signed, and `capabilities()` still reports `False` there. The single-signer rule (#1762) applies: keys are per server, so a signed zone is refused on a group with more than one Technitium server (shared keys are future work).

> **Console reachability (#1776).** The daemon's web console and API listen on loopback only (`127.0.0.1:5380`, plaintext HTTP), so nothing outside the container, pod or host can reach them ([#1776](https://github.com/spatiumnorth/spatiumddi/issues/1776)). A fresh `/etc/dns` takes the bind from `DNS_SERVER_WEB_SERVICE_LOCAL_ADDRESSES=127.0.0.1`, which the agent sets on every daemon start; Technitium reads that variable only when `webservice.config` does not exist yet, so on an existing `/etc/dns` the agent sends `settings/set webServiceLocalAddresses=127.0.0.1` once (it restarts the web service) after reading `settings/get`, and does nothing once pinned. Loopback is IPv4 only on purpose: Kestrel fails to start on `::1` where IPv6 is disabled in the container. The `admin` account still carries a random 192-bit password generated at first boot. To reach the console for debugging, run `curl` inside the container with `docker exec` / `kubectl exec`; `kubectl port-forward` does not work, as it connects to the pod IP rather than loopback. An operator who sets a different bind in the console will see it reset on the next structural apply.

Signing state is **structural**, as on BIND9. `render()` attaches a `dnssec` block (the sign parameters derived from the zone's policy) to every Primary zone the bundle flags `dnssec_enabled`, and after each zone's records are reconciled `swap_and_reload` reads `zones/dnssec/properties/get`: a zone found `Unsigned` is signed. So a server added to the group, a zone retired and re-added (soft-delete then restore included) and a lost `/etc/dns` volume all come back signed. The reconcile is deliberately one-directional: a zone the bundle does *not* flag is never unsigned by it (a missing flag is not proof the operator wants the keys destroyed); `dnssec_unsign` stays the explicit action, and also still works on a group whose zones were signed some other way.

**Policy mapping.** `DNSSECPolicy` maps onto `zones/dnssec/sign` (`_dnssec_sign_spec`): `ecdsap256sha256` / `ecdsap384sha384` → `ECDSA` + `curve=P256|P384`; `ed25519` / `ed448` → `EDDSA` + `curve`; `rsasha256` / `rsasha512` → `RSA` + `hashAlgorithm` + 2048-bit `kskKeySize` / `zskKeySize`; `nsec3` → `nxProof=NSEC3` + `iterations` + `saltLength`; `zsk_lifetime_days` → `zskRolloverDays` (0 disables, clamped to 365). No policy (the built-in `default`) is ECDSA P256 / NSEC with Technitium's own 30-day ZSK roll. Two policy settings Technitium cannot express are logged (`technitium_dnssec_policy_not_expressible`) rather than silently dropped: a **KSK lifetime** (a Technitium KSK's `rolloverDays` is set per key at creation and defaults to 0, so a KSK never rolls on its own; use manual rollover below) and **NSEC3 opt-out**. **Changing the policy of an already-signed zone is reported, not applied**: moving to another algorithm or between NSEC and NSEC3 needs unsign + sign, which generates new keys and invalidates the published DS, so the apply instead carries a partial-apply note naming the zone ("signed with a different algorithm … unsign and re-sign") and leaves the zone serving.

**Key state is reported on every apply and on the periodic refresh.** The agent's `collect_dnssec_state(bundle)` (public, as on BIND9; it used to exist only as a private per-zone helper reached from the sign op, so state was reported once) reads each signed Primary zone's keys and DS and the sync loop posts changes, so a ZSK auto-rollover, or a KSK moving from Ready to Active after the DS lands, updates the `DNSKey` rows and DS shown. A zone whose keys cannot be read yet is left out of the report and the loop retries soon, instead of reporting an empty key set that would wipe the stored rows.

Online signing, op-driven — the same shape as PowerDNS, not BIND9's config-rendered `dnssec-policy`. `dnssec_sign` / `dnssec_unsign` ride the record-op queue and branch out before any rrset machinery.

```
POST /api/zones/dnssec/sign?zone=<z>&algorithm=ECDSA&curve=P256&nxProof=NSEC
POST /api/zones/dnssec/unsign?zone=<z>
```

The neutral op carries no algorithm, so the sign op uses the parameters the last reconcile derived from the zone's policy (ECDSA P256 / NSEC for a zone not seen yet). RSA, ECDSA P384, EDDSA and NSEC3 all sign successfully (verified live).

Signing is idempotent: an already-signed zone answers `Cannot sign zone: the zone is already signed.`, which is treated as success so repeated "Sign zone" clicks converge on signed rather than erroring.

**Getting the DS records out is the non-obvious part.** Technitium splits the information across two calls:

- `zones/dnssec/properties/get` has the key inventory — `keyTag`, `keyType`, `algorithmNumber`, `state`, rollover timings — and **no DS records at all**.
- The DS material lives on the zone's own DNSKEY records, at `rData.computedDigests`, and only on the KSK (a DS attests the key-signing key to the parent). Each KSK yields one digest per type — SHA256 and SHA384 observed — all of which the operator should publish to cover validators of differing sophistication.

The driver joins the two into standard presentation form, `<keyTag> <algorithm> <digestType> <digest>`, mapping Technitium's digest-type *names* back to their RFC 4034 numbers:

```
34619 13 2 DD98135E57B56C0EAB…
34619 13 4 309DB47A617B7E122C…
```

Unlike the PowerDNS agent, this driver reports `keys` as well as `ds_records` — Technitium exposes per-key state and the control plane already models it as #49's `DNSKey` rows.

> ⚠️ A signed zone serves DNSKEY / RRSIG / NSEC / NSEC3 / NSEC3PARAM records that **no bundle describes**. `_DNSSEC_RECORD_TYPES` filters them out of `_get_zone_records`; without that, the full-zone reconcile treats every signing artefact as an extra record and tries to delete the zone's own signatures on every single pass. There is a regression test for exactly this.

**Manual key rollover** (`dnssec_rollover`, #1767) calls `zones/dnssec/properties/rolloverDnsKey?zone=&keyTag=`: Technitium publishes a replacement and retires the old key once it is active, then the agent re-reads the zone so the new DS is reported. Technitium does *not* roll on its own schedule for the KSK (`rolloverDays` defaults to 0 = never; only the ZSK rolls, every `zskRolloverDays`, 30 by default), so this is the way a KSK rolls; republish the DS at the parent afterwards.

### 4B.3c Encrypted transports (issue #741)

Technitium serves **DoT, DoH and DoQ natively** and forwards over all of them — no dnsdist-style sidecar, and no BIND-style "we can receive it but not send it" gap. Everything is driven through `settings/set`.

| Setting | Purpose |
|---|---|
| `enableDnsOverTls` / `dnsOverTlsPort` | inbound DoT (TCP, default 853) |
| `enableDnsOverHttps` / `dnsOverHttpsPort` | inbound DoH (TCP, default 443) |
| `enableDnsOverQuic` / `dnsOverQuicPort` | inbound DoQ (**UDP**, default 853) |
| `dnsTlsCertificatePath` | cert served by all three |
| `forwarderProtocol` | `Udp` / `Tcp` / `Tls` / `Https` / `Quic` |

DoQ is UDP where DoT is TCP, so `doq_port` may legitimately equal `dot_port` — 853 is the RFC default for both, and they do not collide. The firewall layer must open **udp**/`doq_port`, not tcp.

Four behaviours to know, all verified live and all silent if you get them wrong:

- **The certificate must be PKCS #12**, supplied as a file path. PEM is rejected with `DNS Server TLS certificate file must be PKCS #12 formatted`. The bundle ships PEM (that is what `ApplianceCertificate` holds and what BIND9 consumes), so `_write_tls_cert` converts and writes a 0600 `.pfx` into the agent state dir. A cert that fails to parse returns `None` and the listeners stay down — degrade to Do53, never take the daemon with it.
- **Enabling a listener and setting the cert path are independent.** `enableDnsOverTls=true` lands even when the `dnsTlsCertificatePath` in the *same call* is rejected, which would leave a listener enabled with no certificate. So the cert path goes first, in its own call, and the listeners are only enabled once it succeeds.
- **`forwarderProtocol` is silently ignored unless `forwarders` is set in the same call.** Setting the protocol alone returns `{"status":"ok"}` and leaves it at `Udp`. The two are always sent together.
- **Encrypted forwarding sends `name (ip)` per forwarder IP** (#1764). The certificate is validated against the name, and the bracketed IP is what Technitium dials, "instead of trying to resolve it separately" (APIDOCS.md "Name Server Address Format"): `cloudflare-dns.com (1.1.1.1),cloudflare-dns.com (1.0.0.1)` for DoT/DoQ, `https://cloudflare-dns.com/dns-query (1.1.1.1)` for DoH, IPv6 bracketed. The agent used to send the name alone, so the daemon resolved it by plaintext recursion from the root first (defeating the encryption, and SERVFAIL where egress allows only 853/443) and two upstream addresses collapsed into one name. A forwarder that is not an IP literal cannot be paired; with none pairable the bare name is sent. A forwarder's port rides the name part (`dns.quad9.net:8853 (9.9.9.9)`, `https://host:8443/dns-query (ip)`), because Technitium refuses a name and an IP whose ports disagree; the neutral `ip@port` spelling the group validator stores is translated to Technitium's `ip:port` (`[v6]:port`) on the plain-UDP path too, where it used to be sent verbatim and read as a domain name. **Technitium cannot skip certificate validation** (`TlsClientConnection` authenticates against the address's host unconditionally), so `forward_tls_verify = false` is refused on a Technitium group and `forward_tls_hostname` is required for every encrypted transport, `tls` included (422). A row stored before that (`tls`, verify off, no name) is refused by the agent and reported as a partial apply, leaving the previous forwarders in place, and is listed in `technitium_warnings`: sending the bare IPs over `Tls` would fail every forwarded query wherever the certificate carries no IP SAN.

**Recursion and rate limiting ([#1761](https://github.com/spatiumnorth/spatiumddi/issues/1761)).** Both have daemon defaults that stay in force unless sent (recursion `AllowOnlyForPrivateNetworks`; 600 queries/min per IPv4 /32 and 6000 per /24, IPv6 600/1200/6000, averaged over 5 minutes), so every structural apply sends them:

- `recursion`: `Deny` when `recursion_enabled` is false (the bundle already ANDs in the group's `is_recursive`). Otherwise `allow_recursion` decides. The list is read literally (#1817): the stored default, local + private networks `["localhost", "localnets", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10"]` (also what a bundle without the key means), sends `UseSpecifiedNetworkACL` with one deduplicated ACL of loopback plus the private ranges (`localnets` expands to the same ranges the default lists, and a repeated range is sent once); exactly `["any"]` sends `Allow` (open recursion, an explicit choice); empty sends `Deny`. The BIND9 agent renders the same values as `allow-recursion` ([#1786](https://github.com/spatiumnorth/spatiumddi/issues/1786)), so the two engines agree except that BIND's `localnets` is the server's attached subnets and Technitium's is the private ranges. A list sends `UseSpecifiedNetworkACL` with `recursionNetworkACL` as comma-separated CIDRs (`!` denies; `localhost` / `localnets` expand to loopback / RFC 1918 + link-local + ULA, an approximation of BIND's attached-networks `localnets`; an `any` *inside* a longer list expands to `0.0.0.0/0, ::/0`). Named ACLs and unparseable entries are dropped with a warning; if no allow entry survives the result is `Deny`. The mode is checked against the four enum values before sending, because `settings/set` ignores an unknown one silently.
- Rate limits: RRL off (or `rrl_log_only`, which Technitium cannot express) sends empty `qpmPrefixLimitsIPv4` / `IPv6`, which disables the limit, and clears `qpmLimitBypassList`. `rrl_enabled` defaults to false, so on upgrade every existing Technitium group loses the daemon's built-in 600 qpm limit; that is the fix, not a side effect. RRL on sends one per-client limit, `32|N|N` and `128|N|N` with N = `rrl_responses_per_second` x 60, `qpmLimitSampleMinutes` from `rrl_window` (seconds rounded up to minutes), `qpmLimitUdpTruncationPercentage` from `rrl_slip` (100 / slip, 0 = drop), and `rrl_exempt_clients` as the bypass list. This approximates BIND's RRL (identical responses per second); Technitium counts queries per minute. Neither call restarts the daemon: in 15.4.0 `recursion` and the `qpm*` keys are plain property sets (an unchanged `recursion` is a no-op, the qpm setters re-arm the sampling timer), followed by the same config-file save every `settings/set` does.

`forward_transport` accepts `do53` / `tls` / `https` / `quic`, but `https` and `quic` are gated to technitium groups at the API boundary (`_TRANSPORT_DRIVER_GATE`) — BIND 9.20 has no client-side HTTP or QUIC transport, so allowing them on a bind9 group would render a `named.conf` that will not load. `doq_enabled` is gated the same way.

### 4B.3cc Group server options (issue #1763)

The Options tab and `PUT /dns/groups/{id}/options` are driver-agnostic and the bundle carries every option, but the agent applies only some. Parameter names are from Technitium's `APIDOCS.md` ("Set DNS Settings", "Set Zone Options", v15.4.0).

| Option | Technitium |
|---|---|
| `dnssec_validation` | **applied**: `settings/set dnssecValidation` (boolean, default `true`). `no` sends `false`; `yes` and `auto` send `true`. A bundle without the key leaves the daemon alone. |
| `allow_query` | **applied per zone**: `zones/options/set queryAccess` + `queryAccessNetworkACL` on Primary, Secondary, Stub and Forwarder zones (BIND's options-level `allow-query` covers a conditional-forward zone too). `any` (or empty) is `Allow`, `none` is `Deny`, a list of addresses / CIDRs (optionally `!`-negated, in order) is `UseSpecifiedNetworkACL`, with `any` inside a list becoming `0.0.0.0/0,::/0`. `Allow` and an empty ACL are sent too (Technitium reads an empty `queryAccessNetworkACL` as "clear"), so widening a list back to `any` un-restricts the zones. `localhost`, `localnets`, `key X` and ACL names have no equivalent: the API refuses them for a Technitium group, and a row stored earlier is reported once per apply as a partial apply and left as the daemon has it. It does not restrict recursion for names outside every zone; that is Technitium's own recursion setting. A Primary, Secondary or Stub zone's own `allow_query` replaces the group's for that zone, as a zone-level `allow-query` does in BIND (#2263); unset or empty inherits the group's, and a Forwarder zone always uses the group's. A zone list Technitium cannot express is refused by the API too (zone create, update and a move into the group), and one stored earlier leaves an existing zone as the daemon has it; a primary the agent has just created, which it holds at `Deny` until its records land, is released to the group's list in that case rather than to `Allow`. |
| `blackhole` | **refused** (#2263): Technitium has no setting to drop a client's queries by address, so the API answers 422 for a non-empty list on a group with a Technitium server. |
| `trust_anchor_telemetry` | **not supported** (#5976): Technitium sends no RFC 8145 trust-anchor queries, so there is nothing to turn on. A change to `true` is refused. |
| `minimal_responses`, `tcp_clients`, `clients_per_query`, `max_clients_per_query`, `recursive_clients`, `serve_stale_enabled`, `stale_answer_ttl`, `max_stale_ttl`, `ixfr_from_differences`, `max_journal_size`, `notify_defer`, `stale_refresh_time`, `max_recursion_queries`, `max_query_count`, `allow_update_forwarding` | **not supported**: Technitium has no setting for them. The API answers 422 to a change to a non-default value for a group holding a Technitium server (`services/dns/technitium_options.py`); re-posting the stored value, or the default, stays allowed because the form sends every field. The Options tab disables these controls with the reason, except one holding a stored value, which stays enabled so it can be cleared. |
| `forward_policy` | **`only` is the one true value** (#1764). With forwarders set, Technitium resolves through them and never falls back to recursing from the root when they fail (BIND's `forward only`). `first` is the stored default for every group, so the API tolerates `first` over a stored `first`, accepts `only`, and answers 422 to a change *to* `first` once the group holds `only`. A group with forwarders and a stored `first` is listed in `technitium_warnings`. |
| `forward_tls_verify` | **not supported** (#1764): Technitium always validates an encrypted upstream's certificate. The API refuses a change to `false` on a Technitium group; the default `true`, and a stored `false`, stay allowed. |

A value stored before the gate, or before a Technitium server joined the group (agent registration, a server move, a Fleet role assignment), never passes through the PUT gate. `GET`/`PUT /dns/groups/{id}/options` return it in `technitium_warnings`, and the Options tab shows it as a banner.

Not applied either, and refused the same way (#4562): `query_log_enabled`, `response_log_enabled` and the query-log channel settings (query logging is not collected from Technitium servers yet, #742), `rrl_log_only` and `rrl_qps_scale` (the rate limit has neither), and the `dnsdist_*` options (the dnsdist front is PowerDNS only). This section is the Technitium column of the table in §1A.

The gate covers the agent-managed `technitium` driver; the agentless `technitium_api` driver applies no group option.

### 4B.3d Blocklists and the live-pull importer (issue #744)

**Blocklists.** Technitium has no RPZ. It blocks natively, from subscribed URL lists or from a per-domain *blocked zones* set, so SpatiumDDI's effective blocklist entries map onto the latter and its exceptions onto the *allowed* set — Technitium's allowed set is exactly an RPZ passthru. `blockingType` derives from the entries' block modes (`nxdomain` → `NxDomain`; `sinkhole` → `CustomAddress` carrying the list's `sinkhole_ip` plus the other family's unspecified address, or `AnyAddress` — `0.0.0.0` / `::`, what the BIND9 renderer answers — when the list names no address, #2124), and it has the same silent-ignore trap as `zoneTransfer`, so it is validated before sending.

Per-view blocklists **collapse into one flat set**: Technitium's native blocking is server-wide with no view concept, and the driver declines views outright. Collapsing is the honest reading of "block these names on this server" — the alternative would be silently applying one view's list to every client. `is_wildcard` is likewise dropped: Technitium blocks a domain *and* its subdomains by default, so exact-match and wildcard land identically.

The apply **reads the live set with `blocked/export` / `allowed/export`** and leaves a set alone when it already matches the bundle, so a structural apply that did not touch a blocklist rewrites nothing and opens no window without blocking (#1425). `export` is a flat list, one name per line, which `blocked/list` is not: `list` is a one-level *tree browser* whose intermediate nodes appear without being blocked domains, and deleting one removes the whole subtree beneath it — reconciling against a flat read of its root wiped every entry in testing. A set that differs is **diffed against the live one**: the new names are written first with `{kind}/import` in chunks of 5,000 comma-separated names, then the stale ones removed with `{kind}/delete`, 4 at a time over one shared HTTP client (Technitium has no bulk delete; the shared client took 10,000 removals from 91 s to ~10 s and 200,000 take ~3 minutes; #5602). The set is never flushed, so a name that stays blocked is blocked throughout, and a failed import skips the removals (#5597). Never per-domain `blocked/add` or `delete`: each of those rewrites Technitium's zone file, so a 16k-entry list took about 30 minutes and grew roughly quadratically, while `import` saves once per call. Names compare in their IDNA form, which is how Technitium stores and exports them; an error answer to `export` is treated as a difference and rewritten, never as a match.

**Live-pull importer** (`services/dns_import/technitium.py`) — one-shot migration off an existing Technitium install, feeding the same canonical IR and commit pipeline as the BIND9 / Windows / PowerDNS importers.

The difference from those is the record shape. PowerDNS hands back `content` strings that parse straight into a value; Technitium hands back structured `rData` whose field names do not match its own *write* API and which renders numeric rdata as enum names. `_rdata_to_value` is the inverse of the agent's `_normalize_rdata` — `{"certificateUsage": "DANE-EE", "selector": "SPKI", "matchingType": "SHA2-256"}` becomes `3 1 1 <hex>`. Unknown enum members pass through unchanged so a future Technitium release degrades to one odd record rather than an exception mid-import.

Technitium's own `internal: true` zones (`localhost`, the loopback reverse zones) are never offered, `zones/list` is followed across `totalPages`, the console URL is normalised like the `technitium_api` driver's (`…/api` accepted, a scheme-less URL refused) and `verify_tls` can be turned off for a self-signed server (#1777). The SOA `responsiblePerson` arrives in email form (`hostmaster@example.com`) and is converted to domain form with the local part's dots escaped; one BIND9 cannot serve is dropped with a preview warning. A preview may carry the managed `technitium_api` server it came from (`source_server_id`) so the commit does not push the records back to it. Only `Primary` zones are imported. Secondary / Stub / Forwarder / Catalog are reported as warnings — a secondary is a copy of someone else's data, and importing it would mint rows SpatiumDDI then serves authoritatively. Disabled records are skipped too, since importing one would resurrect something the operator had turned off. And because Technitium answers HTTP 200 even on failure, `_unwrap` checks the body's `status` — that is the only place an expired token surfaces.

### 4B.3e Config drift (issue #61)

`pull_zone_records` AXFRs the zone off the Technitium host, the same path BIND9's drift uses. Technitium's own REST API would be the more natural source — it is exactly what the live-pull importer reads — but that API listens on loopback `:5380` inside the agent's container and the control plane cannot reach it (#1776), so the control plane goes over DNS.

**Behind the appliance DNS VIP ([#1470](https://github.com/spatiumnorth/spatiumddi/issues/1470)).** With `dns_vip` set the DNS pods drop hostNetwork and sit behind a MetalLB LoadBalancer, so the node address in `DNSServer.host` accepts nothing on `:53`. For an agent-managed server (BIND9 or Technitium), a transfer whose TCP connection is *refused* is retried once at that server's own pod address, on the same port and with the same key (`axfr_zone_records(fallback_hosts=…)`, fed by `transfer_fallback_hosts`). The pod address is `DNSServer.last_seen_ip`: the agent heartbeats the in-cluster API Service from its pod, so the heartbeat's source is exactly where that member's daemon listens. The VIP itself is never dialled: in-cluster traffic to it is balanced across every pod labelled `spatium.io/dns-vip`, every member of every DNS group, so a per-server drift row read through it would describe an arbitrary member, and a member whose daemon is down would read as in sync. Only a refusal triggers the retry (a timeout or no-route is reported as it is), and nothing is retried when `dns_vip` is unset. A pod that restarted takes a new address, so a transfer in the seconds before its next heartbeat can fail; the next run succeeds. Windows, cloud and operator-run servers are never redirected.

**The transfer is TSIG-signed** ([#734](https://github.com/spatiumnorth/spatiumddi/issues/734)). `allow transfer` defaults to `none` → `zoneTransfer: Deny`, which used to mean drift could never read anything on a stock install. So when the group has TSIG keys, `_zone_options_payload` renders `zoneTransfer: Allow` **plus** `zoneTransferTsigKeyNames`, and the control plane signs with the group key.

That is a *narrowing*, not an opening, and the reason is in Technitium's own source: `DnsServer.cs` runs two gates in sequence, `IsZoneTransferAllowed` (address/policy) and then `IsTsigAuthenticated`, and the second returns "no auth needed" **only** when the key-name set is empty. So `Allow` + non-empty key names means *any source, but the request must be signed by one of these keys* — the same posture BIND9 renders as `allow-transfer { key "…"; };`, and stricter than an address ACL, which admits anyone who can occupy the address.

A group with **no** key stays at `Deny`: without a key there is nothing to authenticate with, so `Allow` would be a plain open-AXFR hole. That case surfaces on the drift row as `unsupported`, naming the missing key. An operator-set network ACL is never overridden — the keys are added as the second gate alongside it.

A refused transfer is surfaced as an error on the drift row rather than an empty diff — an empty diff from a refused transfer would read as "in sync", which is the worst possible answer.

### 4B.4 Record type mapping

Technitium's API takes structured per-type params rather than PowerDNS's single wire-format `content` string — e.g. `ipAddress` for A/AAAA, `cname` for CNAME, `exchange`+`preference` for MX, `target`+`priority`+`weight`+`port` for SRV. SVCB/HTTPS: the driver parses the BIND-zone-file-style rdata string SpatiumDDI stores (`'1 . alpn="h2,h3"'`) into Technitium's `svcPriority`/`svcTargetName`/`svcParams`. `svcParams` is every key and value separated by `|` (`alpn|h2,h3|port|443`, a multi-value param keeping its commas), or `false` for none; `ech` and unnamed `keyNNNNN` params go as hex and by key number. Technitium has no relative names, so every name a record points at (SVCB/HTTPS target, CNAME, DNAME, NS, PTR, MX exchange, SRV target, NAPTR replacement) is resolved by one rule before it is sent, as a zone file would read it: `@` is the zone, a trailing dot is absolute, anything else is `value.zone`, and `.` (Null MX, SRV "no service") is sent as `"."` because an empty parameter is read as missing. Read-backs and imports keep the trailing dot, so a stored value is absolute for BIND9 too. A bundle without the `name_target_rule` marker (cached by an older control plane) keeps the absolute reading of a dot-less target (#1513, #1698, #1759).

### 4B.5 Still outstanding

The v1 fast-follow list has been worked off. **Shipped since:** online DNSSEC
signing ([#740](https://github.com/spatiumnorth/spatiumddi/issues/740), §4B.3b),
native DoT/DoH/DoQ listeners plus encrypted upstream forwarding
([#741](https://github.com/spatiumnorth/spatiumddi/issues/741), §4B.3c),
secondary / stub / catalog zones and TSIG transfer
([#743](https://github.com/spatiumnorth/spatiumddi/issues/743), §4B.3a), and the
live-pull importer + native blocklist wiring
([#744](https://github.com/spatiumnorth/spatiumddi/issues/744), §4B.3d).

What is left:

- **Query-log shipping** ([#742](https://github.com/spatiumnorth/spatiumddi/issues/742)) — Technitium's query logging is API/DB-backed (`/api/logs/query*`), not a tailable text file like BIND9's `query_log_file` or PowerDNS's redirected stderr capture, so it needs a poll-and-diff shipper rather than the existing file-tailing `QueryLogShipper`. Until it lands, a Technitium group's queries do not reach the Logs page's **DNS Queries** tab.
- **ANAME / APP / FWD record types** — Technitium-proprietary, and a different shape than PowerDNS's ALIAS/LUA rather than a drop-in equivalent, so they need their own design pass.
- **Views** — declined outright, not deferred. Technitium has no view concept, which is also why per-view blocklists collapse into one flat set (§4B.3d).

### 4B.6 Image

`ghcr.io/spatiumnorth/dns-technitium` builds `FROM technitium/dns-server:<pinned>` (Ubuntu 24.04 + .NET 10, **not Alpine** — see `docs/deployment/DNS_AGENT.md` §7 for why) with the `spatium_dns_agent` wheel layered on top. Healthcheck queries the RFC 6761 reserved `invalid.` TLD rather than a CHAOS-class query — confirmed empirically that Technitium REFUSES `id.server`/`version.bind` CH TXT entirely, unlike BIND9/PowerDNS.

---

## 4C. Technitium — agentless (`technitium_api`), issue [#810](https://github.com/spatiumnorth/spatiumddi/issues/810)

Two Technitium drivers ship, and the difference is **who owns the daemon**:

| | `technitium` (§4B) | `technitium_api` (this section) |
|---|---|---|
| Who runs the daemon | SpatiumDDI — we deploy the container | The operator, wherever they already have it |
| Who talks to the API | The co-located agent, over `127.0.0.1:5380` (the daemon listens on loopback only, #1776) | The control plane, over the network |
| Auth | Agent mints its own token on first boot | Operator pastes a permanent token |
| Config channel | ConfigBundle long-poll | None — writes are synchronous |
| Deploy step | Run a container | None |

They coexist. A `DNSServerGroup` is single-driver (§5.1), so a mixed estate is one group each.

### 4C.1 Why it exists

Technitium was the only backend SpatiumDDI supported in *one* shape. BIND9 has the agent path and RFC 2136; Windows DNS has Path A and Path B; the cloud providers are agentless-only. An operator with an existing Technitium install had to migrate off it with the #744 importer, stand up a second one under our agent, or not use SpatiumDDI — for the backend whose entire control surface is a plain HTTP API and is therefore the *easiest* one to drive remotely.

### 4C.2 Shape — agentless, but not cloud

`TechnitiumAPIDriver` subclasses `CloudDNSDriverBase` (§4A.1), which despite the name is really "agentless driver that keeps a credential dict". What does **not** carry over is membership of `CLOUD_DNS_DRIVERS`, the set that gates the cloud-import flow and the hosted-provider UI. The registry therefore has three sets, not two:

| Set | Members | What it gates |
|---|---|---|
| `AGENTLESS_DRIVERS` | windows_dns, technitium_api, 8 cloud | Synchronous record-op apply |
| `CREDENTIALED_DNS_DRIVERS` | technitium_api, 8 cloud | `cloud_credentials` on server create/update |
| `TOPOLOGY_PULL_DRIVERS` | the above + windows_dns | `pull-zones` + sync-from-server |

`supports_topology_pull()` replaced two inline `driver == "windows_dns" or driver in CLOUD_DNS_DRIVERS` comparisons in `api/v1/dns/router.py` that had to be kept in step by hand.

### 4C.3 Credentials

```json
{"api_url": "https://dns.example.com:53443",
 "api_token": "<permanent API token>",
 "verify_tls": true}
```

Fernet-encrypted into `DNSServer.credentials_encrypted`, the same column every other credentialed driver uses — **no migration**. `host` / `port` on the row stay meaningful: they are the DNS service address, not the API's.

`api_url` is the web-service root, not the `/api` path; the driver strips back to `scheme://host[:port]` so pasting either works. A bare hostname with no scheme is **refused rather than guessed** — defaulting to `http://` would put the bearer token on the wire in cleartext.

`verify_tls` defaults to true and only an explicit `false` turns it off, so a credential blob written before the field existed stays strict.

Auth is `Authorization: Bearer`, required for everything since Technitium 15.0. The operator mints the token at Administration → Sessions → Create Token. Technitium's own docs recommend a dedicated limited user for token use, so use a user in the built-in **DNS Administrators** group — not Administrator. (Zones: Modify + DnsClient: View is *not* enough: `zones/delete` checks the section's Delete flag, and zone-level checks consult only each zone's own ACL, which for a pre-existing zone names only its creator, Administrators and DNS Administrators — the probe then reports 0 zones.) Technitium **15.0 or later** is required; a 14.x server answers `invalid-token` to the Bearer header and the probe says so. The token inherits that user's permissions, including Technitium's per-zone ACLs.

SECURITY: the URL is operator-supplied and the *server* dials it, so create/update runs it through `app.core.ssrf.assert_safe_target`. Advisory, not blocking, per that module's contract — a co-located Technitium on the appliance's own loopback is a legitimate target.

### 4C.4 The trap: errors arrive as HTTP 200

Technitium answers `{"status": "error" | "invalid-token" | "2fa-required", …}` with a **200 status line**. A driver that trusts `raise_for_status()` reads every auth failure as an empty success — and an empty zone list handed to a sync diff is exactly the [#430](https://github.com/spatiumnorth/spatiumddi/issues/430) shape that proposes deleting everything SpatiumDDI knows about. Non-negotiable #5 in one sentence.

`_unwrap` is the only path responses are read through, and it distinguishes:

- `invalid-token` → names the console page that fixes it. The single most common operator error; a generic "error" sends people reading zone config instead.
- `2fa-required` → says to use a permanent token rather than a session one.
- no envelope at all → reports the HTTP status. A reverse proxy's error page must raise, never read as zero zones.

### 4C.5 rdata translation is shared, three ways

Technitium's read API does not echo back the params its write API takes: it renames keys, and renders TLSA/SSHFP numeric fields as enum *names* (`tlsaSelector=1` reads back as `selector: "SPKI"`). Both directions live in `app/services/technitium/rdata.py`, consumed by this driver *and* the #744 importer.

The agent driver (`agent/dns/spatium_dns_agent/drivers/technitium.py`) keeps a **third copy** it cannot share: it ships in the agent image as a separate Python package and cannot import from `app`. Do not delete either side thinking it is dead code.

Two details are worth knowing before touching either.

**Value params are load-bearing on `delete`.** That is how Technitium identifies which member of an rrset to remove, and SpatiumDDI keys records per value — so dropping them takes out a sibling round-robin A record rather than the intended one.

**`overwrite=false` on an update is a bug, not a style choice.** Technitium *appends* at that setting, so editing `www A 10.0.0.1` to `10.0.0.2` leaves the zone answering both, round-robin. That is documented at length in the agent driver, verified live against 15.4.0 — and it is worse here, because there is no structural reload to eventually re-converge it.

The write path therefore mirrors the agent's:

| op | shape |
|---|---|
| `update` with `change.rrset` (#783) | replay the whole set — member 0 with `overwrite=true` to clear, the rest appended. This also removes any value at that name and type that SpatiumDDI does not hold, since the op does not carry the old value to delete |
| `create` (#1769) | append every member with `overwrite=false`, never clearing, so a record the operator keeps at the name (a site-verification TXT beside an SPF TXT) survives. CNAME / DNAME are single-valued and replace |
| DNS pool member (`rrset_action: add`, no `rrset`) | one append, never a replace: pool members share a name and type, and a replace left the pool serving only the last member written |
| `update` without a set (`rrset is None`) | single-value REPLACE, per the `RRsetData` contract's fallback rule |
| every write and every record read | the zone is looked up first, and refused when Technitium answers with an enclosing zone (it resolves a missing `zone=` to the nearest parent, so a write would land there and report success; a read would import the parent's records under mangled names) |
| empty `members` | the RRset should not exist → value-scoped delete |
| `delete` | value-scoped, always. The survivors are already correct on the server; a wipe-and-rebuild would open a window where the name serves less than it should |

Three exact error messages are **not** failures: `Cannot add record: record already exists.` on a replayed create, `Cannot delete record: no such record exists.` on a delete of something already gone, and `Zone already exists: <zone>` on a zone create. Each means the server is already in the state the op asks for, which is what a replayed op should find (non-negotiable #9). Crucially they must not abort a multi-member RRset write partway — one member the server already has does not make the rest optional. They are compared whole, never as a substring (#1770): Technitium's CNAME/DNAME conflict refusals mean the record was *not* written, so they fail the op. A primary zone answers `Cannot add record: a CNAME record cannot exists with other record types for the same name.` (`AuthZone.TrySetRecords`, v15.4.0 `AuthZone.cs:135/145`); `Cannot add record: CNAME record already exists for the same name.` (`AuthZone.cs:817`) is the base-class `SetRecords` text and contains "already exists", the substring that used to be swallowed. So does `Record already exists. Use overwrite option …`: Technitium raises it for a CNAME / DNAME add with `overwrite=false` whenever *any* record of that type holds the name, whatever its value, and the drivers only send `overwrite=false` for a record the server lacks — so it means a different one is there. `is_idempotent_noop` in `services/technitium/rdata.py` and the agent's `_is_record_noop` / `_is_zone_exists` match the same set.

### 4C.6 Zone types

`pull_zones_from_server` preserves Technitium's own zone type rather than reporting everything as `Primary` the way the cloud base does — a hosted provider serves nothing else, Technitium serves Secondary / Stub / Forwarder too. Non-Primary zones come back with `manageable: false`, and the sync-from-server auto-import path skips those rather than adopting them: importing a Secondary as `zone_type="primary"` would claim authority over a zone this server only transfers. They land in the result's `zones_skipped_system` list alongside SpatiumDDI's own reserved names. The key is absent for every other driver, and absent means adoptable.

Zone **create** is Primary-only, matching `capabilities()["zone_types"]`, and refuses anything else rather than defaulting. Silently creating a Primary for a secondary/stub/forward zone would mint an *empty* authoritative zone on the operator's live server — the whole domain would start answering NXDOMAIN from a server that used to transfer or forward it. Delete is unrestricted: refusing to remove a secondary SpatiumDDI tracks would strand it.

Technitium's own internal zones (`localhost` and the loopback / zero / broadcast reverse zones such as `127.in-addr.arpa`, `0.in-addr.arpa` and `255.in-addr.arpa`; never RFC 1918 ranges) carry `internal: true` and are dropped.

### 4C.7 Probe — and the endpoint that finally calls one

`probe()` uses `/api/dnsClient/healthCheck`, which Technitium documents as the automated-health-check call: it confirms the process is up *and* that it resolves, and generates **no query-log entries**, which matters because a UI polls it. A failure counting zones afterwards downgrades the message but keeps the probe green, because a token legitimately scoped to a subset of zones must not render as a red X on a working connection. The exception is `invalid-token` on that listing, which fails the probe: from 15.5 Technitium answers the health check without any session for a request from loopback (for Docker's own healthcheck), so behind a reverse proxy on the Technitium host the health check proves nothing about the token ([#2238](https://github.com/spatiumnorth/spatiumddi/issues/2238)).

`CloudDNSDriverBase.probe` has existed since #37 with **no caller**: nothing in the API, tasks or services invoked it, so the answer to "did that token work?" was "wait for the next sync to fail". #810 adds `POST /api/v1/dns/groups/{gid}/servers/{sid}/test-connection`, which probes a saved server with its stored credentials and returns `{ok, message}`. It covers every driver in `CREDENTIALED_DNS_DRIVERS`, so the eight cloud drivers get it too. Post-save only — the credentials come from the row, unlike `/test-windows-credentials`, which also accepts plaintext for a pre-save dry run.

### 4C.7a Experimental in 1.0 — the supported scope, enforced ([#1784](https://github.com/spatiumnorth/spatiumddi/issues/1784))

`technitium_api` writes into a server SpatiumDDI does not own and has no reconcile loop, so for 1.0 it is labelled **experimental** (`capabilities()["experimental"] is True`; an *Experimental* label on the driver picker, the server row and detail, and the group page) and its supported scope is enforced with 422s instead of being left to fail silently. Every refusal names `technitium_api is experimental in 1.0` and the reason.

Supported:

- **One server per group.** A second `technitium_api` server is refused on server create, on a driver change via update, and on a move into the group (`ensure_group_single_driver`). A second server never received zones the first was given (#1771).
- **Zones SpatiumDDI creates, Primary only.** A non-Primary zone create is refused. If the zone already exists on the server, create adopts it only when it is an **empty Primary** (no records beyond the apex SOA and NS; a delegation NS below the apex counts as a record); a Secondary / Stub / Forwarder of the same name, or a Primary holding records, is a 409 naming what was found, because a later delete from SpatiumDDI would remove the operator's zone (#1775).
- **Records** on those zones, over the REST API as in §4C.2.
- **The zone's apex** (#1774, #1779): Primary NS (MNAME), Admin Email (RNAME), the SOA timers, the zone TTL and the apex NS set are written when the zone is created and on every change to them (`TechnitiumAPIDriver.apply_zone_apex`, from `services/dns/technitium_api_apex.py`; the translation is `services/technitium/apex.py`, the agent's `_zone_apex` kept in step by a parity test). A failure is a 502 and the request is not saved; a create whose apex fails removes the zone it just made. The SOA is written only when it differs, since each update bumps the serial.
- **The serial** is Technitium's own: it starts at 1 and every write moves it on, so it cannot be made equal to SpatiumDDI's. A SOA update carrying a serial higher than the stored one is adopted as given (`ApexZone.GetNewSerial`, 15.4.0), so a zone behind SpatiumDDI's serial (a new server, or a zone re-created at 1, which would strand an external secondary) is raised to it, and one already at or past it is left alone: the serial is never lowered. What the sync pill shows is READ BACK from the server (`zones/records/get`), never the serial that was asked for, and is read again after every record write, which also raises a serial that has fallen behind ours (`reconcile_zone_serial`, from the agentless record dispatch; the agent does the same in `apply_record_op` and reports it through `reached_serial`). Zones the post-commit provisioner creates (imports, a subnet's reverse zone) get their apex there too; and a Technitium server reads as in sync at or past the zone's serial (`zone_state_in_sync`). The agent-managed driver does the same (`served_zone_serials` / `periodic_served_serials`): a zone the daemon does not hold, or refused at create, is not reported at all instead of at the bundle's serial. A server with Technitium's SOA date scheme on (`useSoaSerialDateScheme`) numbers by date and ignores the serial offered, so a zone behind SpatiumDDI's stays behind and reads as drift.

Refused (422), because the driver never writes them (#1769, #1771, #1775 track the 1.1 fixes):

- **DNS pools** on the group: pool create and pool member add (a pool collapses to one member).
- **Zone settings** `allow_query` / `allow_transfer` / `also_notify` / `notify_enabled`, which need the group's ACL and TSIG-key translation the agent does from its bundle, and changing `zone_type` away from Primary. On update only a *changed* value is refused, so a zone that already holds one can be re-saved, or put back to the default.
- **Group options** (`PUT …/options`): changing a value from the stored one is refused; an unchanged re-save, or a change back to the column default, is not. **Catalog zones**: turning `catalog_zones_enabled` on is refused, turning it off is not.
- **Blocklist assignment** to the group (new assignments only).
- **Moving a zone into** such a group when it is non-Primary, has pools, or carries a setting above. The move preview reports it as `technitium_api_refusal` and the move dialog blocks on it, so preview and commit agree.
- The Operator Copilot's `create_dns_zone` is held to the same zone rules in its preview and its apply.

The UI hides what it would refuse on such a group: the zone dialog offers Primary only and drops Primary NS / admin email / default TTL, the group's Options tab is hidden, and the zone's Pools view lists existing pools without a *New Pool* button.

**Groups that already violate the scope** (two servers, existing pools) keep serving: nothing is removed or disabled. The group response carries `scope_warnings`, rendered as a banner on the group page, and only *new* changes are refused. Other drivers are untouched.

### 4C.8 Not in scope for this driver

DNSSEC signing, forwarders and the native blocklists stay on the agent-managed driver. `capabilities()` advertises `dnssec_online: false` and `technitium_api` is absent from `_DRIVER_GATED_OPERATIONS["dnssec_sign"]`, so the sign endpoint refuses it with the same Technitium 422 as the agent driver (#3806); DNSSEC is unsupported on Technitium in 1.0. Also deferred: query-log polling (`/api/logs/query` is paginated with time filters, so a control-plane poll-and-diff shipper is straightforward here in a way it is not on the agent path — see [#742](https://github.com/spatiumnorth/spatiumddi/issues/742)), Technitium's DHCP API (a separate driver, not part of this one), clustering (`node` param on most calls), and DNS Apps.

---

## 5. Driver Selection and Registration

Drivers are registered by name and instantiated by the service layer:

```python
# app/drivers/dns/__init__.py
_DRIVERS: dict[str, type[DNSDriver]] = {
    "bind9": BIND9Driver,
    "powerdns": PowerDNSDriver,
    "technitium": TechnitiumDriver,
    # Agentless Technitium (#810): an install the operator already runs.
    "technitium_api": TechnitiumAPIDriver,
    "windows_dns": WindowsDNSDriver,
    # Agentless cloud-hosted DNS providers (issue #37, Part B).
    "cloudflare": CloudflareDNSDriver,
    "route53": Route53DNSDriver,
    "azure_dns": AzureDNSDriver,
    "google_dns": GoogleCloudDNSDriver,
    # Token-only providers (issue #327) — single API token, plain JSON.
    "digitalocean": DigitalOceanDNSDriver,
    "hetzner": HetznerDNSDriver,
    "linode": LinodeDNSDriver,
    "vultr": VultrDNSDriver,
}

# Drivers whose record ops run from the control plane directly, no agent.
AGENTLESS_DRIVERS: frozenset[str] = frozenset(
    {"windows_dns", "technitium_api", "cloudflare", "route53", "azure_dns",
     "google_dns", "digitalocean", "hetzner", "linode", "vultr"}
)
# The cloud subset (used by the cloud import + sync-from-server widening).
CLOUD_DNS_DRIVERS: frozenset[str] = frozenset(
    {"cloudflare", "route53", "azure_dns", "google_dns",
     "digitalocean", "hetzner", "linode", "vultr"}
)

def get_driver(server_type: str) -> DNSDriver:
    cls = _DRIVERS.get(server_type)
    if cls is None:
        raise ValueError(f"Unknown DNS driver: {server_type!r}")
    return cls()
```

### 5.1 Per-group driver homogeneity

Each `DNSServerGroup` is **single-driver**. The control plane rejects mixing drivers within one group because catalog-zone semantics, AXFR/IXFR shape, and the gate logic for driver-only features (PowerDNS's ALIAS / LUA, BIND9's views and RPZ, Technitium's DoQ and encrypted forwarding) all assume every member of the group runs the same driver.

Mixed installs work via multiple groups:

- "Internal-zones" group runs PowerDNS (LMDB-backed, fast apply, ALIAS records for apex)
- "External-zones" group runs BIND9 (battle-tested, RPZ for outbound blocklists, well-known operator surface)
- "Edge-technitium" group runs Technitium (REST-API driven like PowerDNS, native DoT/DoH/DoQ listeners and encrypted upstream forwarding — see §4B.3c)

### 5.2 Decision tree — when to pick which driver

| You want... | Pick |
|---|---|
| Reference impl, BIND muscle memory, RPZ blocking | **BIND9** |
| ALIAS records (CNAME at apex) | **PowerDNS** |
| LUA records (computed responses, geo-routing) | **PowerDNS** |
| One-toggle online DNSSEC | **PowerDNS** (BIND9 signs inline from a policy; Technitium signs structurally from the bundle, #1767) |
| Manual NSEC3 + KSK / ZSK rollover control | **BIND9** |
| First-class views / split-horizon (issue #24) | **BIND9** |
| Catalog zones as **producer** | BIND9, PowerDNS or Technitium (agent-managed; `technitium_api` refused) |
| Catalog zones as **consumer** | None inside a group (#3764): members get every zone in their bundle. External BIND secondaries consume the producer's catalog (§2.8) |
| Native DoT / DoH with no sidecar | **BIND9** or **Technitium** |
| DNS-over-QUIC, or encrypted *upstream* forwarding over DoH / DoQ | **Technitium** (BIND 9.20 has no client-side HTTP or QUIC transport; pdns doesn't forward at all) |
| Query logs on the Logs page | **BIND9** or **PowerDNS** (Technitium pending, §4B.5) |
| Simple REST-driven primary zones, minimal footprint | **PowerDNS** or **Technitium** |
| Active Directory-integrated DNS | **Windows DNS** (separate path) |
| A Technitium server that **already exists** and should stay where it is | **`technitium_api`** (agentless, §4C) — nothing deployed, no agent, no migration |

BIND9, PowerDNS, and Technitium drivers are all supported indefinitely. PowerDNS landed in issue #127 as a second driver; Technitium landed as a third, not a replacement for either.

**Picking between the two Technitium drivers** comes down to one question — do you want SpatiumDDI to *run* the daemon?

- Yes → `technitium` (§4B). Encrypted transports, forwarders, blocklists, DNSSEC signing on the agent-managed driver (#1767), catalog zones as a producer (#1766).
- No, it's already running → `technitium_api` (§4C). Zones and records only; the rest stays managed in Technitium's own console.

A group is single-driver, so servers of the two kinds live in separate groups.

---

## 6. Error Handling

There is no dedicated driver-exception hierarchy. Drivers raise plain exceptions and let the caller decide how to surface them:

- **BIND9 / Windows DNS** raise stdlib `RuntimeError` / `ValueError` on bad input or a hard failure (e.g. `BIND9Driver.apply_record_change` raises `RuntimeError` when no TSIG key is configured rather than ever sending an unsigned update; the Windows PowerShell helpers `raise ValueError` on an unsupported op / record type).
- **Cloud drivers** (`CloudDNSDriverBase` and its subclasses) raise `CloudDNSError` ([`drivers/dns/_cloud_base.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/drivers/dns/_cloud_base.py)) — each provider's `_unwrap` / `_wrap_errors` / `_wrap_call` helper normalises the raw SDK/HTTP fault into an operator-facing `CloudDNSError` message first (§4A.5).

Rules every driver follows:

- **Never swallow errors silently.** A single record op either succeeds or raises; the caller is responsible for isolation (see below).
- **Log via structlog**, not bare strings — `logger.info("powerdns.apply_record_change.formulated", server=…, zone=…, op=…)` is the house style; errors carry the failing op's identifying fields.
- **Be idempotent where possible** — re-running create/update/delete against an already-converged server is a no-op (e.g. cloud `DELETE` of a non-existent rrset is treated as success; PowerDNS re-sign skips when keys exist).

**Per-op isolation lives in `apply_record_changes`, not in the driver methods.** The default batch loop on `DNSDriver` (§1) catches each per-op exception and records it as `RecordChangeResult(ok=False, error=str(exc))` so one bad record never poisons the rest of the batch. Whole-batch failures (connection refused, auth, a malformed generated script) still propagate by raising from the driver.

The service layer turns those outcomes into persisted state. [`services/dns/record_ops.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dns/record_ops.py) writes a `DNSRecordOp` row per op, marking it `state="applied"` (clearing `last_error`) on success or `state="failed"` with the truncated `last_error` on exception, so operators get a per-op audit trail either way. Agentless dispatch happens only after the surrounding transaction commits (#1539): the op row is the outbox, written `pending` in the transaction and dispatched from a listener on the session's *root* transaction end — not `after_commit`, which also fires on a savepoint release and runs while the committing connection is still checked out (a Celery `task_session` pool has exactly one). So a request whose commit fails never reaches the provider. The dispatch **claims** the rows first (`pending` → `in_flight` by a conditional UPDATE, committed), calls the driver holding no database connection, and records the outcome in a second short session, only on rows still carrying its claim. The beat sweep claims the same way under `FOR UPDATE SKIP LOCKED`, so the two can never send one op concurrently, however long a Windows batch takes. On an agentless `in_flight` row, `next_attempt_at` is the claim's lease (10 min + 1 s per op): past it the sweep counts a failed attempt and returns the row to the retry path. A process that dies between commit and claim leaves a committed `pending` row (left to it for 120 s by `next_attempt_at`) which the sweep replays; a provider refusal is rescheduled with backoff (#1538) and audited as its own `agentless_push_failed` row. A whole-batch exception fails every row in the batch with the same error. Retry, where applicable, is the caller's concern (e.g. Celery task retries on the agent push path) — the driver itself does not retry.

**A retry is decided when it is sent (#7083).** An agentless op that had to wait, or that has a newer or older unfinished op of the same zone, name and type beside it, is not replayed as queued. [`services/dns/agentless_reconcile.py`](https://github.com/spatiumnorth/spatiumddi/blob/main/backend/app/services/dns/agentless_reconcile.py) reads what the zone holds for that name and type at that moment and sends that, plus the removal of the values SpatiumDDI itself held or was told to replace (an edit records the value it replaces in the op row). A delete leaves a value SpatiumDDI never held alone. An edit or an added value removes it at Cloudflare, DigitalOcean, Linode and Vultr, as every change there does (#7075), and Windows DNS writes the whole set of the name and type. The older waiting ops are marked `superseded` by the op that was sent, and a change that commits while a call is under way puts the sent op back to `pending`, so the name is sent once more.

---

## 7. Local Config Cache (DNS Agent)

Same agent caching model as DHCP (see DHCP spec). For DNS:

- Cached config includes: all zones + all records the server is authoritative for
- On control plane outage: DNS server continues serving from its own zone data (it always does — DNS servers are not stateless)
- The agent ensures the **last-known-good config** (zone files DB) is preserved
- On reconnect: agent fetches diff of changes made during outage and applies incrementally

### BIND9 Cache
- Zone files on local disk ARE the cache — BIND9 serves from them natively
- Agent tracks which zone file versions were last pushed by SpatiumDDI
- On reconnect: compare SpatiumDDI DB serial vs. zone file serial; apply missing changes

### PowerDNS Cache
- LMDB file at `/var/lib/powerdns/pdns.lmdb` IS the cache — `pdns_server` serves from it natively
- Agent tracks the last-applied `ConfigBundle` ETag in `/var/lib/spatium-dns-agent/config/current.etag` (alongside the cached bundle in `config/current.json`)
- On reconnect: long-poll picks up any new ETag, the agent reconciles by GET-ing PowerDNS's current zone list and PATCHing the rrset diff against the new ConfigBundle. Same convergence shape as BIND9.


## 8. Dynamic-update (RFC 2136) ACLs (issue #641)

The driver ABC exposes what a backend can express for operator-configured
dynamic-update ACLs via a capability descriptor + a validator:

```python
@property
def dynamic_update_caps(self) -> DynamicUpdateCaps: ...
def validate_update_acl(self, zone_name, entries) -> list[str]: ...  # warnings; raises on unsupported
```

`DynamicUpdateCaps` flags: `supports_ip_acl`, `supports_tsig_acl`,
`supports_name_scoping`, `supports_per_type`, `coarse_enum_only`. The base
class defaults every flag to **False** (feature unsupported), so cloud
drivers 422 the write for free; drivers override to opt in.

| Driver | ip | tsig | name-scope | per-type | render path |
|---|---|---|---|---|---|
| **BIND9** | ✅ | ✅ | ✅ | ✅ | coarse `allow-update` or fine `update-policy` (agent `_render_allow_update` / `_render_update_policy`) |
| **PowerDNS** | ✅ | ✅ | ⬜ | ⬜ | `dnsupdate=yes` + per-zone `ALLOW-DNSUPDATE-FROM` / `TSIG-ALLOW-DNSUPDATE` metadata |
| **Windows DNS** | ⚠️ | ✅ | ⬜ | ⬜ | `coarse_enum_only` — maps to `None` / `Secure` / `NonsecureAndSecure` over WinRM |
| **Cloud (R53/Azure/CF/Google)** | ⬜ | ⬜ | ⬜ | ⬜ | N/A — no RFC 2136; feature disabled |

`validate_update_acl` returns human-readable **warnings** for
lossy-but-accepted mappings (an IP entry is UDP-spoofable; on a
`coarse_enum_only` backend an IP entry opens the zone wider than the CIDR)
and **raises** `ValueError` (surfaced as a 422 by the API) on a
hard-unsupported entry — any entry on a no-surface driver. For a
name-scoped / per-type / `deny` ACL (which must render as `update-policy`,
TSIG-identity only) it also rejects any IP entry in the same ACL, and
requires a `name_pattern` for the ruletypes that take a name
(`subdomain` / `name` / `wildcard` / `self`).

### 8.1 BIND9 agent rendering

The **agent** (`agent/dns/spatium_dns_agent/drivers/bind9.py`) is the
authoritative renderer on an appliance. It picks ONE clause per zone:

1. **Coarse** — `_render_allow_update(zone, group_key)` builds one
   `allow-update { … }` mixing the always-present group loopback key with
   the operator ACL's grant entries (`<cidr>;` / `key "<name>";`). Used when
   no entry needs the fine-grained path.
2. **Fine-grained** — `_render_update_policy(zone, group_key)` builds an
   `update-policy { … }` when `_zone_needs_update_policy` sees any
   `name_scope` / `record_types` / `deny` entry. Renders
   `grant <groupkey> zonesub ANY;` (loopback; `ANY` because the default
   type list leaves out the SOA a record op carries, #2835 — only for the
   group's own key, which the bundle marks `loopback`; an operator key
   standing in for a group without one keeps a bare `zonesub`) + one
   `<grant|deny> <keyname> <ruletype> [<name>] [<types>];` per operator
   entry. IP entries are skipped (rejected upstream).
3. Every TSIG key in the bundle renders a `key { … }` block (not just
   `tsig_keys[0]`), so an operator key named in either clause is defined —
   BIND rejects a stanza that references an undefined key.

The control-plane driver mirrors the same selection in
`_render_update_clause(zone)` (`backend/app/drivers/dns/bind9.py`) for the
preview / agentless path.

Dynamic zones also render `allow-transfer { key "<group-key>"; };` so the
ingest-back worker can AXFR the live zone from loopback (see DNS.md §19.5).

### 8.2 PowerDNS (coarse, P3)

PowerDNS is coarse-only — no per-name / per-type / `deny`, so
`validate_update_acl` rejects those fields. Enforcement is two parts:

1. **Global** — the agent renders `dnsupdate=yes` in `pdns.conf`
   (`_render_conf`) instead of the old `dnsupdate=no`. It's enabled
   unconditionally because per-zone metadata is the real gate (a zone with
   no allow-metadata rejects every update), so it's a no-op for zones
   without an ACL. `dnsupdate` is a **startup** setting, so a pdns already
   running with it off only picks this up on the next container restart.
2. **Per-zone** — the agent's `_reconcile_zones` calls
   `_apply_dynamic_update` per zone, which (a) imports the referenced TSIG
   keys into pdns via the `tsigkeys` API and (b) sets the zone metadata via
   the REST API: `ALLOW-DNSUPDATE-FROM` ← grant IP/CIDRs,
   `TSIG-ALLOW-DNSUPDATE` ← grant key names. An empty ACL DELETEs both so a
   zone whose dynamic updates were turned off stops accepting them.

**Address and key (#4569)** — PowerDNS checks the source address first
(`ALLOW-DNSUPDATE-FROM` plus the global `allow-dnsupdate-from`, default
loopback) and then, when `TSIG-ALLOW-DNSUPDATE` is set, the signature too.
The two combine as "both", where BIND9's `allow-update` means "either". So:

- a **key-only** ACL also writes `ALLOW-DNSUPDATE-FROM = 0.0.0.0/0, ::/0`, so
  a signed update is accepted from any address and the key is the gate;
- an **IP-only** ACL writes the granted ranges and no key;
- an ACL with **both** kinds is refused by `validate_update_acl` (422). One
  stored before that check keeps "address and key" on the agent, which logs
  `powerdns_update_acl_address_and_key`; saving it again unchanged (or only
  flipping `dynamic_update_enabled`) is accepted with a warning, and only a
  change to the ACL is refused.

**Drift** — in a zone with a dynamic-update ACL the pdns reconciler is
additive per-rrset (`REPLACE` per managed `name+type`, never a blanket zone
replace), so records RFC 2136 clients injected (new names) **survive** a
reconcile, and a conflicting managed `name+type` is re-asserted
(control-plane wins). A zone *without* an ACL is reconciled exactly: an rrset
the bundle no longer carries is deleted (#1380), apex SOA/NS and DNSSEC types
excepted. An active ingest-back for
*visibility* (mirroring external records into the control-plane DB, like the
BIND9 AXFR worker) is a deferred follow-up — not needed for survival.

**dnsdist** — when the optional dnsdist front (#146 Phase 2) is enabled it
stays a rate-limit tier; an `OpcodeRule(Update)` + `NetmaskGroupRule`
advisory gate is a possible defense-in-depth add-on, never the sole
enforcement (pdns metadata is authoritative). Deferred.

### 8.3 Windows DNS (coarse enum, P3)

Windows DNS has no per-client ACL — only a zone-level `-DynamicUpdate` enum,
so `dynamic_update_caps.coarse_enum_only = True` and `validate_update_acl`
maps the ACL coarsely (`windows_dynamic_update_mode`):

| ACL state | Windows enum |
|---|---|
| switched off (`windows_updates: "refuse_all"`) | `None` |
| `dynamic_update_enabled` false, nothing else said | left as the server has it |
| enabled, TSIG-only | `Secure` (AD GSS-TSIG) |
| enabled, any IP entry | `NonsecureAndSecure` **+ loud warning** |

A Windows zone has a setting of its own, `Secure` on a domain, which the
domain's computers and controllers register through. So it is written only when
a save changes what SpatiumDDI asks of it, and `None` only for
`windows_updates: "refuse_all"` (#7389). The one exception to "left as it is":
switching updates off after an IP entry had opened the zone to
`NonsecureAndSecure` sets it back to `Secure`. A `NonsecureAndSecure` that
SpatiumDDI did not set is never narrowed to `Secure`. `GET .../update-acl` reads each
server's setting (`windows_servers`).

`NonsecureAndSecure` accepts **any** nonsecure client, not just the
operator's CIDR — Windows can't restrict by source, so the API returns a
warning telling the operator the range isn't enforced. Name-scope /
per-type / `deny` are rejected (Windows can't express them).

Windows is **agentless**, so the enum is pushed over WinRM
(`Set-DnsServerPrimaryZone -DynamicUpdate <mode>`) by
`apply_dynamic_update_mode`, which the `update-acl` endpoint (and the MCP
apply) call for every Windows-driver server in the group after commit — a
best-effort push whose failures come back as warnings. **Drift** needs
nothing new: Windows updates land in the same AD-integrated store the
existing `Get-DnsServerResourceRecord` sync reads.

The control-plane BIND9 template (`zone.stanza.j2`) renders the same coarse
`allow-update` for the preview / agentless path, kept in parity with the
agent renderer.

---

## 9. Encrypted transports (issue #50)

Rendering details for DoT / DoH listeners and TLS upstream forwarding.
Operator-facing behaviour + the certificate lifecycle live in
`docs/features/DNS.md` §20.

### 9.1 BIND9

Verified against BIND **9.20.23** (the version in
`agent/dns/images/bind9`) with `named-checkconf` plus live `dig +tls` /
`dig +https` queries.

Top-level statements are emitted before `options {}` by
`_render_tls_statements` in `agent/dns/spatium_dns_agent/drivers/bind9.py`:

```
tls spatium-local-tls {
    cert-file "/var/lib/spatium-dns-agent/tls/listener.crt";
    key-file "/var/lib/spatium-dns-agent/tls/listener.key";
    protocols { TLSv1.2; TLSv1.3; };
};
http spatium-local-http {
    endpoints { "/dns-query"; };
};
tls spatium-upstream-tls {
    ca-file "/etc/ssl/certs/ca-certificates.crt";
    remote-hostname "cloudflare-dns.com";
    protocols { TLSv1.2; TLSv1.3; };
};
```

`protocols { … }` pins a modern floor **and** keeps the block non-empty in
the opportunistic case (verification off ⇒ no `ca-file` /
`remote-hostname`), which BIND would otherwise reject as an empty `tls`
block.

Listeners land inside `options {}` via `_render_encrypted_listeners`,
alongside — never replacing — the plain pair:

```
listen-on port 853 tls spatium-local-tls { any; };
listen-on port 8443 tls spatium-local-tls http spatium-local-http { any; };
```

A DoH listener needs **both** clauses: `tls` terminates, `http` routes the
path.

Forwarders go through `_format_forwarder`, which also fixed a latent bug:
the wire shape is `ip` or `ip@port`, and the previous code emitted the raw
string, rendering an unloadable `192.0.2.2@5353;` token for any forwarder
that pinned a port. Over TLS the port defaults to 853 rather than 53.

Cert material arrives in the config bundle as `tls_cert` and is written to
the stable `tls/` paths above — outside the `rendered.new` swap, like the
TSIG key, and with the same atomic `O_NOFOLLOW` 0600 write so the private
key is never briefly world-readable.

The server-side Jinja preview (`templates/bind9/named.conf.j2`) mirrors
all of this so the config-preview UI matches what the agent will write.

### 9.2 PowerDNS / dnsdist

pdns Authoritative speaks neither protocol and doesn't recurse, so:

* **inbound** is `addTLSLocal` / `addDOHLocal` on the dnsdist front, which
  terminates TLS and forwards plaintext to pdns;
* **outbound** has no meaning here — the only hop dnsdist makes is to the
  local pdns backend.

`render_dnsdist_conf` emits into the same shared rules file the #146 Phase
2 rate-limit rules use. Two cross-container details matter:

1. **Paths are dnsdist-side.** The front runs in its own container and
   mounts the agent's state dir at `/agent-state`, so the rendered rules
   reference `/agent-state/tls/listener.crt`, not the agent's own
   `state_dir`. Override with `DNSDIST_STATE_MOUNT` if that mount moves.
2. **uid alignment.** Both images create `spatium` as uid 10002, so the 0600
   key the pdns agent writes is readable by dnsdist. If either image's
   user ever changes, the listeners break with a fatal TLS-load error.

The agent writes the cert **before** the rules file, so the front can
never observe rules pointing at a PEM that isn't on disk yet.

See §20.4 of `docs/features/DNS.md` for the `--check-config` hazard and
the entrypoint pre-flight that guards against it.
