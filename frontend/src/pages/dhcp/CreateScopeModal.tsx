import { useEffect, useRef, useState } from "react";
import { changedFields, useFreshRow } from "@/hooks/useFreshRow";
import { FreshRowError } from "@/components/FreshRowError";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  dhcpApi,
  ipamApi,
  settingsApi,
  type DHCPScope,
  type DHCPOption,
} from "@/lib/api";
import { isIpv4 } from "@/lib/ipv4";
import {
  Modal,
  Field,
  Btns,
  inputCls,
  errMsg,
  isAdoptionRequired,
} from "./_shared";
import { DHCPOptionsEditor } from "./DHCPOptionsEditor";
import {
  canonOption,
  mergeOptionList,
  mergeStringList,
  optionKeyCode,
} from "./dhcpOptionKeys";
import { GROUP_FAILOVER_QUERY_KEY, useGroupFailover } from "./windowsFailover";
import { v6ScopeLacksHa, v6ScopeNoHaNote } from "@/lib/dhcpHa";
import { FormError } from "@/components/ui/form-error";
import { SavedNoticeModal } from "@/components/ui/saved-notice-modal";
import { listReadErrorMessage } from "@/lib/refusal";

// A refusal raised by the dialog's own checks before anything is sent; its
// message is the reason shown to the operator (#3082).
class ScopeFormError extends Error {}

// Suggest a dynamic pool range for a v4 subnet: skip the first 10 hosts
// (reserve for infra / static) and the last host (broadcast). The subnet's
// gateway is kept out of the range (#3867): when it falls inside, the range
// keeps its larger side. Returns null for IPv6 or subnets too small to be
// useful.
function suggestRange(
  subnet: { network?: string | null; gateway?: string | null } | undefined,
): { start: string; end: string } | null {
  if (!subnet?.network) return null;
  const [cidr, prefixStr] = subnet.network.split("/");
  if (!cidr || !prefixStr || cidr.includes(":")) return null;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 8 || prefix > 30) return null;
  const parts = cidr.split(".").map((n) => parseInt(n, 10));
  if (parts.length !== 4 || parts.some((n) => isNaN(n))) return null;
  const netInt =
    ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  const mask = (0xffffffff << (32 - prefix)) >>> 0;
  const base = (netInt & mask) >>> 0;
  const hostBits = 32 - prefix;
  const total = 1 << hostBits;
  if (total < 16) return null;
  let startInt = (base + 10) >>> 0;
  let endInt = (base + total - 2) >>> 0;
  const gwParts = subnet.gateway?.split(".").map((n) => parseInt(n, 10));
  if (
    gwParts?.length === 4 &&
    gwParts.every((n) => n >= 0 && n <= 255) // NaN fails both comparisons
  ) {
    const gw =
      ((gwParts[0] << 24) |
        (gwParts[1] << 16) |
        (gwParts[2] << 8) |
        gwParts[3]) >>>
      0;
    if (gw >= startInt && gw <= endInt) {
      if (gw === endInt || gw - startInt >= endInt - gw) endInt = gw - 1;
      else startInt = gw + 1;
    }
  }
  const fmt = (n: number) =>
    `${(n >>> 24) & 0xff}.${(n >>> 16) & 0xff}.${(n >>> 8) & 0xff}.${n & 0xff}`;
  return { start: fmt(startInt), end: fmt(endInt) };
}

type CreateScopeModalProps = {
  scope?: DHCPScope;
  /** When creating from a subnet, pin the subnet; otherwise show a picker. */
  subnetId?: string;
  /** When opened from within a specific group's view, pin the group so
   * the user isn't re-picking it from the list. */
  defaultGroupId?: string;
  onClose: () => void;
};

// Edit reads the scope fresh on open (#3077): the row the page holds comes from
// a cached list whose refetch may not have answered since the last Save, and
// the form is seeded once.
export function CreateScopeModal(props: CreateScopeModalProps) {
  const fresh = useFreshRow(props.scope, () =>
    dhcpApi.getScope(props.scope!.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit DHCP Scope"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <ScopeModalForm {...props} scope={fresh.row} />;
}

function ScopeModalForm({
  scope,
  subnetId: fixedSubnetId,
  defaultGroupId,
  onClose,
}: CreateScopeModalProps) {
  const qc = useQueryClient();
  const editing = !!scope;
  const [subnetId, setSubnetId] = useState<string>(
    scope?.subnet_id ?? fixedSubnetId ?? "",
  );
  const [groupId, setGroupId] = useState<string>(
    scope?.group_id ?? defaultGroupId ?? "",
  );
  const [name, setName] = useState(scope?.name ?? "");
  const [description, setDescription] = useState(scope?.description ?? "");
  const [enabled, setEnabled] = useState(scope?.enabled ?? true);
  const [leaseTime, setLeaseTime] = useState(
    String(scope?.lease_time ?? 86400),
  );
  const [minLease, setMinLease] = useState(
    scope?.min_lease_time != null ? String(scope.min_lease_time) : "",
  );
  const [maxLease, setMaxLease] = useState(
    scope?.max_lease_time != null ? String(scope.max_lease_time) : "",
  );
  // #637 — per-scope Kea lease-cache override. Blank = inherit the group.
  // Note "0" is NOT blank: it explicitly disables caching for this scope.
  const [leaseCacheThreshold, setLeaseCacheThreshold] = useState(
    scope?.lease_cache_threshold != null
      ? String(scope.lease_cache_threshold)
      : "",
  );
  const [leaseCacheMaxAge, setLeaseCacheMaxAge] = useState(
    scope?.lease_cache_max_age != null ? String(scope.lease_cache_max_age) : "",
  );
  // When off, this scope's dynamic-pool lease mirrors are excluded from the
  // IPAM↔DNS drift check (ephemeral pulled leases don't read as "out of sync").
  const [dnsTrackDynamicLeases, setDnsTrackDynamicLeases] = useState(
    scope?.dns_track_dynamic_leases ?? true,
  );
  const [pxeProfileId, setPxeProfileId] = useState<string>(
    scope?.pxe_profile_id ?? "",
  );
  // Canonical DB vocabulary (disabled | on_static_only | on_lease). The API
  // response echoes these, so the <select> below must speak them too or edits
  // snap back to the first option (#475). Default matches the backend model.
  const [hostnameSync, setHostnameSync] = useState(
    scope?.hostname_sync_mode ?? "on_lease",
  );
  const [options, setOptions] = useState<DHCPOption[]>(scope?.options ?? []);
  // DHCPv6 mode (issue #52) — only surfaced/sent for IPv6 scopes.
  const [v6Mode, setV6Mode] = useState<"stateful" | "stateless" | "slaac">(
    scope?.v6_address_mode ?? "stateful",
  );
  const [raManaged, setRaManaged] = useState(scope?.ra_managed_flag ?? true);
  const [raOther, setRaOther] = useState(scope?.ra_other_flag ?? true);
  // IPv6 Router Advertisements (issue #524).
  const [raEnabled, setRaEnabled] = useState(scope?.ra_enabled ?? false);
  const [raMoOverride, setRaMoOverride] = useState(
    scope?.ra_mo_override ?? false,
  );
  const [raRouterLifetime, setRaRouterLifetime] = useState(
    String(scope?.ra_router_lifetime ?? 1800),
  );
  const [raValidLifetime, setRaValidLifetime] = useState(
    String(scope?.ra_prefix_valid_lifetime ?? 86400),
  );
  const [raPreferredLifetime, setRaPreferredLifetime] = useState(
    String(scope?.ra_prefix_preferred_lifetime ?? 14400),
  );
  const [raOnLink, setRaOnLink] = useState(scope?.ra_prefix_on_link ?? true);
  const [raAutonomous, setRaAutonomous] = useState(
    scope?.ra_prefix_autonomous ?? true,
  );
  const [raInterface, setRaInterface] = useState(scope?.ra_interface ?? "");
  // Relay-agent (giaddr) IPs (issue #337). Freeform multiline / comma
  // textarea; parsed into a list on submit. Set when a centralized DHCP
  // server serves this subnet through an upstream relay / ip-helper.
  const [relayAddresses, setRelayAddresses] = useState(
    (scope?.relay_addresses ?? []).join("\n"),
  );
  // Initial pool — only used when creating; edits happen in the Pools tab.
  const [poolStart, setPoolStart] = useState("");
  const [poolEnd, setPoolEnd] = useState("");
  // #1110 — where a NEW scope goes on a group with two or more Windows DHCP
  // members: "" (let the server decide — the one relationship the members
  // share, else it refuses and lists the choices), "rel:<name>" or
  // "srv:<server id>". Creating it on every member is the outage.
  const [placement, setPlacement] = useState("");
  const [error, setError] = useState("");
  // IPAM addresses the API found inside the dynamic pool it just created (the
  // notice New Pool shows); the dialog stays open on it (#3867).
  const [poolNotice, setPoolNotice] = useState<
    { address: string; status: string; hostname: string }[] | null
  >(null);
  const poolNoticeRef = useRef<typeof poolNotice>(null);
  // #7442 — what the save says a Windows server did not take.
  const [notes, setNotes] = useState<string[]>([]);
  // 409 + X-Adoption-Required from a cloud (FortiGate) group member: a DHCP
  // server already exists on the interface that SpatiumDDI didn't create
  // (#865). Holds the provider detail so we can offer an adopt-and-retry —
  // the save is always attempted WITHOUT the flag first.
  const [adoptConflict, setAdoptConflict] = useState<string | null>(null);

  const { data: subnets = [] } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
    enabled: !fixedSubnetId,
  });
  const { data: dhcpGroups = [], error: dhcpGroupsError } = useQuery({
    queryKey: ["dhcp-groups"],
    queryFn: () => dhcpApi.listGroups(),
  });
  // Effective DHCP group for this subnet, resolved up the IPAM hierarchy
  // (subnet → block ancestry → space). If set, we default the scope's
  // group to it, so scopes land on whatever DHCP was configured at the
  // IPAM level.
  // Read fresh on every open (#3865): the subnet's group may have moved since
  // a cached answer was taken, and a scope saved in the old group is pushed to
  // the wrong servers.
  const {
    data: effectiveDhcp,
    isFetching: effectiveReading,
    error: effectiveError,
  } = useQuery({
    queryKey: ["subnet-effective-dhcp", subnetId],
    queryFn: () => ipamApi.getEffectiveSubnetDhcp(subnetId),
    enabled: !editing && !defaultGroupId && !!subnetId,
    staleTime: 0,
    refetchOnMount: "always",
  });
  const effectiveGroupId = effectiveDhcp?.dhcp_server_group_id ?? null;
  const effectiveGroup = dhcpGroups.find((g) => g.id === effectiveGroupId);
  const inheritSource = effectiveDhcp?.inherited_from_block_id
    ? "a parent block"
    : effectiveDhcp?.inherited_from_space
      ? "the space"
      : "this subnet";

  // Follow the inherited group until the operator picks one explicitly. Only a
  // settled read counts: a cached answer is still on screen while the fresh
  // one is on its way (#3865).
  const [groupAutoPicked, setGroupAutoPicked] = useState(!!groupId);
  useEffect(() => {
    if (editing || defaultGroupId) return;
    if (groupAutoPicked) return;
    if (effectiveReading) return;
    setGroupId(effectiveGroupId ?? "");
  }, [
    editing,
    defaultGroupId,
    groupAutoPicked,
    effectiveReading,
    effectiveGroupId,
  ]);

  // When the parent already chose the subnet (the "+ New Scope on subnet"
  // dropdown), the modal hides the subnet picker but we still need the
  // network label + gateway for the pinned display and for prefill.
  const { data: pinnedSubnet } = useQuery({
    queryKey: ["subnet", fixedSubnetId ?? ""],
    queryFn: () => ipamApi.getSubnet(fixedSubnetId!),
    enabled: !!fixedSubnetId,
  });
  // #2479 — an existing scope's group is not editable (the API refuses a move),
  // so Edit shows the stored group as a read-only pill like a pinned create.
  const pinnedGroup = dhcpGroups.find(
    (g) => g.id === (editing ? scope?.group_id : defaultGroupId),
  );
  // Settings + specific subnet feed the auto-prefill for new scopes.
  // Read fresh on open and pre-fill only from the settled answer (#4026): the
  // tab usually holds a copy from sign-in, and another client may have changed
  // the platform defaults since (same pattern as #3865).
  const {
    data: settings,
    isFetching: settingsReading,
    isError: settingsFailed,
  } = useQuery({
    queryKey: ["settings"],
    queryFn: settingsApi.get,
    enabled: !editing,
    staleTime: 0,
    refetchOnMount: "always",
  });
  const {
    data: subnetDetail,
    isFetching: subnetReading,
    isError: subnetFailed,
  } = useQuery({
    queryKey: ["subnet", subnetId],
    queryFn: () => ipamApi.getSubnet(subnetId),
    enabled: !editing && !!subnetId,
    // Gateway + suggested pool come from here: read it fresh on open, and
    // pre-fill only from that answer (#3865).
    staleTime: 0,
    refetchOnMount: "always",
  });

  // The subnet's domain name, which a scope with none of its own hands out
  // (#7218). Same key as the pre-fill's read, and asked for on edit too.
  const { data: clientSubnet } = useQuery({
    queryKey: ["subnet", subnetId],
    queryFn: () => ipamApi.getSubnet(subnetId),
    enabled: !!subnetId,
  });

  // Is this an IPv6 scope? On edit we trust the stored family; on create
  // we sniff the selected subnet's CIDR (": " ⇒ v6). Drives the DHCPv6
  // mode section + whether the initial-pool block applies.
  const selectedNetwork =
    subnetDetail?.network ??
    pinnedSubnet?.network ??
    subnets.find((s) => s.id === subnetId)?.network ??
    null;
  const isV6 = editing
    ? scope?.address_family === "ipv6"
    : !!selectedNetwork && selectedNetwork.includes(":");
  // When the operator picks a v6 mode, seed the recommended RA M/O flags
  // (they can still override). stateful → M+O, stateless → O, slaac → none.
  function applyV6Mode(m: "stateful" | "stateless" | "slaac") {
    setV6Mode(m);
    setRaManaged(m === "stateful");
    setRaOther(m !== "slaac");
  }

  // #1238 — HA is DHCPv4 only. Say so while the scope is being set up,
  // not only as a tag after it has been created on a multi-Kea group.
  const selectedGroup = dhcpGroups.find((g) => g.id === groupId);
  const v6NoHa =
    isV6 &&
    v6ScopeLacksHa(
      { address_family: "ipv6", v6_address_mode: v6Mode },
      selectedGroup,
    );

  const { data: failover } = useGroupFailover(groupId || undefined);
  const windowsMembers = failover?.members ?? [];
  const pairedRelationships = (failover?.relationships ?? []).filter(
    (r) => r.complete,
  );
  // An existing scope stays where it is held; a placement is only asked for
  // when no Windows member holds it — a new scope, or one restored from Trash
  // or deleted on Windows.
  const heldNowhere =
    !editing ||
    failover?.scopes.find((s) => s.scope_id === scope?.id)?.verdict ===
      "not_on_windows";
  const needsPlacement = !isV6 && windowsMembers.length >= 2 && heldNowhere;
  const writesToWindows = !isV6 && windowsMembers.length > 0;

  // Pre-fill for a NEW scope (#1154), from two sources, each applied when
  // ITS query answers:
  //   * the platform DHCP defaults (Settings → DHCP): DNS servers, domain
  //     name / search, NTP servers, lease time;
  //   * the subnet: Routers (option 3) = its gateway, and a suggested pool.
  // They used to share one latch that fired on whichever answered first.
  // The Dashboard has usually cached ["settings"] already, so on the
  // ordinary path (Dashboard → IPAM → subnet → Create Scope) it fired
  // before the subnet arrived: Routers and the pool stayed empty, and a
  // scope saved as shown handed out leases with no default gateway. A hard
  // reload lost the other half instead — the platform defaults.
  //
  // Neither half overwrites a value already there (typed, or applied from a
  // template). Rows carry DHCPOptionsEditor's own codes, so a template's
  // by-code merge replaces them instead of adding a second row per code.
  //
  // DHCPOptionsEditor's inputs are uncontrolled (defaultValue + onBlur), so
  // a pre-fill landing after the operator touched a field would change what
  // is sent without changing what is shown. It is remounted on each
  // pre-fill and each applied template, so the dialog always shows what it
  // will send.
  const [prefillGeneration, setPrefillGeneration] = useState(0);
  // The platform-defaults half, keyed by address family (#4025): the defaults
  // are DHCPv4 values, so a v6 scope takes only what DHCPv6 can carry (IPv6
  // DNS / NTP addresses, domain search; no domain-name) — the API refuses the
  // rest. A change of family (picking another subnet) replaces the rows this
  // filled, never one the operator has since changed.
  const [settingsPrefill, setSettingsPrefill] = useState<{
    v6: boolean;
    rows: DHCPOption[];
  } | null>(null);
  // The family is known once the subnet answered, or when no subnet is chosen.
  const familyKnown = !subnetId || selectedNetwork !== null;
  useEffect(() => {
    if (
      editing ||
      !settings ||
      settingsReading ||
      !familyKnown ||
      settingsPrefill?.v6 === isV6
    )
      return;
    const prev = settingsPrefill;
    const only = (xs: string[] | undefined) =>
      (xs ?? []).filter((x) => x.includes(":") === isV6);
    const defaults: DHCPOption[] = [];
    const dns = only(settings.dhcp_default_dns_servers);
    if (dns.length) defaults.push({ code: 6, name: "dns-servers", value: dns });
    if (settings.dhcp_default_domain_name && !isV6)
      defaults.push({
        code: 15,
        name: "domain-name",
        value: settings.dhcp_default_domain_name,
      });
    if (settings.dhcp_default_domain_search?.length)
      defaults.push({
        code: 119,
        name: "domain-search",
        value: settings.dhcp_default_domain_search,
      });
    const ntp = only(settings.dhcp_default_ntp_servers);
    if (ntp.length)
      defaults.push({ code: 42, name: "ntp-servers", value: ntp });
    setOptions((cur) => {
      // Drop what an earlier pre-fill put there and the operator left alone.
      const kept = cur.filter(
        (o) =>
          !prev?.rows.some(
            (r) =>
              r.code === o.code &&
              JSON.stringify(r.value) === JSON.stringify(o.value),
          ),
      );
      return [
        ...kept,
        ...defaults.filter((d) => !kept.some((o) => o.code === d.code)),
      ];
    });
    // Only over the field's own initial value — never over a typed one.
    const leaseDefault = settings.dhcp_default_lease_time;
    if (leaseDefault && !prev)
      setLeaseTime((cur) => (cur === "86400" ? String(leaseDefault) : cur));
    setSettingsPrefill({ v6: isV6, rows: defaults });
    setPrefillGeneration((g) => g + 1);
  }, [editing, settings, settingsReading, familyKnown, isV6, settingsPrefill]);

  // The subnet half, keyed by subnet: picking another subnet in the dialog
  // replaces what this filled in for the last one — never a value the
  // operator has since changed.
  const [subnetPrefill, setSubnetPrefill] = useState<{
    subnetId: string;
    routers: string[];
    pool: { start: string; end: string } | null;
  } | null>(null);
  useEffect(() => {
    if (
      editing ||
      !subnetDetail ||
      subnetReading ||
      subnetPrefill?.subnetId === subnetId
    )
      return;
    const prev = subnetPrefill;
    // Option 3 is DHCPv4-only (a v6 client learns its router from RAs), as
    // is the pool suggestion.
    const gw = subnetDetail.network?.includes(":")
      ? null
      : subnetDetail.gateway;
    const routers = gw ? [gw] : [];
    setOptions((cur) => {
      const row = cur.find((o) => o.code === 3);
      const ours =
        !row ||
        (prev !== null &&
          JSON.stringify(row.value) === JSON.stringify(prev.routers));
      if (!ours) return cur;
      const rest = cur.filter((o) => o.code !== 3);
      return routers.length
        ? [{ code: 3, name: "routers", value: routers }, ...rest]
        : rest;
    });
    // Suggest a pool range: skip the first 10 and last 1 host of the subnet.
    // User can freely edit or clear.
    const pool = suggestRange(subnetDetail);
    const poolIsOurs =
      (!poolStart && !poolEnd) ||
      (prev?.pool != null &&
        poolStart === prev.pool.start &&
        poolEnd === prev.pool.end);
    if (poolIsOurs) {
      setPoolStart(pool?.start ?? "");
      setPoolEnd(pool?.end ?? "");
    }
    setSubnetPrefill({ subnetId, routers, pool });
    setPrefillGeneration((g) => g + 1);
  }, [
    editing,
    subnetDetail,
    subnetReading,
    subnetId,
    subnetPrefill,
    poolStart,
    poolEnd,
  ]);

  // #6750 — Save waits until both reads have answered and what they answered
  // is in the form; a Save before that stored a scope with no router, pool or
  // platform defaults, without a word. A read that failed does not hold Save:
  // it is said below.
  const prefillPending =
    !editing &&
    (settingsReading ||
      (!!subnetId && subnetReading) ||
      (!!settings && familyKnown && settingsPrefill?.v6 !== isV6) ||
      (!!subnetDetail && subnetPrefill?.subnetId !== subnetId));
  const unread: string[] = [];
  if (!editing && !prefillPending) {
    if (!!subnetId && subnetFailed)
      unread.push(
        "Couldn't read the subnet: Routers (option 3) and the initial pool are not filled in from it.",
      );
    if (settingsFailed || (!settingsPrefill && !familyKnown))
      unread.push(
        settingsPrefill
          ? "Couldn't read Settings: the lease time, DNS servers, domain name, search list and NTP servers shown may be out of date."
          : "The defaults from Settings (lease time, DNS servers, domain name, search list, NTP servers) are not filled in.",
      );
  }

  const mut = useMutation({
    mutationFn: async (adoptExisting: boolean) => {
      // #3082 — never send a lease time the field does not show. The API
      // refuses 0 (a lease must last at least a second), so refuse it here with
      // the reason instead of swapping in a default through a falsy `||`.
      const parsedLeaseTime = parseInt(leaseTime, 10);
      if (Number.isNaN(parsedLeaseTime) || parsedLeaseTime <= 0) {
        throw new ScopeFormError(
          "Lease time must be a whole number of seconds, at least 1.",
        );
      }
      const parsedMinLease = minLease ? parseInt(minLease, 10) : null;
      const parsedMaxLease = maxLease ? parseInt(maxLease, 10) : null;
      // #637 — blank means "inherit the group"; "0" means "caching off for this
      // scope". Test the string against "" rather than truthiness, because the
      // string "0" is falsy in JS and a truthy check would silently turn an
      // explicit disable into an inherit.
      const parsedCacheThreshold =
        leaseCacheThreshold.trim() === ""
          ? null
          : parseFloat(leaseCacheThreshold);
      const parsedCacheMaxAge =
        leaseCacheMaxAge.trim() === "" ? null : parseInt(leaseCacheMaxAge, 10);

      if (
        parsedCacheThreshold !== null &&
        (Number.isNaN(parsedCacheThreshold) ||
          parsedCacheThreshold < 0 ||
          parsedCacheThreshold > 1)
      ) {
        throw new ScopeFormError(
          "Lease cache threshold must be between 0 and 1.",
        );
      }
      // #6543 — Kea refuses 1. A stored 1 sent back unchanged is left to the
      // server, which renders it as "inherit".
      if (
        parsedCacheThreshold === 1 &&
        parsedCacheThreshold !== scope?.lease_cache_threshold
      ) {
        throw new ScopeFormError("Lease cache threshold must be below 1.");
      }

      if (parsedMinLease !== null && parsedMinLease > parsedLeaseTime) {
        throw new ScopeFormError(
          "Minimum lease time must be less than or equal to lease time.",
        );
      }
      if (parsedMaxLease !== null && parsedLeaseTime > parsedMaxLease) {
        throw new ScopeFormError(
          "Lease time must be less than or equal to maximum lease time.",
        );
      }
      if (
        parsedMinLease !== null &&
        parsedMaxLease !== null &&
        parsedMinLease > parsedMaxLease
      ) {
        throw new ScopeFormError(
          "Minimum lease time must be less than or equal to maximum lease time.",
        );
      }

      const data: Partial<DHCPScope> & {
        group_id?: string;
        clear_pxe_profile?: boolean;
        windows_placement?: {
          server_id?: string;
          failover_relationship?: string;
        };
      } = {
        group_id: groupId || undefined,
        name,
        description,
        enabled,
        lease_time: parsedLeaseTime,
        min_lease_time: parsedMinLease,
        max_lease_time: parsedMaxLease,
        lease_cache_threshold: parsedCacheThreshold,
        lease_cache_max_age: parsedCacheMaxAge,
        hostname_sync_mode: hostnameSync,
        dns_track_dynamic_leases: dnsTrackDynamicLeases,
        options,
        // Relay-agent IPs (issue #337). Split on commas / whitespace /
        // newlines; the backend validates each entry as an IP. Always
        // sent so clearing the textarea clears the scope's relay set.
        relay_addresses: relayAddresses
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      };
      // DHCPv6 mode + RA flags only apply to v6 scopes (issue #52).
      if (isV6) {
        data.v6_address_mode = v6Mode;
        data.ra_managed_flag = raManaged;
        data.ra_other_flag = raOther;
        // IPv6 Router Advertisements (issue #524).
        data.ra_enabled = raEnabled;
        data.ra_mo_override = raMoOverride;
        // Blank → fall back to the field's default (never coerce an empty
        // input to 0, which would render an invalid radvd config); an
        // explicitly typed 0 is preserved.
        const raLifetime = (v: string, dflt: number) => {
          const t = v.trim();
          return t === "" ? dflt : Number(t);
        };
        data.ra_router_lifetime = raLifetime(raRouterLifetime, 1800);
        data.ra_prefix_valid_lifetime = raLifetime(raValidLifetime, 86400);
        data.ra_prefix_preferred_lifetime = raLifetime(
          raPreferredLifetime,
          14400,
        );
        data.ra_prefix_on_link = raOnLink;
        data.ra_prefix_autonomous = raAutonomous;
        data.ra_interface = raInterface.trim();
      }
      if (needsPlacement && placement.startsWith("rel:")) {
        data.windows_placement = { failover_relationship: placement.slice(4) };
      } else if (needsPlacement && placement.startsWith("srv:")) {
        data.windows_placement = { server_id: placement.slice(4) };
      }
      if (editing) {
        // Send only what changed (#3091). The scope was read fresh on open,
        // but another surface can change it while the dialog is open, and a
        // full body would write the stale values back. The body is built
        // from the same fields as a create, so the baseline below mirrors
        // the form's own defaults for a column the row does not carry.
        const was: Record<string, unknown> = {
          name: scope!.name ?? "",
          description: scope!.description ?? "",
          enabled: scope!.enabled ?? true,
          lease_time: scope!.lease_time ?? 86400,
          min_lease_time: scope!.min_lease_time ?? null,
          max_lease_time: scope!.max_lease_time ?? null,
          lease_cache_threshold: scope!.lease_cache_threshold ?? null,
          lease_cache_max_age: scope!.lease_cache_max_age ?? null,
          hostname_sync_mode: scope!.hostname_sync_mode ?? "on_lease",
          dns_track_dynamic_leases: scope!.dns_track_dynamic_leases ?? true,
          options: scope!.options ?? [],
          relay_addresses: scope!.relay_addresses ?? [],
          v6_address_mode: scope!.v6_address_mode ?? "stateful",
          ra_managed_flag: scope!.ra_managed_flag ?? true,
          ra_other_flag: scope!.ra_other_flag ?? true,
          ra_enabled: scope!.ra_enabled ?? false,
          ra_mo_override: scope!.ra_mo_override ?? false,
          ra_router_lifetime: scope!.ra_router_lifetime ?? 1800,
          ra_prefix_valid_lifetime: scope!.ra_prefix_valid_lifetime ?? 86400,
          ra_prefix_preferred_lifetime:
            scope!.ra_prefix_preferred_lifetime ?? 14400,
          ra_prefix_on_link: scope!.ra_prefix_on_link ?? true,
          ra_prefix_autonomous: scope!.ra_prefix_autonomous ?? true,
          ra_interface: scope!.ra_interface ?? "",
          pxe_profile_id: scope!.pxe_profile_id ?? null,
        };
        // The group is not editable (the API refuses a move), so it is never
        // sent; the PXE binding goes as an id, or as the explicit detach.
        const { group_id: _group, ...rest } = data;
        const body: Record<string, unknown> = {
          ...rest,
          pxe_profile_id: pxeProfileId || null,
        };
        const diff: Record<string, unknown> = changedFields(was, body);
        if (!pxeProfileId && scope!.pxe_profile_id) {
          delete diff.pxe_profile_id;
          diff.clear_pxe_profile = true;
        }
        // Naming where an unheld scope goes is itself the change: the update
        // is what puts it on that Windows member, so it rides even when no
        // field changed.
        if (data.windows_placement)
          diff.windows_placement = data.windows_placement;
        if (diff.options || diff.relay_addresses) {
          // The API stores each list as sent, so re-read the scope and apply
          // only the entries the operator changed onto what is stored now
          // (#5178); another client's change to a different entry stays, and
          // one to the same option refuses the Save (StaleEntriesError).
          const stored = await dhcpApi.getScope(scope!.id);
          if (diff.options) {
            const merged = mergeOptionList(
              scope!.options ?? [],
              options,
              stored.options ?? [],
            );
            if (
              JSON.stringify(merged) ===
              JSON.stringify((stored.options ?? []).map(canonOption))
            )
              delete diff.options;
            else diff.options = merged;
          }
          if (diff.relay_addresses) {
            const merged = mergeStringList(
              scope!.relay_addresses ?? [],
              data.relay_addresses ?? [],
              stored.relay_addresses ?? [],
            );
            if (
              JSON.stringify(merged) ===
              JSON.stringify(stored.relay_addresses ?? [])
            )
              delete diff.relay_addresses;
            else diff.relay_addresses = merged;
          }
        }
        // On a Windows group a Save with nothing changed still goes: it is
        // what creates the scope on a server that does not have it (#7386).
        if (Object.keys(diff).length === 0 && !writesToWindows) return scope!;
        return dhcpApi.updateScope(
          scope!.id,
          diff as Partial<DHCPScope>,
          adoptExisting,
        );
      }
      // PXE binding (issue #51). The backend distinguishes "no
      // change" from "explicit detach" via ``clear_pxe_profile``;
      // pass it true when the operator picked "(none)" on an
      // existing scope that previously had a profile bound.
      if (pxeProfileId) data.pxe_profile_id = pxeProfileId;
      poolNoticeRef.current = null;
      // #6758 — one request: a refused pool leaves no half-made scope.
      const created = await dhcpApi.createScope(
        subnetId,
        poolStart && poolEnd
          ? {
              ...data,
              initial_pool: {
                name: "default",
                start_ip: poolStart,
                end_ip: poolEnd,
              },
            }
          : data,
        adoptExisting,
      );
      const existing = created.initial_pool_existing_ips;
      poolNoticeRef.current = existing?.length ? existing : null;
      return created;
    },
    onSuccess: (saved) => {
      // Invalidate every shape of the scope query so the DHCP page
      // picks up the new row without a hard reload:
      //   * ``dhcp-scopes-subnet`` — IPAM's subnet-panel list
      //   * ``dhcp-scopes-group`` — DHCPPage's per-server lookup
      //     (it reads via the server's group now, not the server id)
      //   * ``dhcp-pools`` — per-scope pool query keys (broad prefix
      //     invalidation so the seeded initial pool shows up too)
      qc.invalidateQueries({ queryKey: ["dhcp-scopes"] });
      qc.invalidateQueries({ queryKey: ["dhcp-scopes-subnet", subnetId] });
      qc.invalidateQueries({ queryKey: ["dhcp-scopes-group"] });
      qc.invalidateQueries({ queryKey: ["dhcp-pools"] });
      qc.invalidateQueries({ queryKey: [GROUP_FAILOVER_QUERY_KEY] });
      if (editing && scope?.subnet_id && scope.subnet_id !== subnetId) {
        qc.invalidateQueries({
          queryKey: ["dhcp-scopes-subnet", scope.subnet_id],
        });
      }
      const said = saved.warnings ?? [];
      setNotes(said);
      if (poolNoticeRef.current) setPoolNotice(poolNoticeRef.current);
      else if (said.length === 0) onClose();
    },
    onError: (e) => {
      if (isAdoptionRequired(e)) {
        // Don't show the generic error too — the banner carries the detail
        // plus the retry action.
        setAdoptConflict(
          errMsg(e, "A DHCP server already exists on the interface."),
        );
        setError("");
      } else {
        setAdoptConflict(null);
        // The dialog's own refusals (lease time, cache and lease-bound
        // checks) carry their reason; any other error without an API detail
        // keeps the generic message rather than surfacing a raw JS error.
        setError(
          e instanceof ScopeFormError
            ? e.message
            : errMsg(e, "Failed to save scope"),
        );
      }
    },
  });

  if (notes.length > 0 && !poolNotice)
    return (
      <SavedNoticeModal title="Scope saved" notes={notes} onClose={onClose} />
    );

  return (
    <Modal
      title={editing ? "Edit DHCP Scope" : "New DHCP Scope"}
      onClose={onClose}
      wide
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          // The scope exists once the notice is up; Enter must not create a
          // second one (#3867).
          if (poolNotice || prefillPending) return;
          // Always try without adopting first; the 409 banner below offers
          // the explicit adopt-and-retry (#865).
          mut.mutate(false);
        }}
        className="space-y-3"
      >
        {!editing && (
          <p className="rounded border bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
            A DHCP scope binds an <strong>IPAM subnet</strong> to a{" "}
            <strong>DHCP server group</strong> so every server in the group
            hands out leases from the subnet&apos;s address range. The subnet
            must exist in IPAM first — create it on the IPAM page if it
            doesn&apos;t.
          </p>
        )}

        {/* Subnet — pin as a read-only pill when passed from the parent
            (the "+ New Scope on subnet" dropdown picked it already), else
            show a picker. */}
        {!editing &&
          (fixedSubnetId ? (
            <Field label="Subnet (IPAM)">
              <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-1.5 text-sm">
                <span className="font-mono">
                  {pinnedSubnet?.network ?? "…"}
                </span>
                {pinnedSubnet?.name && (
                  <span className="text-muted-foreground">
                    — {pinnedSubnet.name}
                  </span>
                )}
              </div>
            </Field>
          ) : (
            <Field label="Subnet (IPAM)">
              <select
                className={inputCls}
                value={subnetId}
                onChange={(e) => setSubnetId(e.target.value)}
                required
              >
                <option value="">— Pick a subnet —</option>
                {subnets.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.network} {s.name ? `— ${s.name}` : ""}
                  </option>
                ))}
              </select>
            </Field>
          ))}

        <div className="grid grid-cols-2 gap-3">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              // A scope may have no name, as an imported one does (#6730).
              required={!editing}
            />
          </Field>
          {/* Group — pin as a read-only pill when the parent already
              picked one (e.g. opened from inside a group's Scopes tab),
              else show a picker. Defaults to the DHCP group inherited
              from the subnet / block / space. Scopes belong to groups,
              and every server in the group serves this scope. */}
          {(editing || defaultGroupId) && pinnedGroup ? (
            <Field label="DHCP Server Group">
              <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-3 py-1.5 text-sm">
                <span className="font-medium">{pinnedGroup.name}</span>
                <span className="rounded-full bg-muted px-2 py-0.5 text-[10px] text-muted-foreground">
                  {pinnedGroup.mode}
                </span>
              </div>
            </Field>
          ) : (
            <Field
              label="DHCP Server Group"
              hint={
                effectiveReading && subnetId && !editing
                  ? "Reading this subnet's DHCP group…"
                  : // A refused read is not "no group" (#5977).
                    dhcpGroupsError
                    ? listReadErrorMessage(
                        dhcpGroupsError,
                        "DHCP server groups",
                      )
                    : effectiveError
                      ? listReadErrorMessage(
                          effectiveError,
                          "this subnet's DHCP group",
                        )
                      : effectiveGroupId && effectiveGroup
                        ? `Inherited group "${effectiveGroup.name}" from ${inheritSource}.`
                        : effectiveGroupId === null && subnetId && !editing
                          ? "No DHCP group set on this subnet's space/block. Edit the subnet to set one, or pick any group below."
                          : undefined
              }
            >
              <select
                className={inputCls}
                value={groupId}
                onChange={(e) => {
                  setGroupId(e.target.value);
                  setGroupAutoPicked(true);
                }}
                required
              >
                <option value="">— Pick a group —</option>
                {dhcpGroups.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.name} ({g.mode})
                  </option>
                ))}
              </select>
            </Field>
          )}
        </div>
        {needsPlacement && (
          <Field
            label="Windows placement"
            hint={
              "This group has more than one Windows DHCP server. Two Windows servers " +
              "holding the same scope without a failover relationship each hand out the " +
              "same addresses, so a new scope goes to ONE of them — on its own, or into " +
              "a failover relationship, which copies it to the partner."
            }
          >
            <select
              className={inputCls}
              value={placement}
              onChange={(e) => setPlacement(e.target.value)}
            >
              <option value="">
                {pairedRelationships.length === 1
                  ? `Automatic — failover relationship '${pairedRelationships[0].name}'`
                  : "— Choose —"}
              </option>
              {pairedRelationships.length > 0 && (
                <optgroup label="Into a failover relationship">
                  {pairedRelationships.map((r) => (
                    <option key={r.name} value={`rel:${r.name}`}>
                      {r.name} ({r.sides.map((s) => s.server_name).join(" ↔ ")})
                    </option>
                  ))}
                </optgroup>
              )}
              <optgroup label="On one server only">
                {windowsMembers.map((m) => (
                  <option key={m.server_id} value={`srv:${m.server_id}`}>
                    Only {m.server_name}
                  </option>
                ))}
              </optgroup>
            </select>
          </Field>
        )}
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>
        <div className="grid grid-cols-3 gap-3">
          <Field label="Lease Time (sec)">
            <input
              type="number"
              min="1"
              step="1"
              className={inputCls}
              value={leaseTime}
              onChange={(e) => setLeaseTime(e.target.value)}
            />
          </Field>
          <Field label="Min Lease (sec)">
            <input
              type="number"
              min="0"
              step="1"
              className={inputCls}
              value={minLease}
              onChange={(e) => setMinLease(e.target.value)}
            />
          </Field>
          <Field label="Max Lease (sec)">
            <input
              type="number"
              min="0"
              step="1"
              className={inputCls}
              value={maxLease}
              onChange={(e) => setMaxLease(e.target.value)}
            />
          </Field>
        </div>

        <div className="grid grid-cols-2 gap-3">
          <Field
            label="Lease cache threshold"
            hint="Overrides the server group's setting for this scope. Leave blank to inherit. 0 disables caching here (every renewal writes through); a value below 1 lets Kea reuse a lease without a database write, which also means no DDNS update and no IPAM last-seen refresh for that client."
          >
            <input
              type="number"
              min="0"
              max="1"
              step="0.05"
              placeholder="inherit"
              className={inputCls}
              value={leaseCacheThreshold}
              onChange={(e) => setLeaseCacheThreshold(e.target.value)}
            />
          </Field>
          <Field
            label="Lease cache max age (sec)"
            hint="Overrides the server group's cap on how long a cached lease may be reused. Leave blank to inherit."
          >
            <input
              type="number"
              min="1"
              step="1"
              placeholder="inherit"
              className={inputCls}
              value={leaseCacheMaxAge}
              onChange={(e) => setLeaseCacheMaxAge(e.target.value)}
            />
          </Field>
        </div>

        {isV6 && (
          <div className="space-y-3 rounded-md border p-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold">DHCPv6 mode</h3>
              <span className="rounded-full bg-muted px-2 py-0.5 text-[10px] text-muted-foreground">
                IPv6 scope
              </span>
            </div>
            <Field
              label="Address assignment"
              hint="How clients on this subnet obtain their IPv6 address."
            >
              <select
                className={inputCls}
                value={v6Mode}
                onChange={(e) =>
                  applyV6Mode(
                    e.target.value as "stateful" | "stateless" | "slaac",
                  )
                }
              >
                <option value="stateful">
                  Stateful — Kea assigns addresses from the pool
                </option>
                <option value="stateless">
                  Stateless — clients SLAAC their address; Kea serves options
                  (DNS, etc.)
                </option>
                <option value="slaac">
                  SLAAC only — the router&apos;s RA does everything; no DHCPv6
                </option>
              </select>
            </Field>
            {v6NoHa && selectedGroup && (
              <div className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-800 dark:text-amber-300">
                {v6ScopeNoHaNote(selectedGroup.kea_member_count)}
              </div>
            )}
            <div className="rounded border bg-muted/20 p-2 text-[11px] text-muted-foreground">
              Set these Router Advertisement flags on your{" "}
              <strong>router</strong> (radvd / gateway) — SpatiumDDI&apos;s Kea
              agent doesn&apos;t send RAs. These are recorded as intent and
              auto-suggested from the mode above.
              <div className="mt-2 flex flex-wrap gap-x-5 gap-y-1 text-foreground">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={raManaged}
                    onChange={(e) => setRaManaged(e.target.checked)}
                  />
                  <span>
                    <strong>M</strong> (Managed) — use DHCPv6 for addresses
                  </span>
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={raOther}
                    onChange={(e) => setRaOther(e.target.checked)}
                  />
                  <span>
                    <strong>O</strong> (Other) — use DHCPv6 for other config
                  </span>
                </label>
              </div>
            </div>

            <div className="space-y-3 rounded-md border p-3">
              <label className="flex items-center gap-2 text-sm font-semibold">
                <input
                  type="checkbox"
                  checked={raEnabled}
                  onChange={(e) => setRaEnabled(e.target.checked)}
                />
                Manage Router Advertisements (radvd)
              </label>
              <p className="text-[11px] text-muted-foreground">
                When on, SpatiumDDI ships a rendered radvd.conf for this subnet
                in the DHCP ConfigBundle so the agent can run radvd and actually
                emit RAs (needs <code>RADVD_MANAGED=1</code> on the agent). M/O
                flags default-derive from the DHCPv6 mode above; RDNSS/DNSSL
                come from the scope&apos;s DNS options.
              </p>
              {raEnabled && (
                <div className="space-y-3">
                  <label className="flex items-center gap-2 text-xs">
                    <input
                      type="checkbox"
                      checked={raMoOverride}
                      onChange={(e) => setRaMoOverride(e.target.checked)}
                    />
                    Override M/O flags (use the M/O checkboxes above verbatim
                    instead of deriving from the mode)
                  </label>
                  <div className="grid grid-cols-2 gap-3">
                    <Field label="Router lifetime (s)">
                      <input
                        type="number"
                        className={inputCls}
                        value={raRouterLifetime}
                        onChange={(e) => setRaRouterLifetime(e.target.value)}
                      />
                    </Field>
                    <Field label="Interface" hint="Blank = agent default NIC.">
                      <input
                        type="text"
                        className={inputCls}
                        placeholder="eth0"
                        value={raInterface}
                        onChange={(e) => setRaInterface(e.target.value)}
                      />
                    </Field>
                    <Field label="Prefix valid lifetime (s)">
                      <input
                        type="number"
                        className={inputCls}
                        value={raValidLifetime}
                        onChange={(e) => setRaValidLifetime(e.target.value)}
                      />
                    </Field>
                    <Field label="Prefix preferred lifetime (s)">
                      <input
                        type="number"
                        className={inputCls}
                        value={raPreferredLifetime}
                        onChange={(e) => setRaPreferredLifetime(e.target.value)}
                      />
                    </Field>
                  </div>
                  <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs">
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={raOnLink}
                        onChange={(e) => setRaOnLink(e.target.checked)}
                      />
                      On-link
                    </label>
                    <label className="flex items-center gap-2">
                      <input
                        type="checkbox"
                        checked={raAutonomous}
                        onChange={(e) => setRaAutonomous(e.target.checked)}
                      />
                      Autonomous (SLAAC)
                    </label>
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        <Field
          label="Relay agents (giaddr)"
          hint="Optional. Relay / ip-helper IP addresses (one per line or comma-separated). Set this when a centralized DHCP server serves this subnet through a relay it isn't directly attached to. Leave blank for directly-connected subnets."
        >
          <textarea
            className={`${inputCls} min-h-[60px] font-mono`}
            placeholder={"10.20.0.1\n192.0.2.250"}
            value={relayAddresses}
            onChange={(e) => setRelayAddresses(e.target.value)}
          />
        </Field>

        {!editing && !(isV6 && v6Mode !== "stateful") && (
          <div className="rounded-md border bg-muted/30 p-3">
            <div className="mb-2 flex items-baseline justify-between">
              <span className="text-sm font-medium">Initial pool</span>
              <span className="text-xs text-muted-foreground">
                Address range DHCP will hand out. Leave blank to add pools later
                from the Pools tab.
                {writesToWindows &&
                  " Until then Windows hands out no address, except to devices with a reservation."}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Start IP">
                <input
                  type="text"
                  className={inputCls}
                  placeholder="10.0.0.10"
                  value={poolStart}
                  onChange={(e) => setPoolStart(e.target.value)}
                />
              </Field>
              <Field label="End IP">
                <input
                  type="text"
                  className={inputCls}
                  placeholder="10.0.0.254"
                  value={poolEnd}
                  onChange={(e) => setPoolEnd(e.target.value)}
                />
              </Field>
            </div>
          </div>
        )}

        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          <span>Enabled (serve leases from this scope)</span>
        </label>

        {/* #2270 — a scope's DDNS toggle and hostname policy used to sit here.
            Neither reached Kea or DNS: DDNS is gated only by the subnet's own
            settings, so the controls were stored, shipped and ignored. */}
        <p className="text-xs text-muted-foreground">
          DDNS (pushing lease updates to DNS) is configured on the subnet, not
          the scope: set it in IPAM → the subnet's DDNS settings.
        </p>

        <Field
          label="Hostname → IPAM Sync"
          hint="Whether a lease's client hostname is written onto its IPAM address record. The record itself is always created."
        >
          <select
            className={inputCls}
            value={hostnameSync}
            onChange={(e) => setHostnameSync(e.target.value)}
          >
            <option value="disabled">Don't sync to IPAM</option>
            <option value="on_static_only">Static reservations only</option>
            <option value="on_lease">Write to IPAM on every lease</option>
          </select>
        </Field>

        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={dnsTrackDynamicLeases}
            onChange={(e) => setDnsTrackDynamicLeases(e.target.checked)}
          />
          <span>
            Track dynamic-lease DNS drift
            <span className="block text-xs text-muted-foreground">
              When off, this scope's dynamic-pool lease mirrors are excluded
              from the IPAM ↔ DNS drift check, so ephemeral pulled leases
              without DNS records don't show as “out of sync”.
            </span>
          </span>
        </label>

        <div className="border-t pt-3">
          <div className="mb-2 flex items-center justify-between gap-3">
            <h3 className="text-sm font-semibold">Options</h3>
            <ApplyTemplateControl
              groupId={groupId}
              addressFamily={isV6 ? "ipv6" : "ipv4"}
              currentOptions={options}
              onApply={(next) => {
                setOptions(next);
                // #1309 — redraw the editor's uncontrolled fields, so each
                // shows what the template put in the form.
                setPrefillGeneration((g) => g + 1);
              }}
            />
          </div>
          <DHCPOptionsEditor
            key={prefillGeneration}
            value={options}
            onChange={setOptions}
            subnetDomain={
              clientSubnet?.domain_name && !(isV6 && v6Mode === "slaac")
                ? { name: clientSubnet.domain_name, v6: isV6 }
                : undefined
            }
          />
        </div>

        <PXEProfileSection
          groupId={groupId}
          value={pxeProfileId}
          onChange={setPxeProfileId}
          scopeBootFile={
            isV6 ? "" : String(options.find((o) => o.code === 67)?.value ?? "")
          }
        />

        {unread.length > 0 && (
          <div
            role="alert"
            className="rounded border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
          >
            {unread.map((line) => (
              <p key={line}>{line}</p>
            ))}
          </div>
        )}
        {prefillPending && (
          <p className="text-xs text-muted-foreground">
            Reading the subnet and the defaults from Settings…
          </p>
        )}
        {error && <FormError>{error}</FormError>}
        {adoptConflict && (
          <div
            role="alert"
            className="flex items-center justify-between gap-2 rounded border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
          >
            <span>{adoptConflict}</span>
            <div className="flex flex-shrink-0 gap-1.5">
              <button
                type="button"
                onClick={() => mut.mutate(true)}
                disabled={mut.isPending}
                className="rounded-md border border-amber-500/50 bg-amber-500/10 px-2.5 py-1 font-medium hover:bg-amber-500/20 disabled:opacity-50"
              >
                Adopt existing &amp; save
              </button>
              <button
                type="button"
                onClick={() => setAdoptConflict(null)}
                className="rounded border px-1.5 py-0.5 text-[10px] hover:bg-accent"
              >
                dismiss
              </button>
            </div>
          </div>
        )}
        {poolNotice && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 space-y-2">
            <p className="text-sm font-medium text-amber-700 dark:text-amber-400">
              Scope and pool created — {poolNotice.length} existing IP
              {poolNotice.length !== 1 ? "s" : ""} in the pool's range:
            </p>
            {notes.map((note) => (
              <p key={note} className="text-xs break-words">
                {note}
              </p>
            ))}
            <ul className="text-xs space-y-0.5 max-h-32 overflow-y-auto">
              {poolNotice.map((ip) => (
                <li key={ip.address} className="font-mono">
                  {ip.address}{" "}
                  <span className="text-muted-foreground">
                    ({ip.status}){ip.hostname ? ` — ${ip.hostname}` : ""}
                  </span>
                </li>
              ))}
            </ul>
            <p className="text-xs text-muted-foreground">
              These IPs may conflict with dynamic DHCP leases. Edit the pool, or
              mark them as excluded or reserved.
            </p>
            <button
              type="button"
              onClick={onClose}
              className="rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90"
            >
              OK
            </button>
          </div>
        )}
        {!poolNotice && (
          <Btns
            onClose={onClose}
            pending={mut.isPending}
            disabled={prefillPending}
          />
        )}
      </form>
    </Modal>
  );
}

export const EditScopeModal = CreateScopeModal;

/**
 * PXE / iPXE profile picker on the scope edit modal (issue #51).
 *
 * Renders a single dropdown of profiles in the scope's group plus a
 * read-only summary of the selected profile's next-server + first
 * few arch-matches. Profile CRUD lives at ``/dhcp/groups/:gid/pxe`` —
 * the picker doesn't open a nested editor (keeps this modal focused
 * on the scope).
 */
export function PXEProfileSection({
  groupId,
  value,
  onChange,
  scopeBootFile = "",
}: {
  groupId: string;
  value: string;
  onChange: (v: string) => void;
  /** The scope's own Bootfile Name (option 67), "" when it has none. */
  scopeBootFile?: string;
}) {
  const { data: profiles = [] } = useQuery({
    queryKey: ["dhcp-pxe-profiles", groupId],
    queryFn: () =>
      groupId ? dhcpApi.listPxeProfiles(groupId) : Promise.resolve([]),
    enabled: !!groupId,
  });
  const selected = profiles.find((p) => p.id === value);

  if (!groupId) return null;

  return (
    <div className="space-y-2 border-t pt-3">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold">PXE / iPXE provisioning</h3>
        {profiles.length > 0 && (
          <span className="text-[11px] text-muted-foreground">
            {profiles.length} profile{profiles.length === 1 ? "" : "s"} in group
          </span>
        )}
      </div>
      <p className="text-[11px] text-muted-foreground">
        Bind a PXE profile to render Kea client-classes for BIOS / UEFI / iPXE
        boot. Manage profiles at{" "}
        <a
          href={`/dhcp/groups/${encodeURIComponent(groupId)}/pxe`}
          target="_blank"
          rel="noopener noreferrer"
          className="text-primary hover:underline"
        >
          DHCP → PXE Profiles
        </a>
        .
      </p>
      <select
        aria-label="PXE profile"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={inputCls}
      >
        <option value="">— none (no PXE) —</option>
        {profiles.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
            {!p.enabled ? " (disabled)" : ""} — {p.matches.length} arch
            {p.matches.length === 1 ? "" : "es"}
          </option>
        ))}
      </select>
      {selected && (
        <div className="rounded border bg-muted/20 p-2 text-[11px]">
          <p>
            <strong>next-server:</strong>{" "}
            <code className="font-mono">{selected.next_server}</code>
            {!isIpv4(selected.next_server) && (
              <span className="text-amber-700 dark:text-amber-400">
                {" "}
                (not sent: not an IPv4 address)
              </span>
            )}
          </p>
          <p className="mt-0.5">
            <strong>matches</strong> (priority order):
          </p>
          <ul className="ml-3 mt-0.5 space-y-0.5 font-mono text-[11px]">
            {selected.matches.slice(0, 6).map((m) => (
              <li key={m.id}>
                #{m.priority}{" "}
                {m.vendor_class_match ? `[${m.vendor_class_match}]` : "[any]"}
                {m.arch_codes && m.arch_codes.length > 0
                  ? ` arch=${m.arch_codes.join(",")}`
                  : ""}{" "}
                → {m.boot_filename}
              </li>
            ))}
            {selected.matches.length > 6 && (
              <li className="text-muted-foreground">
                … and {selected.matches.length - 6} more
              </li>
            )}
          </ul>
        </div>
      )}
      {/* #6547 — Kea sends the scope's option 67 beside the profile's boot
          file field, and UEFI firmware reads the option first. */}
      {selected?.enabled &&
        selected.matches.length > 0 &&
        scopeBootFile.trim() !== "" && (
          <p
            role="alert"
            className="rounded border border-amber-500/40 bg-amber-500/5 px-2 py-1.5 text-[11px] text-amber-800 dark:text-amber-300"
          >
            This scope also has a Bootfile Name (option 67),{" "}
            <code className="font-mono">{scopeBootFile}</code>. Clients that ask
            for option 67, UEFI firmware among them, load that file and not the
            profile&apos;s. Clear the scope&apos;s Bootfile Name to let the
            profile decide.
          </p>
        )}
    </div>
  );
}

/**
 * "Apply template…" dropdown above the options editor. Client-side merge
 * into the local options state — operator still has to hit Save to persist.
 * On conflict, template wins (most natural — operator just picked it). The
 * conflict-key list is shown in a small caption so the operator knows what
 * was overwritten.
 */
export function ApplyTemplateControl({
  groupId,
  addressFamily,
  currentOptions,
  onApply,
}: {
  groupId: string;
  /** Only templates of this family are offered (#4025); all when omitted. */
  addressFamily?: "ipv4" | "ipv6";
  currentOptions: DHCPOption[];
  onApply: (next: DHCPOption[]) => void;
}) {
  // Re-read on open and hold the picker meanwhile: applying merges the
  // template's options into the form, and a cached copy may predate another
  // client's change (#4029, as #3868).
  const { data: allTemplates = [], isFetching } = useQuery({
    queryKey: ["dhcp-option-templates", groupId],
    queryFn: () =>
      groupId ? dhcpApi.listOptionTemplates(groupId) : Promise.resolve([]),
    enabled: !!groupId,
    staleTime: 0,
    refetchOnMount: "always",
  });
  const templates = addressFamily
    ? allTemplates.filter((t) => (t.address_family ?? "ipv4") === addressFamily)
    : allTemplates;
  const [overwritten, setOverwritten] = useState<string[]>([]);
  const [pickerKey, setPickerKey] = useState(0);

  if (!groupId || templates.length === 0) return null;

  function handleSelect(templateId: string) {
    if (!templateId) return;
    const tpl = templates.find((t) => t.id === templateId);
    if (!tpl) return;
    const tplOptions = tpl.options ?? {};
    // #1309 — a template stores its options by key (`tftp-server-name`,
    // `code:43`), and DHCPOptionsEditor draws each standard field by CODE.
    // Each key takes the code it stands for, as the backend reads it
    // (dhcpOptionKeys), and merges by that code. A key the form did not
    // hold yet used to land as `code: 0`: out of its own field, in the
    // collapsed custom bucket with a blank code, while its value was still
    // sent and stored. A key that names no code still merges by name.
    const next = [...currentOptions];
    const conflicts: string[] = [];
    for (const [key, value] of Object.entries(tplOptions)) {
      const code = optionKeyCode(key);
      const at = next.findIndex((o) =>
        code > 0 ? o.code === code : (o.name || `option-${o.code}`) === key,
      );
      if (at < 0) {
        next.push({ code, name: key, value });
        continue;
      }
      if (JSON.stringify(next[at].value) !== JSON.stringify(value))
        conflicts.push(key);
      next[at] = { ...next[at], name: key, value };
    }
    onApply(next);
    setOverwritten(conflicts);
    // Reset the select so picking the same template again still fires.
    setPickerKey((k) => k + 1);
  }

  return (
    <div className="flex items-center gap-2">
      {overwritten.length > 0 && (
        <span className="text-[11px] text-amber-600 dark:text-amber-400">
          Overwrote: {overwritten.join(", ")}
        </span>
      )}
      <select
        aria-label="Apply template"
        key={pickerKey}
        defaultValue=""
        disabled={isFetching}
        onChange={(e) => handleSelect(e.target.value)}
        className="rounded-md border bg-background px-2 py-1 text-xs hover:bg-accent"
      >
        <option value="">Apply template…</option>
        {templates.map((t) => (
          <option key={t.id} value={t.id}>
            {t.name}
            {t.address_family === "ipv6" ? " (v6)" : ""}
          </option>
        ))}
      </select>
    </div>
  );
}
