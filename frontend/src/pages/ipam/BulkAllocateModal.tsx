/**
 * BulkAllocateModal — stamp a contiguous IP range with name templating.
 *
 * Two-phase flow mirrors ResizeModals + SubnetOpsModals:
 * - Phase "form"      → operator types range + template + options.
 * - Phase "previewed" → server returned blast-radius counts + sample.
 *                       Operator confirms or backs out.
 * - Phase "committed" → server returned commit results; modal shows
 *                       the summary + a "Done" button.
 *
 * Template tokens (mirrors backend `_BULK_TEMPLATE_RE`):
 *   {n}, {n:03d}, {n:x}, {oct1}-{oct4}
 * Anything else is literal. Live preview renders client-side as the
 * operator types so they see the rendered hostnames before posting.
 */

import { countNoun, pluralize } from "@/lib/count-noun";
import { WORK_GOES_ON, workGoesOn } from "@/lib/long-write";
import { useModuleOn } from "@/hooks/useModuleOn";
import { useEffect, useMemo, useState } from "react";
import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Loader2,
  Sparkles,
  X,
} from "lucide-react";
import {
  MODAL_BACKDROP_CLS,
  useModalDialog,
} from "@/components/ui/use-draggable-modal";
import { cn } from "@/lib/utils";
import {
  type BulkAllocateCommitResponse,
  type BulkAllocateItem,
  type BulkAllocatePreviewResponse,
  type BulkAllocateRequest,
  type DNSZone,
  dnsApi,
  formatApiError,
  ipamApi,
  type Subnet,
} from "@/lib/api";
import { type PreviewRequest, usePreviewResult } from "@/lib/previewResult";
import { zoneKindForName } from "@/lib/dnsNames";
import { useZoneLabeler } from "@/hooks/useZoneLabeler";
import { useTenantUser } from "@/hooks/useTenantUser";
import {
  expandTemplate,
  hostLabelError,
  storedHostname,
  templateFormatError,
  templateStartError,
} from "@/lib/bulk-allocate-template";
import { FormError } from "@/components/ui/form-error";

function ipToBigInt(ip: string): bigint | null {
  if (ip.includes(":")) {
    // IPv6 — best-effort parsing for live preview
    try {
      const expanded = expandIpv6(ip);
      if (!expanded) return null;
      return BigInt(`0x${expanded.replace(/:/g, "")}`);
    } catch {
      return null;
    }
  }
  const parts = ip.split(".").map((p) => Number(p));
  if (
    parts.length !== 4 ||
    parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)
  ) {
    return null;
  }
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function expandIpv6(ip: string): string | null {
  const dblIdx = ip.indexOf("::");
  let hextets: string[];
  if (dblIdx === -1) {
    hextets = ip.split(":");
  } else {
    const left = ip.slice(0, dblIdx).split(":").filter(Boolean);
    const right = ip
      .slice(dblIdx + 2)
      .split(":")
      .filter(Boolean);
    const fill = 8 - left.length - right.length;
    if (fill < 0) return null;
    hextets = [...left, ...Array(fill).fill("0"), ...right];
  }
  if (hextets.length !== 8) return null;
  return hextets.map((h) => h.padStart(4, "0")).join(":");
}

function bigIntToIp(n: bigint, v6: boolean): string {
  if (v6) {
    const hex = n.toString(16).padStart(32, "0");
    return hex.match(/.{4}/g)!.join(":");
  }
  return [
    Number((n >> 24n) & 0xffn),
    Number((n >> 16n) & 0xffn),
    Number((n >> 8n) & 0xffn),
    Number(n & 0xffn),
  ].join(".");
}

function ModalShell({
  title,
  onClose,
  children,
  footer,
  width = "780px",
}: {
  title: string;
  onClose: () => void;
  children: React.ReactNode;
  footer: React.ReactNode;
  width?: string;
}) {
  const { dialogProps, titleProps, dialogStyle, dragHandleProps } =
    useModalDialog(onClose);
  return (
    <div className={MODAL_BACKDROP_CLS}>
      <div
        {...dialogProps}
        className="flex max-h-[90vh] w-full max-w-[95vw] flex-col rounded-lg bg-background shadow-xl focus:outline-none"
        style={{ ...dialogStyle, maxWidth: `min(95vw, ${width})` }}
      >
        <div
          {...dragHandleProps}
          className={cn(
            "flex items-center justify-between border-b p-4",
            dragHandleProps.className,
          )}
        >
          <h2 {...titleProps} className="text-base font-semibold">
            {title}
          </h2>
          <button
            onClick={onClose}
            aria-label="Close dialog"
            className="text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 space-y-3">{children}</div>
        <div className="flex flex-wrap justify-end gap-2 border-t p-3">
          {footer}
        </div>
      </div>
    </div>
  );
}

const inputCls =
  "block w-full rounded-md border border-input bg-background px-3 py-1.5 text-sm focus:border-ring focus:outline-none focus:ring-1 focus:ring-ring";

export function BulkAllocateModal({
  subnet,
  onClose,
  onCommitted,
}: {
  subnet: Subnet;
  onClose: () => void;
  onCommitted?: () => void;
}) {
  const qc = useQueryClient();
  const v6 = subnet.network.includes(":");

  // Sensible default range: skip the network address (IPv4) and broadcast,
  // start ten in. For /24 192.168.0.0/24 that's 192.168.0.10 → 192.168.0.20.
  // Clamped to the subnet's usable addresses so a small subnet (a /29 ends at
  // .7) never opens with a range the server refuses (#2422).
  const [defaultStart, defaultEnd] = useMemo(() => {
    const [networkOnly, prefix] = subnet.network.split("/");
    const base = ipToBigInt(networkOnly);
    if (base === null) return [networkOnly, networkOnly];
    const bits = v6 ? 128 : 32;
    const plen = Number(prefix);
    const size = Number.isInteger(plen) ? 1n << BigInt(bits - plen) : null;
    let lo = base + (v6 || (size !== null && size <= 2n) ? 0n : 1n);
    let hi = size === null ? base + 20n : base + size - 1n;
    if (!v6 && size !== null && size > 2n) hi -= 1n; // broadcast
    if (hi < lo) {
      lo = base;
      hi = base;
    }
    const clamp = (n: bigint) => (n < lo ? lo : n > hi ? hi : n);
    // Past the subnet's end the start falls back to its first usable address.
    const first = base + (v6 ? 1n : 10n);
    return [
      bigIntToIp(first > hi ? lo : clamp(first), v6),
      bigIntToIp(clamp(base + (v6 ? 16n : 20n)), v6),
    ];
  }, [subnet.network, v6]);

  const [rangeStart, setRangeStart] = useState(defaultStart);
  const [rangeEnd, setRangeEnd] = useState(defaultEnd);
  const [hostnameTemplate, setHostnameTemplate] = useState("host-{n}");
  const [templateStart, setTemplateStart] = useState(1);
  const [statusValue, setStatusValue] = useState("allocated");
  const [description, setDescription] = useState("");
  const [dnsZoneId, setDnsZoneId] = useState<string>("");
  const [dnsZoneTouched, setDnsZoneTouched] = useState(false);
  const [createDnsRecordsChoice, setCreateDnsRecords] = useState(true);
  // #2135 — with core.dns off there is no zone to read and no record to
  // create: the choice is hidden and the request asks for none.
  const dnsOn = useModuleOn("core.dns");
  const createDnsRecords = dnsOn && createDnsRecordsChoice;
  const [onCollision, setOnCollision] = useState<"skip" | "abort">("skip");

  const [serverError, setServerError] = useState<string | null>(null);
  const [commitData, setCommitData] =
    useState<BulkAllocateCommitResponse | null>(null);

  // Pull effective DNS so we can populate the zone dropdown with just the
  // zones that actually apply to this subnet (mirrors AddAddressModal).
  const tenantUser = useTenantUser();
  const {
    data: effectiveDns,
    isFetching: effectiveFetching,
    isError: effectiveFailed,
  } = useQuery({
    queryKey: ["effective-dns-subnet", subnet.id],
    queryFn: () => ipamApi.getEffectiveSubnetDns(subnet.id),
    // The DNS reads refuse every tenant user.
    enabled: !tenantUser,
    // Always re-read on open: Edit Subnet can have moved the primary zone
    // since the last read (#3078).
    staleTime: 0,
    refetchOnMount: "always",
  });

  const zoneGroupIds: string[] = effectiveDns?.dns_group_ids ?? [];
  const zoneQueries = useQueries({
    queries: zoneGroupIds.map((gId) => ({
      queryKey: ["dns-zones", gId],
      queryFn: () => dnsApi.listZones(gId, undefined, subnet.id),
      // Re-read on open too: the primary may be a zone created since the
      // cached list was taken (#4028, as #3078).
      staleTime: 0,
      refetchOnMount: "always" as const,
      enabled: dnsOn,
    })),
  });
  const allGroupZones: DNSZone[] = zoneQueries
    .flatMap((q) => (q.data as DNSZone[] | undefined) ?? [])
    .filter((z) => zoneKindForName(z.name) !== "reverse");
  const explicitZoneIds = [
    ...(effectiveDns?.dns_zone_id ? [effectiveDns.dns_zone_id] : []),
    ...(effectiveDns?.dns_additional_zone_ids ?? []),
  ];
  const availableZones: DNSZone[] =
    explicitZoneIds.length > 0
      ? allGroupZones.filter((z) => explicitZoneIds.includes(z.id))
      : allGroupZones;
  const zoneLabel = useZoneLabeler(availableZones);

  // Pre-select the primary zone, as Allocate IP does (#2469 / #3079): the
  // subnet's zones can come from several DNS groups, each its own request, so
  // the primary may land after another group's zones. Wait for it (falling
  // back to the first zone once every group has answered) and re-pick when it
  // lands, until the operator has chosen.
  const primaryZoneId = effectiveDns?.dns_zone_id;
  const zonesSettled = zoneQueries.every((q) => !q.isLoading && !q.isFetching);
  // Zones still on their way, or the subnet's DNS being re-read over a cached
  // copy: the pick is not final yet, so Preview waits (#3080).
  // The first read counts too: until it lands there are no zones to pick and
  // no primary, and "needs a DNS zone" would be a guess (#4860).
  const zonesPending = dnsOn && (effectiveFetching || !zonesSettled);
  useEffect(() => {
    if (dnsZoneTouched || availableZones.length === 0) return;
    const target =
      primaryZoneId && availableZones.some((z) => z.id === primaryZoneId)
        ? primaryZoneId
        : !primaryZoneId || zonesSettled
          ? availableZones[0].id
          : null;
    if (target && target !== dnsZoneId) setDnsZoneId(target);
  }, [availableZones.length, primaryZoneId, zonesSettled, dnsZoneTouched]); // eslint-disable-line react-hooks/exhaustive-deps

  // Client-side live preview: shows the first few rendered hostnames as
  // the operator types so they see the template effect before posting.
  // Names are normalized as the server stores them; a name it would refuse
  // is reported by `hostnameError` below, which gates Preview.
  const livePreview = useMemo(() => {
    // The template as sent (buildBody trims it), so the preview and the
    // check below see the same string the server renders.
    const template = hostnameTemplate.trim();
    const startInt = ipToBigInt(rangeStart);
    const endInt = ipToBigInt(rangeEnd);
    if (startInt === null || endInt === null || endInt < startInt) return null;
    const total = Number(endInt - startInt + 1n);
    if (total <= 0 || total > 1024) return null;
    const limit = Math.min(total, 5);
    const samples: { ip: string; hostname: string }[] = [];
    for (let i = 0; i < limit; i++) {
      const ipStr = bigIntToIp(startInt + BigInt(i), v6);
      samples.push({
        ip: ipStr,
        hostname: storedHostname(
          expandTemplate(template, ipStr, templateStart + i, v6),
        ),
      });
    }
    if (total > limit) {
      const lastIp = bigIntToIp(endInt, v6);
      samples.push({
        ip: "…",
        hostname: "…",
      });
      samples.push({
        ip: lastIp,
        hostname: storedHostname(
          expandTemplate(template, lastIp, templateStart + total - 1, v6),
        ),
      });
    }
    return { total, samples };
  }, [rangeStart, rangeEnd, hostnameTemplate, templateStart, v6]);

  // Local validation of EVERY generated name with the server's rule, so the
  // form refuses what the server would (and the live preview above shows the
  // same names the server stores).
  const hostnameError = useMemo(() => {
    const template = hostnameTemplate.trim();
    const startErr = templateStartError(templateStart);
    if (startErr) return startErr;
    const startInt = ipToBigInt(rangeStart);
    const endInt = ipToBigInt(rangeEnd);
    if (startInt === null || !template) return null;
    const fmt = templateFormatError(template);
    if (fmt) return fmt;
    const total =
      endInt !== null && endInt >= startInt
        ? Math.min(Number(endInt - startInt + 1n), 1024)
        : 1;
    for (let i = 0; i < total; i++) {
      const ipStr = bigIntToIp(startInt + BigInt(i), v6);
      const err = hostLabelError(
        expandTemplate(template, ipStr, templateStart + i, v6),
      );
      if (err) return `#${i + 1} (${ipStr}): ${err}`;
    }
    return null;
  }, [rangeStart, rangeEnd, hostnameTemplate, templateStart, v6]);

  const buildBody = (): BulkAllocateRequest => ({
    range_start: rangeStart.trim(),
    range_end: rangeEnd.trim(),
    hostname_template: hostnameTemplate.trim(),
    template_start: templateStart,
    status: statusValue,
    description: description.trim() || null,
    dns_zone_id: createDnsRecords ? dnsZoneId || null : null,
    create_dns_records: createDnsRecords,
    on_collision: onCollision,
  });

  // #6913 — the preview lasts only while the request stays as it was, so a
  // late answer, or a zone that is re-picked after it, returns to the form.
  const [preview, beginPreview, dropPreview] = usePreviewResult<
    BulkAllocateRequest,
    BulkAllocatePreviewResponse
  >(buildBody());
  const previewData = preview?.value ?? null;
  const phase = commitData ? "committed" : preview ? "previewed" : "form";

  const previewMut = useMutation({
    mutationFn: (
      req: PreviewRequest<BulkAllocateRequest, BulkAllocatePreviewResponse>,
    ) => ipamApi.bulkAllocatePreview(subnet.id, req.settings),
    onSuccess: (data, req) => {
      if (req.accept(data)) setServerError(null);
    },
    onError: (err, req) => {
      if (req.current()) setServerError(formatApiError(err));
    },
  });

  const refreshLists = () => {
    qc.invalidateQueries({ queryKey: ["addresses", subnet.id] });
    qc.invalidateQueries({ queryKey: ["subnets"] });
    qc.invalidateQueries({ queryKey: ["blocks"] });
    qc.invalidateQueries({ queryKey: ["dns-records"] });
    qc.invalidateQueries({ queryKey: ["dns-zones"] });
  };
  // #6334 — after a 504 the allocation is still running: no second run.
  const [stillRunning, setStillRunning] = useState(false);

  const commitMut = useMutation({
    mutationFn: () => {
      if (!preview) throw new Error("Preview first");
      return ipamApi.bulkAllocateCommit(subnet.id, preview.settings);
    },
    onSuccess: (data) => {
      setCommitData(data);
      setServerError(null);
      refreshLists();
      onCommitted?.();
    },
    onError: (err) => {
      const running = workGoesOn(err, refreshLists);
      setStillRunning(running);
      setServerError(running ? WORK_GOES_ON : formatApiError(err));
    },
  });

  const formInvalid =
    !rangeStart.trim() ||
    !rangeEnd.trim() ||
    !hostnameTemplate.trim() ||
    !!hostnameError;

  // ── Footer buttons per phase ─────────────────────────────────────────
  const footer =
    phase === "form" ? (
      <>
        <button
          type="button"
          onClick={onClose}
          className="rounded border px-3 py-1.5 text-sm hover:bg-accent"
        >
          Cancel
        </button>
        <button
          type="button"
          disabled={formInvalid || zonesPending || previewMut.isPending}
          title={
            zonesPending
              ? "Waiting for the subnet's DNS zones to load"
              : undefined
          }
          onClick={() => previewMut.mutate(beginPreview())}
          className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {previewMut.isPending ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <Sparkles className="h-4 w-4" />
          )}
          Preview
        </button>
      </>
    ) : phase === "previewed" ? (
      <>
        <button
          type="button"
          onClick={dropPreview}
          className="rounded border px-3 py-1.5 text-sm hover:bg-accent"
        >
          Back to edit
        </button>
        <button
          type="button"
          disabled={
            commitMut.isPending ||
            stillRunning ||
            !previewData ||
            previewData.will_create === 0 ||
            (onCollision === "abort" &&
              previewData &&
              previewData.conflicts_in_use +
                previewData.conflicts_in_pool +
                previewData.conflicts_fqdn +
                (previewData.conflicts_no_perm ?? 0) >
                0)
          }
          onClick={() => commitMut.mutate()}
          className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
        >
          {commitMut.isPending ? (
            <Loader2 className="h-4 w-4 animate-spin" />
          ) : (
            <CheckCircle2 className="h-4 w-4" />
          )}
          {previewData
            ? `Allocate ${countNoun(previewData.will_create, "IP")}`
            : "Allocate"}
        </button>
      </>
    ) : (
      <button
        type="button"
        onClick={onClose}
        className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
      >
        Done
      </button>
    );

  return (
    <ModalShell
      title={`Bulk allocate — ${subnet.network}${subnet.name ? ` (${subnet.name})` : ""}`}
      onClose={onClose}
      footer={footer}
    >
      {phase === "form" && (
        <>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div>
              <label
                htmlFor="bulk-allocate-range-start"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Range start
              </label>
              <input
                id="bulk-allocate-range-start"
                className={cn(inputCls, "font-mono")}
                value={rangeStart}
                onChange={(e) => setRangeStart(e.target.value)}
                placeholder={defaultStart}
                autoFocus
              />
            </div>
            <div>
              <label
                htmlFor="bulk-allocate-range-end"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Range end
              </label>
              <input
                id="bulk-allocate-range-end"
                className={cn(inputCls, "font-mono")}
                value={rangeEnd}
                onChange={(e) => setRangeEnd(e.target.value)}
                placeholder={defaultEnd}
              />
            </div>
          </div>

          <div>
            <label
              htmlFor="bulk-allocate-hostname-template"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Hostname template
            </label>
            <input
              id="bulk-allocate-hostname-template"
              className={cn(inputCls, "font-mono")}
              value={hostnameTemplate}
              onChange={(e) => setHostnameTemplate(e.target.value)}
              placeholder="e.g. dhcp-{n} or host-{oct3}-{oct4} or web-{n:03d}"
            />
            <p className="mt-1 text-[11px] text-muted-foreground/80">
              Tokens: <span className="font-mono">{"{n}"}</span> iterator •{" "}
              <span className="font-mono">{"{n:03d}"}</span> zero-pad •{" "}
              <span className="font-mono">{"{n:x}"}</span> hex •{" "}
              <span className="font-mono">{"{oct1}"}</span>–
              <span className="font-mono">{"{oct4}"}</span> IP octets
            </p>
            {hostnameError && (
              <p className="mt-1 text-xs text-destructive">{hostnameError}</p>
            )}
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <label
                htmlFor="bulk-allocate-iterator-start"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Iterator start
              </label>
              <input
                id="bulk-allocate-iterator-start"
                type="number"
                className={cn(inputCls, "font-mono")}
                value={templateStart}
                onChange={(e) => setTemplateStart(Number(e.target.value) || 0)}
              />
            </div>
            <div>
              <label
                htmlFor="bulk-allocate-status"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Status
              </label>
              <select
                id="bulk-allocate-status"
                className={inputCls}
                value={statusValue}
                onChange={(e) => setStatusValue(e.target.value)}
              >
                <option value="allocated">allocated</option>
                <option value="reserved">reserved</option>
                <option value="deprecated">deprecated</option>
              </select>
            </div>
            <div>
              <label
                htmlFor="bulk-allocate-on-collision"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                On collision
              </label>
              <select
                id="bulk-allocate-on-collision"
                className={inputCls}
                value={onCollision}
                onChange={(e) =>
                  setOnCollision(e.target.value as "skip" | "abort")
                }
              >
                <option value="skip">Skip conflicting IPs</option>
                <option value="abort">Abort if any conflict</option>
              </select>
            </div>
          </div>

          <div>
            <label
              htmlFor="bulk-allocate-description-optional"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Description (optional)
            </label>
            <input
              id="bulk-allocate-description-optional"
              className={inputCls}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Applied to every created row"
            />
          </div>

          {dnsOn && (
            <div className="rounded-md border bg-muted/30 p-3">
              <label className="flex cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={createDnsRecords}
                  onChange={(e) => setCreateDnsRecords(e.target.checked)}
                />
                <span>Create DNS records (forward A/AAAA + reverse PTR)</span>
              </label>
              {createDnsRecords && availableZones.length > 0 && (
                <div className="mt-2">
                  <label
                    htmlFor="bulk-allocate-forward-zone"
                    className="mb-1 block text-xs font-medium text-muted-foreground"
                  >
                    Forward zone
                  </label>
                  <select
                    id="bulk-allocate-forward-zone"
                    className={inputCls}
                    value={dnsZoneId}
                    onChange={(e) => {
                      setDnsZoneId(e.target.value);
                      setDnsZoneTouched(true);
                    }}
                  >
                    {availableZones.map((z) => (
                      <option key={z.id} value={z.id}>
                        {zoneLabel(z)}
                      </option>
                    ))}
                  </select>
                </div>
              )}
              {createDnsRecords &&
                availableZones.length === 0 &&
                zonesSettled &&
                (tenantUser ? (
                  <p className="mt-1 text-xs text-muted-foreground">
                    DNS zones are not available to tenant users.
                  </p>
                ) : effectiveDns?.dns_zone_id ? (
                  // #3903: the zone list wants a read this caller may lack,
                  // while the subnet's own effective DNS names the zone.
                  <p className="mt-1 text-xs text-muted-foreground">
                    A records are published in this subnet&apos;s DNS zone. Your
                    permissions do not list DNS zones, so its name is not shown.
                  </p>
                ) : effectiveFailed ? (
                  // A refused read says nothing about what is pinned (#5977).
                  <p className="mt-1 text-xs text-muted-foreground">
                    This subnet&apos;s DNS zone could not be read.
                  </p>
                ) : (
                  <p className="mt-1 text-xs text-muted-foreground">
                    No DNS zones are pinned to this subnet — A records will fall
                    through to the effective default zone if one exists.
                  </p>
                ))}
            </div>
          )}

          {livePreview && (
            <div className="rounded-md border bg-muted/20 p-3">
              <div className="mb-1 text-xs font-medium text-muted-foreground">
                Preview ({livePreview.total}{" "}
                {pluralize(livePreview.total, "IP")} total)
              </div>
              <table className="w-full text-xs font-mono">
                <tbody>
                  {livePreview.samples.map((s, i) => (
                    <tr key={i}>
                      <td className="py-0.5 pr-3 text-muted-foreground">
                        {s.ip}
                      </td>
                      <td className="py-0.5">{s.hostname}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {serverError && (
            <FormError className="flex items-start gap-2 rounded border border-red-300 bg-red-50 p-3 dark:border-red-900 dark:bg-red-900/20 dark:text-red-200">
              <AlertCircle className="mt-0.5 h-4 w-4 flex-shrink-0" />
              <span>{serverError}</span>
            </FormError>
          )}
        </>
      )}

      {phase === "previewed" && previewData && (
        <>
          <PreviewResults data={previewData} onCollision={onCollision} />
          {/* The commit's refusal is said where the press was made (#5165). */}
          {serverError && (
            <FormError className="flex items-start gap-2 rounded border border-red-300 bg-red-50 p-3 dark:border-red-900 dark:bg-red-900/20 dark:text-red-200">
              <AlertCircle className="mt-0.5 h-4 w-4 flex-shrink-0" />
              <span>{serverError}</span>
            </FormError>
          )}
        </>
      )}

      {phase === "committed" && commitData && (
        <CommitResults data={commitData} />
      )}
    </ModalShell>
  );
}

function PreviewResults({
  data,
  onCollision,
}: {
  data: BulkAllocatePreviewResponse;
  onCollision: "skip" | "abort";
}) {
  const totalConflicts =
    data.conflicts_in_use +
    data.conflicts_in_pool +
    data.conflicts_fqdn +
    (data.conflicts_no_perm ?? 0);
  const blockedByAbort = onCollision === "abort" && totalConflicts > 0;

  return (
    <>
      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label="Total" value={data.total} />
        <Stat
          label="Will create"
          value={data.will_create}
          tone={data.will_create > 0 ? "good" : "muted"}
        />
        <Stat
          label="Conflicts"
          value={totalConflicts}
          tone={totalConflicts > 0 ? "warn" : "muted"}
        />
        <Stat
          label="On collision"
          value={onCollision}
          tone={blockedByAbort ? "bad" : "muted"}
        />
      </div>

      {totalConflicts > 0 && (
        <div
          role={blockedByAbort ? "alert" : undefined}
          className="rounded border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-900 dark:bg-amber-900/20 dark:text-amber-200"
        >
          <div className="mb-1 flex items-center gap-2 font-medium">
            <AlertTriangle className="h-4 w-4" />
            {totalConflicts} conflict{totalConflicts === 1 ? "" : "s"}
          </div>
          <ul className="list-disc pl-5">
            {data.conflicts_in_use > 0 && (
              <li>
                {data.conflicts_in_use} IP(s) already allocated in this subnet
              </li>
            )}
            {data.conflicts_in_pool > 0 && (
              <li>
                {data.conflicts_in_pool} IP(s) inside a dynamic DHCP pool —
                cannot allocate
              </li>
            )}
            {data.conflicts_fqdn > 0 && (
              <li>
                {data.conflicts_fqdn} IP(s) collide on hostname+zone with
                existing rows
              </li>
            )}
            {(data.conflicts_no_perm ?? 0) > 0 && (
              <li>
                {data.conflicts_no_perm} IP(s) outside the address sets you can
                edit
              </li>
            )}
          </ul>
          {blockedByAbort && (
            <p className="mt-2 font-medium">
              Mode is <span className="font-mono">abort</span> — back out and
              switch to <span className="font-mono">skip</span> to allocate the{" "}
              {data.will_create} clean IP(s).
            </p>
          )}
        </div>
      )}

      {data.warnings.length > 0 && (
        <div className="rounded border border-amber-300 bg-amber-50 p-3 text-xs text-amber-900 dark:border-amber-900 dark:bg-amber-900/20 dark:text-amber-200">
          <ul className="list-disc pl-5">
            {data.warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      <div className="overflow-hidden rounded border">
        <table className="w-full text-xs">
          <thead className="bg-muted/40">
            <tr>
              <th className="px-2 py-1.5 text-left">Address</th>
              <th className="px-2 py-1.5 text-left">Hostname</th>
              <th className="px-2 py-1.5 text-left">FQDN</th>
              <th className="px-2 py-1.5 text-left">Outcome</th>
            </tr>
          </thead>
          <tbody>
            {data.sample.map((it: BulkAllocateItem, i) => {
              let outcome: { label: string; tone: string };
              if (it.in_use) {
                outcome = {
                  label: "in use",
                  tone: "text-amber-700 dark:text-amber-300",
                };
              } else if (it.in_dynamic_pool) {
                outcome = {
                  label: "dynamic pool",
                  tone: "text-rose-700 dark:text-rose-300",
                };
              } else if (it.fqdn_collision) {
                outcome = {
                  label: "FQDN collision",
                  tone: "text-rose-700 dark:text-rose-300",
                };
              } else {
                outcome = {
                  label: "create",
                  tone: "text-emerald-700 dark:text-emerald-300",
                };
              }
              return (
                <tr key={i} className="border-t">
                  <td className="px-2 py-1 font-mono">{it.address}</td>
                  <td className="px-2 py-1 font-mono">{it.hostname}</td>
                  <td className="px-2 py-1 font-mono text-muted-foreground">
                    {it.fqdn ?? "—"}
                  </td>
                  <td className={cn("px-2 py-1", outcome.tone)}>
                    {outcome.label}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {data.total > data.sample.length && (
          <p className="px-2 py-1.5 text-[11px] text-muted-foreground">
            Showing {data.sample.length} of {data.total} — first 5 + last 2.
          </p>
        )}
      </div>
    </>
  );
}

function CommitResults({ data }: { data: BulkAllocateCommitResponse }) {
  return (
    <>
      <div
        role="status"
        className="flex items-center gap-2 rounded border border-emerald-300 bg-emerald-50 p-3 text-sm text-emerald-900 dark:border-emerald-900 dark:bg-emerald-900/20 dark:text-emerald-200"
      >
        <CheckCircle2 className="h-5 w-5" />
        <span className="font-medium">
          Created {countNoun(data.created, "IP")}.
        </span>
      </div>
      {data.summary.length > 0 && (
        <ul className="list-disc pl-5 text-xs text-muted-foreground">
          {data.summary.map((s, i) => (
            <li key={i}>{s}</li>
          ))}
        </ul>
      )}
      {data.sample_created.length > 0 && (
        <div className="rounded-md border bg-muted/20 p-3">
          <div className="mb-1 text-xs font-medium text-muted-foreground">
            Created (sample)
          </div>
          <div className="font-mono text-xs">
            {data.sample_created.join(", ")}
          </div>
        </div>
      )}
    </>
  );
}

function Stat({
  label,
  value,
  tone = "muted",
}: {
  label: string;
  value: string | number;
  tone?: "muted" | "good" | "warn" | "bad";
}) {
  const toneCls = {
    muted: "text-foreground",
    good: "text-emerald-700 dark:text-emerald-300",
    warn: "text-amber-700 dark:text-amber-300",
    bad: "text-rose-700 dark:text-rose-300",
  }[tone];
  return (
    <div className="rounded border bg-muted/30 p-2">
      <div className="text-[11px] uppercase tracking-wide text-muted-foreground">
        {label}
      </div>
      <div className={cn("text-base font-semibold", toneCls)}>{value}</div>
    </div>
  );
}
