import { useEffect } from "react";

import { ResizablePane, useFoldingPane } from "@/components/ui/resizable-pane";
import { cn } from "@/lib/utils";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { useSessionState } from "@/lib/useSessionState";
import { CutoverPage } from "./CutoverPage";
import { DDIMirrorPage } from "./DDIMirrorPage";
import { DHCPImportPage } from "./DHCPImportPage";
import { DNSImportPage } from "./DNSImportPage";
import { NetBoxImportPage } from "./NetBoxImportPage";

/**
 * Configuration → Import hub.
 *
 * Consolidates the three one-shot importers (DHCP #129 / DNS #128 / NetBox
 * #36) plus the guided Windows cutover (#756) under a single Configuration
 * nav entry with a left sub-nav, mirroring the Appliance → Fleet left-sidebar
 * pattern. Each section keeps its own page component (and its own source
 * sub-tabs); this shell just picks which family is active and gates each
 * section on its feature module.
 *
 * Mounted at /admin/import plus the legacy per-importer routes
 * (/admin/{dhcp,dns,netbox}-import, /admin/cutover) so existing deep-links —
 * notably the DNS page's "Sync from provider"
 * navigate("/admin/dns-import", {state}) — keep working: the legacy route
 * renders this shell with the matching initialTab, and the embedded page still
 * reads its router state.
 */
export type ImportTab = "dhcp" | "dns" | "netbox" | "cutover" | "ddi_mirror";

const SECTIONS: {
  key: ImportTab;
  label: string;
  summary: string;
  module: string;
}[] = [
  {
    key: "dhcp",
    label: "DHCP",
    summary: "Kea / ISC dhcpd / Windows DHCP config",
    module: "dhcp.import",
  },
  {
    key: "dns",
    label: "DNS",
    summary: "BIND9 zonefiles / Windows DNS / cloud providers",
    module: "dns.import",
  },
  {
    key: "netbox",
    label: "NetBox",
    summary: "One-shot IPAM migration from a NetBox install",
    module: "ipam.import.netbox",
  },
  {
    key: "cutover",
    label: "Windows cutover",
    summary: "Guided migration off Windows DNS / DHCP",
    module: "migration.cutover",
  },
  {
    key: "ddi_mirror",
    label: "DDI mirror",
    summary: "Read-only live mirror of an Infoblox estate (#4729)",
    module: "migration.ddi_mirror",
  },
];

export function ImportPage({ initialTab }: { initialTab?: ImportTab }) {
  const { enabled: moduleEnabled, ready } = useFeatureModules();
  const [tab, setTab] = useSessionState<ImportTab>(
    "admin.import.tab",
    initialTab ?? "dhcp",
  );

  // A legacy per-importer route (/admin/dns-import, …) wins over the
  // session-stored last tab on mount so deep-links land on the right family.
  useEffect(() => {
    if (initialTab) setTab(initialTab);
  }, [initialTab, setTab]);

  // Only show families whose feature module is enabled; fall back to the
  // first visible family if the stored/initial tab's module is off.
  // ``enabled`` answers true until the module set has loaded, which would
  // mount the default DHCP importer on a hard reload and fire its /dhcp
  // reads once before the real state is known (#2130). Nothing is mounted
  // until ``ready``.
  const visible = ready ? SECTIONS.filter((s) => moduleEnabled(s.module)) : [];
  const active = visible.find((s) => s.key === tab) ?? visible[0];
  // #6731: below md the importer list folds away behind a button above the
  // importer, and a pick moves focus to it.
  const fold = useFoldingPane(active?.label ?? null);

  return (
    <div className="flex h-full overflow-hidden max-md:flex-col">
      {/* ── Left sub-nav (mirrors Appliance → Fleet) ── */}
      <ResizablePane
        fold={fold}
        foldName="Importer"
        header={
          <div className="border-b px-4 py-3">
            <h1 className="text-sm font-semibold">Import</h1>
            <p className="text-xs text-muted-foreground">
              One-shot config &amp; inventory importers.
            </p>
          </div>
        }
        storageKey="import"
        defaultWidth={224}
        label="Resize importer list"
        as="aside"
        className="overflow-y-auto border-r bg-card"
      >
        <nav className="p-2">
          {visible.map((s) => (
            <button
              key={s.key}
              type="button"
              aria-current={active?.key === s.key ? "page" : undefined}
              onClick={() => {
                setTab(s.key);
                fold.pick();
              }}
              className={cn(
                "block w-full rounded-md px-3 py-2 text-left text-sm hover:bg-accent",
                active?.key === s.key && "bg-accent font-medium",
              )}
            >
              <span>{s.label}</span>
              <span className="mt-0.5 block text-[11px] text-muted-foreground">
                {s.summary}
              </span>
            </button>
          ))}
          {ready && visible.length === 0 && (
            <p className="px-3 py-2 text-xs text-muted-foreground">
              No importers are enabled. Turn them on under Features &
              Integrations.
            </p>
          )}
        </nav>
      </ResizablePane>

      {/* ── Main pane: the selected importer (self-scrolls) ── */}
      <div
        {...fold.detailProps}
        className={cn(
          "flex min-w-0 flex-1 flex-col overflow-hidden",
          fold.detailClassName,
        )}
      >
        {active?.key === "dhcp" ? (
          <DHCPImportPage />
        ) : active?.key === "dns" ? (
          <DNSImportPage />
        ) : active?.key === "netbox" ? (
          <NetBoxImportPage />
        ) : active?.key === "cutover" ? (
          <CutoverPage />
        ) : active?.key === "ddi_mirror" ? (
          <DDIMirrorPage />
        ) : null}
      </div>
    </div>
  );
}
