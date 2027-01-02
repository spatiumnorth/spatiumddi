import { useEffect, useRef, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Info,
  ChevronsLeft,
  ChevronsRight,
  ChevronDown,
  ChevronRight,
  Settings,
  Sparkles,
  ToggleLeft,
  Wrench,
  X,
} from "lucide-react";
import { cn } from "@/lib/utils";
import { safeExternalHref } from "@/lib/safeUrl";
import { changeRequestsApi, versionApi } from "@/lib/api";
import { useTenantUser } from "@/hooks/useTenantUser";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { usePermissions } from "@/hooks/usePermissions";
import { pollUnlessRefused } from "@/lib/refusal";
import { useSessionState } from "@/lib/useSessionState";
import { safeLocalStorage } from "@/lib/safeStorage";
import { BrandLogo } from "@/components/BrandLogo";
import { captureSuccessors, returnFocus } from "@/components/ui/focus-return";
import { hasOpenModal } from "@/components/ui/use-draggable-modal";
import { GithubMark } from "@/components/ui/github-mark";
import { UpdateCheckError } from "@/components/UpdateCheckError";
import {
  usePublicSettings,
  DEFAULT_APP_TITLE,
} from "@/hooks/usePublicSettings";
import {
  adminConfigurationNav,
  adminIdentityNav,
  adminInsightsNav,
  adminNotificationsNav,
  adminReferenceNav,
  baseMainNav,
  dnsSectionNav,
  coreIpamNav,
  filterNav,
  integrationsNav,
  networkInfrastructureNav,
  networkLogicalNav,
  operationsNav,
  reportsNav,
  toolsNav,
} from "@/lib/navigation";

// The nav tree itself lives in ``lib/navigation.ts`` so the Cmd/Ctrl+K
// command palette can render the same destinations without a second,
// drifting copy of the list (issue #879). Adding a page means adding it
// there; both surfaces pick it up.

function NavSection({
  label,
  storageKey,
  collapsed,
  children,
  showDivider = false,
}: {
  label: string;
  storageKey: string;
  collapsed: boolean;
  children: React.ReactNode;
  showDivider?: boolean;
}) {
  const [open, setOpen] = useSessionState<boolean>(storageKey, true);

  if (collapsed) {
    return (
      <>
        {showDivider && <div className="my-2 border-t border-sidebar-border" />}
        <div className="space-y-1">{children}</div>
      </>
    );
  }

  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="group flex w-full items-center gap-1 px-2 py-1 text-xs font-semibold uppercase tracking-wider text-sidebar-muted-foreground/70 hover:text-sidebar-foreground"
        aria-expanded={open}
      >
        {open ? (
          <ChevronDown className="h-3 w-3 flex-shrink-0" />
        ) : (
          <ChevronRight className="h-3 w-3 flex-shrink-0" />
        )}
        <span>{label}</span>
      </button>
      {open && <div className="space-y-1">{children}</div>}
    </div>
  );
}

// Small non-collapsible label that breaks a long NavSection (like
// Administration → Platform) into themed sub-groups. Lighter weight
// than NavSection — no chevron, no collapse, no own storageKey.
function SubNavLabel({
  label,
  collapsed,
}: {
  label: string;
  collapsed: boolean;
}) {
  if (collapsed) {
    return <div className="my-1 border-t border-sidebar-border/60" />;
  }
  return (
    <div className="px-3 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-sidebar-muted-foreground/50">
      {label}
    </div>
  );
}

/** A footer utility (About, GitHub, Collapse): icon only, with the label as
 *  both tooltip and accessible name (#2895). */
const FOOTER_ICON_CLS =
  "inline-flex shrink-0 items-center justify-center rounded-md p-2 text-sidebar-foreground/70 transition-colors hover:bg-sidebar-accent hover:text-sidebar-accent-foreground";

function NavItem({
  label,
  icon: Icon,
  to,
  disabled,
  collapsed,
  onNavigate,
  end,
  badge,
}: {
  label: string;
  icon: React.ElementType;
  to: string;
  disabled?: boolean;
  collapsed: boolean;
  onNavigate?: () => void;
  end?: boolean;
  /** Optional count pill rendered after the label (e.g. the pending
   *  approval-queue size). Only shown expanded when ``badge > 0``. */
  badge?: number;
}) {
  return (
    <NavLink
      to={to}
      end={end}
      aria-disabled={disabled}
      tabIndex={disabled ? -1 : undefined}
      title={collapsed ? label : undefined}
      onClick={onNavigate}
      className={({ isActive }) =>
        cn(
          "flex items-center rounded-md px-3 py-2 text-sm font-medium transition-colors",
          collapsed ? "justify-center gap-0" : "gap-3",
          isActive
            ? "bg-sidebar-primary text-sidebar-primary-foreground"
            : "text-sidebar-foreground/70 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
          disabled && "pointer-events-none opacity-40",
        )
      }
    >
      <Icon className="h-4 w-4 flex-shrink-0" />
      {!collapsed && <span className="flex-1">{label}</span>}
      {!collapsed && badge != null && badge > 0 && (
        <span className="rounded-full bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-600 dark:text-amber-400">
          {badge}
        </span>
      )}
    </NavLink>
  );
}

/** External-link variant of :func:`NavItem`. Renders a plain ``<a>``
 *  rather than a ``NavLink`` so links to non-SPA URLs (FastAPI's
 *  ``/api/redoc`` etc.) leave the React Router tree cleanly. The
 *  visual style mirrors ``NavItem``'s inactive state — there's no
 *  "active" highlighting because we never navigate to it.
 */
function NavExternalItem({
  label,
  icon: Icon,
  href,
  collapsed,
  title,
}: {
  label: string;
  icon: React.ElementType;
  href: string;
  collapsed: boolean;
  /** Override for the hover tooltip — defaults to the label. Used
   *  when the collapsed-rail tooltip should differ from the visible
   *  label (or when an external link wants to advertise it opens
   *  in a new tab). */
  title?: string;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      title={title ?? (collapsed ? label : `${label} (opens in new tab)`)}
      className={cn(
        "flex items-center rounded-md px-3 py-2 text-sm font-medium transition-colors",
        collapsed ? "justify-center gap-0" : "gap-3",
        "text-sidebar-foreground/70 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
      )}
    >
      <Icon className="h-4 w-4 flex-shrink-0" />
      {!collapsed && label}
    </a>
  );
}

export function Sidebar({
  mobileOpen = false,
  onMobileClose,
}: {
  mobileOpen?: boolean;
  onMobileClose?: () => void;
} = {}) {
  const [collapsed, setCollapsed] = useState(
    () => safeLocalStorage.getItem("sidebar-collapsed") === "true",
  );
  const location = useLocation();

  // Operator-configured product name (#888) — the wordmark used to be a
  // hard-coded literal here, which is why setting a title changed nothing.
  const { settings } = usePublicSettings();
  const appTitle = settings.app_title.trim() || DEFAULT_APP_TITLE;

  // Close the mobile drawer whenever the user navigates.
  useEffect(() => {
    if (mobileOpen) onMobileClose?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname]);

  function toggle() {
    setCollapsed((v) => {
      const next = !v;
      safeLocalStorage.setItem("sidebar-collapsed", String(next));
      return next;
    });
  }

  // Below md the open sidebar is a drawer over a backdrop, so it behaves as
  // a modal dialog (#3911): focus moves in and stays in, Esc closes it, and
  // closing gives focus back to what opened it (Open navigation). From md up
  // `mobileOpen` has no visual effect and none of this applies.
  const asideRef = useRef<HTMLElement | null>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const drawerOpen =
    mobileOpen &&
    (typeof window.matchMedia !== "function" ||
      !window.matchMedia("(min-width: 768px)").matches);
  useEffect(() => {
    const node = asideRef.current;
    if (!drawerOpen || !node) return;
    const active = document.activeElement as HTMLElement | null;
    if (!node.contains(active)) openerRef.current = active;
    node
      .querySelector<HTMLElement>('button[aria-label="Close navigation"]')
      ?.focus();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing) return;
      if (e.key === "Escape") {
        // A dialog over the drawer owns this Esc.
        if (hasOpenModal()) return;
        e.preventDefault();
        onMobileClose?.();
        return;
      }
      if (e.key !== "Tab") return;
      const items = Array.from(
        node.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
        ),
      );
      if (items.length === 0) return;
      const first = items[0];
      const last = items[items.length - 1];
      const cur = document.activeElement;
      const outside = !cur || !node.contains(cur);
      if (e.shiftKey ? cur === first || outside : cur === last || outside) {
        e.preventDefault();
        (e.shiftKey ? last : first).focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      const opener = openerRef.current;
      returnFocus([opener], captureSuccessors(opener));
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [drawerOpen]);

  // In the mobile drawer, ignore the "collapsed" state — always show labels.
  const effectiveCollapsed = mobileOpen ? false : collapsed;

  // Pull the running version from the backend so the sidebar always
  // reflects the deployed image, not the value baked in at build time.
  // The build carries no stamp of its own: the script is served before
  // sign-in (#6561), so nothing is shown until the API answers. Refresh
  // hourly; release checks are daily so there's nothing to gain from
  // polling faster.
  const { data: versionInfo } = useQuery({
    queryKey: ["version"],
    queryFn: versionApi.get,
    staleTime: 60 * 60 * 1000,
    refetchInterval: 60 * 60 * 1000,
  });
  const displayVersion = versionInfo?.version;
  const updateAvailable = versionInfo?.update_available ?? false;
  const latestVersion = versionInfo?.latest_version ?? null;
  // From the GitHub API: linked only when http(s) (#1361).
  const latestReleaseUrl = safeExternalHref(versionInfo?.latest_release_url);

  // Feature-module toggles — disabled modules drop their nav items
  // entirely (drive both the togglable feature surfaces and the
  // integration visibility flags formerly read from PlatformSettings).
  // Loading / error state defaults to "everything visible" so the
  // sidebar never blinks empty on a slow network.
  const { enabled: moduleEnabled } = useFeatureModules();
  // #4263 — a tenant user is confined to their tenant's IP spaces; every page
  // outside IPAM reads data the API refuses them, so their navigation is IPAM only.
  const tenantUser = useTenantUser();
  // Shared with the command palette (``lib/navigation.ts``) so a
  // module-gated page is hidden identically in both places.
  const { can: canDo } = usePermissions();
  const filterByModule = <
    T extends {
      module?: string;
      anyModule?: string[];
      anyPermission?: [string, string][];
      allPermissions?: [string, string][];
      tenant?: boolean;
    },
  >(
    items: T[],
  ): T[] => filterNav(items, moduleEnabled, canDo, tenantUser);

  // Pending approval-queue count → the Change Requests nav badge. Only
  // polls when the (default-off) governance.approvals module is on, so a
  // disabled module fires zero requests.
  const approvalsOn = moduleEnabled("governance.approvals");
  // The count is the queue awaiting an approver's decision, so only an
  // approver asks for it. Anyone else is refused (or, with no `approve`, would
  // see only their own rows counted as "waiting"), and every refusal is an
  // audited `denied` row each 30 s (#1864).
  const canApproveRequests = usePermissions().can("approve", "change_request");
  const pendingChangeCount = useQuery({
    queryKey: ["change-requests", "pending-count"],
    queryFn: changeRequestsApi.countPending,
    enabled: approvalsOn && canApproveRequests && !tenantUser,
    refetchInterval: pollUnlessRefused(30000),
  }).data;

  // Integrations live in their own sidebar section, rendered between
  // the main nav and the admin nav, but only when at least one
  // integration is enabled. Each integration's visibility is gated
  // by its feature_module id (Settings → Features → Integrations),
  // the same switch its reconciler gates on (#2196).
  // Sorted alphabetically by label so the order is stable regardless
  // of the order we added integrations here — adding a new one later
  // shouldn't re-shuffle the sidebar for operators already using it.
  const visibleIntegrations = filterByModule(integrationsNav);
  // #696 — baseMainNav now carries a module-gated entry (Requests), so it
  // has to go through the same filter every other nav group uses. Without
  // this the item renders on every install even though governance.requests
  // is default-off, and clicking it lands on a page whose API 404s.
  const mainNav = filterByModule(baseMainNav);

  return (
    <>
      {/* Backdrop — click outside to close (mobile only) */}
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/50 md:hidden"
          onClick={onMobileClose}
          aria-hidden
        />
      )}
      <aside
        ref={asideRef}
        id="app-sidebar"
        {...(drawerOpen
          ? { role: "dialog", "aria-modal": true, "aria-label": "Navigation" }
          : {})}
        className={cn(
          "flex flex-col border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-all duration-200",
          // Desktop: inline, fixed width, always visible (md+).
          "md:flex-shrink-0",
          collapsed ? "md:w-14" : "md:w-56",
          // Mobile: hidden by default, fixed-positioned drawer when open.
          mobileOpen
            ? "fixed inset-y-0 left-0 z-50 w-64 md:static md:z-auto"
            : "hidden md:flex",
        )}
      >
        {/* Logo + mobile close button */}
        <div
          className={cn(
            "flex h-14 items-center border-b border-sidebar-border",
            effectiveCollapsed ? "justify-center px-0" : "gap-2 px-4",
          )}
        >
          <BrandLogo className="h-7 w-7 flex-shrink-0" />
          {!effectiveCollapsed && (
            <span className="truncate font-semibold tracking-tight">
              {appTitle}
            </span>
          )}
          {mobileOpen && (
            <button
              type="button"
              onClick={onMobileClose}
              aria-label="Close navigation"
              className="ml-auto rounded-md p-1 text-sidebar-foreground/70 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground md:hidden"
            >
              <X className="h-4 w-4" />
            </button>
          )}
        </div>

        {/* Nav */}
        <nav className="flex-1 overflow-y-auto p-2 space-y-4">
          {tenantUser ? (
            (() => {
              // A tenant user whose roles can read none of the IPAM pages
              // (a DNS-only editor) gets no IPAM heading at all, the way the
              // Network / Tools / Reports sections hide when empty (#4263).
              const tenantIpam = [
                ...filterByModule(baseMainNav),
                ...filterByModule(coreIpamNav),
              ];
              if (tenantIpam.length === 0) return null;
              return (
                <NavSection
                  label="IPAM"
                  storageKey="sidebar-section-core-open"
                  collapsed={effectiveCollapsed}
                >
                  {tenantIpam.map((item) => (
                    <NavItem
                      key={item.to}
                      {...item}
                      collapsed={effectiveCollapsed}
                      onNavigate={mobileOpen ? onMobileClose : undefined}
                    />
                  ))}
                </NavSection>
              );
            })()
          ) : (
            <>
              <NavSection
                label="Core"
                storageKey="sidebar-section-core-open"
                collapsed={effectiveCollapsed}
              >
                {mainNav.map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
                {/* #1068 — both sub-groups go through the module filter and
                 *  their heading is suppressed when nothing survives it. The
                 *  DNS group carried module tags that nothing applied, so with
                 *  core.dns off you got a "DNS" heading over a lone Domains
                 *  row: not a missing feature, just a stray label that reads
                 *  like the menu has been reshuffled. */}
                {(() => {
                  const ipamItems = filterByModule(coreIpamNav);
                  const dnsItems = filterByModule(dnsSectionNav);
                  return (
                    <>
                      {ipamItems.length > 0 && (
                        <SubNavLabel
                          label="IPAM"
                          collapsed={effectiveCollapsed}
                        />
                      )}
                      {ipamItems.map((item) => (
                        <NavItem
                          key={item.to}
                          {...item}
                          collapsed={effectiveCollapsed}
                          onNavigate={mobileOpen ? onMobileClose : undefined}
                        />
                      ))}
                      {dnsItems.length > 0 && (
                        <SubNavLabel
                          label="DNS"
                          collapsed={effectiveCollapsed}
                        />
                      )}
                      {dnsItems.map((item) => (
                        <NavItem
                          key={item.to}
                          {...item}
                          collapsed={effectiveCollapsed}
                          onNavigate={mobileOpen ? onMobileClose : undefined}
                        />
                      ))}
                    </>
                  );
                })()}
              </NavSection>

              <NavSection
                label="Operations"
                storageKey="sidebar-section-operations-open"
                collapsed={effectiveCollapsed}
                showDivider
              >
                {operationsNav.map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
              </NavSection>

              {(() => {
                const visibleLogical = filterByModule(networkLogicalNav);
                const visibleInfra = filterByModule(networkInfrastructureNav);
                // Hide the whole Network section if everything inside is
                // disabled — otherwise we'd render an empty header.
                if (visibleLogical.length + visibleInfra.length === 0)
                  return null;
                return (
                  <NavSection
                    label="Network"
                    storageKey="sidebar-section-network-open"
                    collapsed={effectiveCollapsed}
                    showDivider
                  >
                    {visibleLogical.length > 0 && (
                      <>
                        <SubNavLabel
                          label="Logical"
                          collapsed={effectiveCollapsed}
                        />
                        {visibleLogical.map((item) => (
                          <NavItem
                            key={item.to}
                            {...item}
                            collapsed={effectiveCollapsed}
                            onNavigate={mobileOpen ? onMobileClose : undefined}
                          />
                        ))}
                      </>
                    )}
                    {visibleInfra.length > 0 && (
                      <>
                        <SubNavLabel
                          label="Infrastructure"
                          collapsed={effectiveCollapsed}
                        />
                        {visibleInfra.map((item) => (
                          <NavItem
                            key={item.to}
                            {...item}
                            collapsed={effectiveCollapsed}
                            onNavigate={mobileOpen ? onMobileClose : undefined}
                          />
                        ))}
                      </>
                    )}
                  </NavSection>
                );
              })()}

              {(() => {
                const visibleTools = filterByModule(toolsNav);
                if (visibleTools.length === 0) return null;
                return (
                  <NavSection
                    label="Tools"
                    storageKey="sidebar-section-tools-open"
                    collapsed={effectiveCollapsed}
                    showDivider
                  >
                    {visibleTools.map((item) => (
                      <NavItem
                        key={item.to}
                        {...item}
                        collapsed={effectiveCollapsed}
                        onNavigate={mobileOpen ? onMobileClose : undefined}
                      />
                    ))}
                  </NavSection>
                );
              })()}

              {(() => {
                const visibleReports = filterByModule(reportsNav);
                if (visibleReports.length === 0) return null;
                return (
                  <NavSection
                    label="Reports"
                    storageKey="sidebar-section-reports-open"
                    collapsed={effectiveCollapsed}
                    showDivider
                  >
                    {visibleReports.map((item) => (
                      <NavItem
                        key={item.to}
                        {...item}
                        collapsed={effectiveCollapsed}
                        onNavigate={mobileOpen ? onMobileClose : undefined}
                      />
                    ))}
                  </NavSection>
                );
              })()}

              {visibleIntegrations.length > 0 && (
                <NavSection
                  label="Integrations"
                  storageKey="sidebar-section-integrations-open"
                  collapsed={effectiveCollapsed}
                  showDivider
                >
                  {visibleIntegrations.map((item) => (
                    <NavItem
                      key={item.to}
                      {...item}
                      collapsed={effectiveCollapsed}
                      onNavigate={mobileOpen ? onMobileClose : undefined}
                    />
                  ))}
                </NavSection>
              )}

              <NavSection
                label="Administration"
                storageKey="sidebar-section-admin-open"
                collapsed={effectiveCollapsed}
                showDivider
              >
                <SubNavLabel label="Identity" collapsed={effectiveCollapsed} />
                {filterByModule(adminIdentityNav).map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
                <SubNavLabel
                  label="Configuration"
                  collapsed={effectiveCollapsed}
                />
                {filterByModule(adminConfigurationNav).map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
                <SubNavLabel
                  label="Notifications"
                  collapsed={effectiveCollapsed}
                />
                {filterByModule(adminNotificationsNav).map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    badge={
                      item.to === "/admin/change-requests"
                        ? pendingChangeCount
                        : undefined
                    }
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
                <SubNavLabel
                  label="Insights & Audit"
                  collapsed={effectiveCollapsed}
                />
                {filterByModule(adminInsightsNav).map((item) => (
                  <NavItem
                    key={item.to}
                    {...item}
                    collapsed={effectiveCollapsed}
                    onNavigate={mobileOpen ? onMobileClose : undefined}
                  />
                ))}
                <SubNavLabel label="Reference" collapsed={effectiveCollapsed} />
                {adminReferenceNav.map((item) => (
                  <NavExternalItem
                    key={item.href}
                    {...item}
                    collapsed={effectiveCollapsed}
                  />
                ))}
                <div className="my-1 border-t border-sidebar-border/60" />
              </NavSection>
            </>
          )}
        </nav>

        {/* Footer (#2895 — compacted). The three destinations an operator
            reads by name stay as text rows; the utilities (About, GitHub,
            Collapse) share ONE row with the version, as icon buttons with a
            tooltip and an aria-label. Collapsed, everything is an icon in a
            column, as before. The palette still lists every page from
            ``footerNav`` in lib/navigation.ts, About included. */}
        <div
          className={cn(
            "border-t border-sidebar-border p-2 space-y-1",
            effectiveCollapsed && "flex flex-col items-center",
          )}
        >
          {/*
            Appliance management — always visible. When the API host
            itself runs the SpatiumDDI OS appliance ISO, /appliance
            shows the full tab set (TLS, releases, OS versions,
            containers, host logs, network, maintenance). On
            docker/k8s control planes, the page is still useful for
            the Releases catalog + the OS Versions table (which lets
            operators drive slot upgrades on *remote* appliance
            agents that registered against this control plane); the
            self-only tabs are hidden inside the page. Hiding the
            entry entirely was overly aggressive — the hybrid topology
            (docker/k8s control plane + appliance agents) is a real
            deployment shape.
          */}
          {!tenantUser && (
            <>
              <NavItem
                label="Appliance"
                icon={Wrench}
                to="/appliance"
                collapsed={effectiveCollapsed}
                onNavigate={mobileOpen ? onMobileClose : undefined}
              />

              <NavItem
                label="Features & Integrations"
                icon={ToggleLeft}
                to="/admin/features"
                collapsed={effectiveCollapsed}
                onNavigate={mobileOpen ? onMobileClose : undefined}
              />
            </>
          )}

          <NavItem
            label="Settings"
            icon={Settings}
            to="/settings"
            collapsed={effectiveCollapsed}
            onNavigate={mobileOpen ? onMobileClose : undefined}
          />

          <div
            data-testid="sidebar-utility-row"
            className={cn(
              "flex",
              effectiveCollapsed
                ? "flex-col items-center gap-1"
                : "items-center gap-1 pl-3",
              // With an update on offer the version takes a line of its own
              // and the icons go under it: beside the badge and three icons
              // it was cut to "v." (#7597).
              !effectiveCollapsed &&
                updateAvailable &&
                latestReleaseUrl &&
                "flex-wrap justify-end",
            )}
          >
            {!effectiveCollapsed && (
              <div
                className={cn(
                  "flex min-w-0 flex-1 items-center gap-2",
                  updateAvailable && latestReleaseUrl && "basis-full flex-wrap",
                )}
                // A long build name still ends in "…"; all of it is here.
                title={displayVersion ? `v${displayVersion}` : undefined}
              >
                <span className="truncate text-xs font-mono text-sidebar-muted-foreground/80">
                  {displayVersion && `v${displayVersion}`}
                </span>
                {updateAvailable && latestReleaseUrl && (
                  <a
                    href={latestReleaseUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    title={`Update available: ${latestVersion ?? "newer release"}`}
                    className="inline-flex shrink-0 items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-medium text-emerald-700 hover:bg-emerald-500/25 dark:text-emerald-400"
                  >
                    <Sparkles className="h-3 w-3" />
                    update
                  </a>
                )}
                {versionInfo && <UpdateCheckError compact info={versionInfo} />}
              </div>
            )}
            {effectiveCollapsed && updateAvailable && latestReleaseUrl && (
              <a
                href={latestReleaseUrl}
                target="_blank"
                rel="noopener noreferrer"
                title={`Update available: ${latestVersion ?? "newer release"}`}
                aria-label={`Update available: ${latestVersion ?? "newer release"}`}
                className={FOOTER_ICON_CLS}
              >
                <Sparkles className="h-4 w-4 text-emerald-600 dark:text-emerald-400" />
              </a>
            )}

            {/* #2895 — About: version, licence, NOTICE, third-party lists. */}
            <NavLink
              to="/about"
              title="About"
              aria-label="About"
              onClick={mobileOpen ? onMobileClose : undefined}
              className={({ isActive }) =>
                cn(
                  FOOTER_ICON_CLS,
                  isActive &&
                    "bg-sidebar-primary text-sidebar-primary-foreground hover:bg-sidebar-primary hover:text-sidebar-primary-foreground",
                )
              }
            >
              <Info className="h-4 w-4" aria-hidden />
            </NavLink>

            <a
              href="https://github.com/spatiumnorth/spatiumddi"
              target="_blank"
              rel="noopener noreferrer"
              title="GitHub"
              aria-label="GitHub (opens in a new tab)"
              className={FOOTER_ICON_CLS}
            >
              <GithubMark className="h-4 w-4" aria-hidden />
            </a>

            {/* Collapse toggle — desktop only; the mobile drawer has none. */}
            <button
              type="button"
              onClick={toggle}
              title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
              aria-expanded={!collapsed}
              className={cn(FOOTER_ICON_CLS, "hidden md:inline-flex")}
            >
              {collapsed ? (
                <ChevronsRight className="h-4 w-4" aria-hidden />
              ) : (
                <ChevronsLeft className="h-4 w-4" aria-hidden />
              )}
            </button>
          </div>
        </div>
      </aside>
    </>
  );
}
