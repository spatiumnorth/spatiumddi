import { useMutation, useQuery } from "@tanstack/react-query";
import { BookOpen, Download } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router-dom";

import { HeaderButton } from "@/components/ui/header-button";
import { useModuleOn } from "@/hooks/useModuleOn";
import { usePermissions } from "@/hooks/usePermissions";
import { totalsSentence } from "@/lib/handbook";
import {
  customersApi,
  formatApiError,
  handbookApi,
  sitesApi,
  type HandbookChapter,
  type HandbookFormat,
  type HandbookOptions,
} from "@/lib/api";
import { safeLocalStorage } from "@/lib/safeStorage";
import { cn } from "@/lib/utils";

type Scope = HandbookOptions["scope"];
type Detail = HandbookOptions["detail"];
type PageSize = "letter" | "a4";

// The paper in the printer is the same next time, so the choice is kept.
const PAGE_SIZE_KEY = "spatium.handbook.page-size";

const INPUT_CLS =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-50";
const CARD_CLS = "rounded-lg border bg-card p-4";
const CARD_TITLE_CLS =
  "text-xs font-semibold uppercase tracking-wide text-muted-foreground";

function badge(chapter: HandbookChapter): { text: string; cls: string } {
  const muted = "bg-muted text-muted-foreground";
  switch (chapter.state) {
    case "module_off":
      return { text: "feature off", cls: muted };
    case "no_permission":
      return { text: "no permission", cls: muted };
    case "empty":
      return { text: "nothing recorded", cls: muted };
    default:
      return {
        text: chapter.count_label || "ready",
        cls: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
      };
  }
}

function available(chapter: HandbookChapter): boolean {
  return chapter.state === "included" || chapter.state === "empty";
}

export function HandbookPage() {
  const [scope, setScope] = useState<Scope>("all");
  const [siteId, setSiteId] = useState("");
  const [customerId, setCustomerId] = useState("");
  const [childSites, setChildSites] = useState(true);
  const [excluded, setExcluded] = useState<ReadonlySet<string>>(new Set());
  const [format, setFormat] = useState<HandbookFormat>("pdf");
  const [detail, setDetail] = useState<Detail>("auto");
  const [pageSize, setPageSize] = useState<PageSize>(() =>
    safeLocalStorage.getItem(PAGE_SIZE_KEY) === "a4" ? "a4" : "letter",
  );
  const [customerNotes, setCustomerNotes] = useState(false);
  const [costs, setCosts] = useState(false);

  const { can } = usePermissions();
  const sitesOn = useModuleOn("network.site") && can("read", "site");
  const customersOn =
    useModuleOn("network.customer") && can("read", "customer");
  const sites = useQuery({
    queryKey: ["sites-picker"],
    queryFn: () => sitesApi.list({ limit: 500 }),
    enabled: sitesOn,
  });
  const customers = useQuery({
    queryKey: ["customers-picker"],
    queryFn: () => customersApi.list({ limit: 500 }),
    enabled: customersOn,
  });

  const options: HandbookOptions = {
    scope,
    site_id: scope === "site" ? siteId : undefined,
    customer_id: scope === "customer" ? customerId : undefined,
    include_child_sites: childSites,
    detail,
    include_customer_notes: customerNotes,
    include_costs: costs,
  };
  const scopeChosen =
    scope === "all" || !!(scope === "site" ? siteId : customerId);

  const outline = useQuery({
    queryKey: ["handbook-outline", options],
    queryFn: () => handbookApi.outline(options),
    enabled: scopeChosen,
  });
  // An outline for the scope before this one must not be read as this one's.
  const data = scopeChosen ? outline.data : undefined;
  const chapters = data?.chapters ?? [];
  const selected = chapters.filter((c) => available(c) && !excluded.has(c.key));
  const pages = 1 + selected.reduce((sum, c) => sum + c.pages, 0);
  const left = chapters.filter((c) => !available(c));
  const partial = selected.filter((c) => c.omitted.length > 0);

  const generate = useMutation({
    mutationFn: () =>
      handbookApi.download(format, {
        ...options,
        chapters: selected.map((c) => c.key),
        page_size: pageSize,
      }),
  });

  function toggle(key: string) {
    setExcluded((current) => {
      const next = new Set(current);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  }

  return (
    <div className="h-full overflow-auto p-6">
      <div className="mx-auto max-w-[1100px] space-y-5">
        <div>
          <p className="text-xs text-muted-foreground">
            <Link to="/reports" className="hover:underline">
              Reports
            </Link>{" "}
            / Network handbook
          </p>
          <h1 className="mt-1 flex items-center gap-2 text-2xl font-bold tracking-tight">
            <BookOpen className="h-5 w-5 text-muted-foreground" />
            Network handbook
          </h1>
          <p className="mt-1 text-xs text-muted-foreground">
            A readable description of this network, made from live data.
          </p>
        </div>

        <div className="grid grid-cols-1 gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
          <div className="space-y-4">
            <fieldset className={CARD_CLS}>
              <legend className="sr-only">What to cover</legend>
              <h2 className={CARD_TITLE_CLS}>What to cover</h2>
              <div className="mt-3 flex flex-wrap gap-x-6 gap-y-2 text-sm">
                {(
                  [
                    ["all", "Whole install", true],
                    ["site", "One site", sitesOn],
                    ["customer", "One customer", customersOn],
                  ] as const
                ).map(([value, label, usable]) => (
                  <label
                    key={value}
                    className={cn(
                      "flex items-center gap-2",
                      !usable && "text-muted-foreground",
                    )}
                  >
                    <input
                      type="radio"
                      name="handbook-scope"
                      checked={scope === value}
                      disabled={!usable}
                      onChange={() => setScope(value)}
                    />
                    {label}
                  </label>
                ))}
              </div>
              {scope === "site" && (
                <div className="mt-3 space-y-2">
                  <select
                    aria-label="Site"
                    className={INPUT_CLS}
                    value={siteId}
                    onChange={(e) => setSiteId(e.target.value)}
                  >
                    <option value="">Choose a site…</option>
                    {sites.data?.items.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.code ? `${s.code}: ${s.name}` : s.name}
                      </option>
                    ))}
                  </select>
                  <label className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={childSites}
                      onChange={(e) => setChildSites(e.target.checked)}
                    />
                    Include child sites
                  </label>
                </div>
              )}
              {scope === "customer" && (
                <select
                  aria-label="Customer"
                  className={cn(INPUT_CLS, "mt-3")}
                  value={customerId}
                  onChange={(e) => setCustomerId(e.target.value)}
                >
                  <option value="">Choose a customer…</option>
                  {customers.data?.items.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.name}
                    </option>
                  ))}
                </select>
              )}
            </fieldset>

            <div className={CARD_CLS}>
              <div className="flex items-center justify-between gap-2">
                <h2 className={CARD_TITLE_CLS}>Chapters</h2>
                <div className="flex gap-2">
                  <HeaderButton onClick={() => setExcluded(new Set())}>
                    Select all
                  </HeaderButton>
                  <HeaderButton
                    onClick={() =>
                      setExcluded(new Set(chapters.map((c) => c.key)))
                    }
                  >
                    Select none
                  </HeaderButton>
                </div>
              </div>
              {!scopeChosen && (
                <p className="mt-3 text-sm text-muted-foreground">
                  Choose a {scope} to see its chapters.
                </p>
              )}
              {scopeChosen && outline.isLoading && (
                <p className="mt-3 text-sm text-muted-foreground">Loading…</p>
              )}
              {scopeChosen && outline.isError && (
                <p role="alert" className="mt-3 text-sm text-destructive">
                  {formatApiError(outline.error, "Failed to read the outline.")}
                </p>
              )}
              <ul className="mt-3 divide-y">
                {chapters.map((c) => {
                  const tag = badge(c);
                  return (
                    <li key={c.key} className="py-2">
                      <label
                        className={cn(
                          "flex items-center gap-3 text-sm",
                          !available(c) && "text-muted-foreground",
                        )}
                      >
                        <input
                          type="checkbox"
                          checked={available(c) && !excluded.has(c.key)}
                          disabled={!available(c)}
                          onChange={() => toggle(c.key)}
                        />
                        <span className="min-w-0 flex-1">{c.title}</span>
                        <span
                          className={cn(
                            "shrink-0 rounded-full px-2 py-0.5 text-xs",
                            tag.cls,
                          )}
                          title={c.reason || undefined}
                        >
                          {tag.text}
                        </span>
                      </label>
                    </li>
                  );
                })}
              </ul>
              {chapters.some((c) => c.state === "module_off") && (
                <p className="mt-3 text-xs text-muted-foreground">
                  A chapter marked &quot;feature off&quot; can be turned on in
                  Settings, under Features.
                </p>
              )}
            </div>

            <div className={CARD_CLS}>
              <h2 className={CARD_TITLE_CLS}>Format</h2>
              <div className="mt-3 grid grid-cols-1 gap-3 sm:grid-cols-2">
                <label className="space-y-1 text-xs">
                  File
                  <select
                    className={INPUT_CLS}
                    value={format}
                    onChange={(e) =>
                      setFormat(e.target.value as HandbookFormat)
                    }
                  >
                    <option value="pdf">PDF</option>
                    <option value="md">Markdown</option>
                    <option value="zip">Markdown files (zip)</option>
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  Detail
                  <select
                    className={INPUT_CLS}
                    value={detail}
                    onChange={(e) => setDetail(e.target.value as Detail)}
                  >
                    <option value="auto">Auto</option>
                    <option value="summary">Summary</option>
                    <option value="full">Full</option>
                  </select>
                </label>
                <label className="space-y-1 text-xs">
                  Page size
                  <select
                    className={INPUT_CLS}
                    value={pageSize}
                    disabled={format !== "pdf"}
                    onChange={(e) => {
                      const next = e.target.value as PageSize;
                      setPageSize(next);
                      safeLocalStorage.setItem(PAGE_SIZE_KEY, next);
                    }}
                  >
                    <option value="letter">Letter</option>
                    <option value="a4">A4</option>
                  </select>
                </label>
              </div>
              <p className="mt-3 text-xs text-muted-foreground">
                Auto prints full tables while the network is small, and
                summaries above 30 sites or 1,500 subnets.
              </p>
              <div className="mt-3 flex flex-wrap gap-x-6 gap-y-2 text-sm">
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={customerNotes}
                    onChange={(e) => setCustomerNotes(e.target.checked)}
                  />
                  Customer notes
                </label>
                <label className="flex items-center gap-2">
                  <input
                    type="checkbox"
                    checked={costs}
                    onChange={(e) => setCosts(e.target.checked)}
                  />
                  Service costs
                </label>
              </div>
            </div>
          </div>

          <aside className={cn(CARD_CLS, "h-fit space-y-3")}>
            <h2 className={CARD_TITLE_CLS}>What you will get</h2>
            {data ? (
              <>
                <p className="text-2xl font-bold tracking-tight">
                  About {pages} {pages === 1 ? "page" : "pages"}
                </p>
                <p className="text-sm text-muted-foreground">
                  {totalsSentence(data.totals)}
                </p>
              </>
            ) : (
              <p className="text-sm text-muted-foreground">
                {scopeChosen ? "Working it out…" : "Nothing chosen yet."}
              </p>
            )}
            <div className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm text-emerald-800 dark:text-emerald-200">
              <strong>No stored secrets.</strong> Passwords, keys, tokens and
              community strings kept by SpatiumDDI are not read. Check text you
              typed yourself before you share it.
              {!!data?.redacted &&
                ` ${data.redacted} piece(s) of typed text that looked like a secret are removed.`}
            </div>
            {(left.length > 0 || partial.length > 0) && (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-sm text-amber-800 dark:text-amber-200">
                <strong>Not included:</strong>
                <ul className="mt-1 space-y-1">
                  {left.map((c) => (
                    <li key={c.key}>
                      {c.title}
                      {c.state === "module_off"
                        ? ", because that feature is off."
                        : `: ${c.reason}.`}
                    </li>
                  ))}
                  {partial.map((c) => (
                    <li key={c.key}>
                      In {c.title}: {c.omitted.join("; ")}.
                    </li>
                  ))}
                </ul>
              </div>
            )}
            <HeaderButton
              variant="primary"
              icon={Download}
              className="w-full justify-center py-2"
              disabled={!data || selected.length === 0 || generate.isPending}
              onClick={() => generate.mutate()}
            >
              {generate.isPending ? "Generating…" : "Generate handbook"}
            </HeaderButton>
            {generate.isError && (
              <p role="alert" className="text-sm text-destructive">
                {formatApiError(generate.error, "Generating failed.")}
              </p>
            )}
            <p className="text-xs text-muted-foreground">
              You only get what you are allowed to read, and each export is
              recorded in the audit log.
            </p>
          </aside>
        </div>
      </div>
    </div>
  );
}
