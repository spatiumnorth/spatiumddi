// Grid classes for the dashboard IntegrationsPanel (#5467). The panel used
// to add one column per enabled integration with no cap, so thirteen modules
// meant thirteen ~100 px columns. Columns are capped (2 at md, 3 at xl) and
// rows wrap. Full class literals so Tailwind's scanner sees them.
export const INTEGRATIONS_MAX_COLS = 3;

export function integrationsGridClasses(enabledCount: number): string {
  const base = "grid gap-px bg-border [&>*]:bg-card";
  if (enabledCount <= 1) return base;
  if (enabledCount === 2) return `${base} md:grid-cols-2`;
  return `${base} md:grid-cols-2 xl:grid-cols-3`;
}
