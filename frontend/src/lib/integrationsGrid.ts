// Grid classes for the dashboard IntegrationsPanel (#5467). The panel used
// to add one column per enabled integration with no cap, so thirteen modules
// meant thirteen ~100 px columns. Columns are capped (2 at md, 3 at xl) and
// rows wrap. Full class literals so Tailwind's scanner sees them.
//
// Dividers are each cell's own bottom + right border, and the grid is pulled
// 1 px past its wrapper's right and bottom edge (the wrapper clips), so the
// outer edge shows no double line and an empty cell in a short last row is
// plain card, not a filled divider-coloured block (as gap-px over bg-border
// would draw).
export const INTEGRATIONS_MAX_COLS = 3;

export function integrationsGridClasses(enabledCount: number): string {
  const base = "-mb-px -mr-px grid [&>*]:border-b [&>*]:border-r";
  if (enabledCount <= 1) return base;
  if (enabledCount === 2) return `${base} md:grid-cols-2`;
  return `${base} md:grid-cols-2 xl:grid-cols-3`;
}
