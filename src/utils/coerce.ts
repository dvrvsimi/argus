/**
 * Defensive coercion helpers for profile-loaded data.
 *
 * Curated protocol profiles are hand-authored JSON. The TypeScript types
 * declare many fields as `string[]` (e.g. CriticalBugPatternEntry.mustTrace,
 * .invariantsToBreak, .skepticalChecks; CompositeChainTemplate.dispatchers,
 * .levers, .crossContractSlots), but authors frequently write a single
 * comma/newline-delimited STRING instead of an array — TypeScript can't catch
 * this because the JSON is `JSON.parse`d and cast.
 *
 * When the consuming code then calls `.map`/`.length`/`.join` on what it
 * believes is an array but is actually a string, it either crashes
 * (`x.map is not a function`) or silently misbehaves (`new Set("a,b")`
 * iterates characters). The Polymarket run died with
 * `pattern.mustTrace.map is not a function` — the chain-hunter never ran.
 *
 * `coerceStringArray` normalizes the string-or-array-or-undefined ambiguity
 * at the consumption site. Protocol-agnostic: no profile names, no schema
 * coupling — just "give me an array of strings no matter what was authored."
 */

/**
 * Coerce a value that SHOULD be `string[]` into a real `string[]`.
 *
 *  - `undefined` / `null`            → `[]`
 *  - `string`                        → split on comma OR newline, trimmed,
 *                                      empties dropped (`""` → `[]`)
 *  - `string[]`                      → trimmed, non-string/empty entries dropped
 *  - anything else (number, object)  → `[]`
 *
 * The split intentionally only breaks on `,` and newlines so that legitimate
 * content containing `:` or `&` (e.g. `"BaseModule.sol:202-227 & 829-835"`)
 * stays intact as a single trace entry.
 */
export function coerceStringArray(value: unknown): string[] {
  if (value == null) return [];
  if (Array.isArray(value)) {
    return value
      .filter((v): v is string => typeof v === 'string')
      .map((v) => v.trim())
      .filter((v) => v.length > 0);
  }
  if (typeof value === 'string') {
    return value
      .split(/[,\n]/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}
