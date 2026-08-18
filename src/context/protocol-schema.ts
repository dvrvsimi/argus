/**
 * [SCHEMA-1] Load-time validation for protocol profiles (src/knowledge/protocols/*.json).
 *
 * Before this, `loadProtocols` did `JSON.parse(content) as ProtocolEntry` — a bare cast
 * that hid real shape drift until it crashed or silently no-op'd deep in a consumer:
 *   - `aggressiveSearchAreas` authored as `{area, files}` → `hunter-preamble` does
 *     `area.functions.map(...)` → "Cannot read properties of undefined (reading 'map')"
 *     crashed the chain-hunter (paxos run-1).
 *   - `fingerprint` authored as a prose STRING → `scoreMatch` returns 0 → the profile can
 *     never fingerprint-match (lombard-finance).
 *   - `criticalFlows` / `criticalBugPatterns` authored as strings or with the wrong keys.
 *
 * The schema is deliberately STRICT only on the shapes that crash/silently-break a consumer,
 * and `.passthrough()` everywhere else (profiles legitimately carry free-shape fields:
 * bountyMeta, investigatedSoftFindings, per-protocol aliases like waysToBreakSSV). Its job
 * is to catch shape bugs on the KNOWN fields, not to police extras.
 *
 * Protocol-agnostic: references no protocol name; validates every profile uniformly.
 */
import { z } from 'zod';

/** A field hand-authored as string[] OR a single delimited string. Accept both. */
const stringList = z.union([z.string(), z.array(z.string())]);

/** fingerprint MUST be an object, never a prose string (else scoreMatch silently returns 0). */
const fingerprintSchema = z
  .object({
    deps: z.array(z.string()).optional(),
    dirs: z.array(z.string()).optional(),
    symbols: z.array(z.string()).optional(),
    testKeywords: z.array(z.string()).optional(),
    macros: z.array(z.string()).optional(),
    symbolGroups: z.array(z.array(z.string())).optional(),
    testKeywordGroups: z.array(z.array(z.string())).optional(),
  })
  .passthrough();

/** {file, functions[], vulnerabilities[]} — the shape the renderer maps over. */
const aggressiveSearchAreaSchema = z
  .object({
    file: z.string(),
    functions: z.array(z.string()),
    vulnerabilities: z.array(z.string()),
    searchPatterns: z.array(z.string()).optional(),
    surface: z.string().optional(),
    evidenceClass: z.string().optional(),
  })
  .passthrough();

/** {name, path, check} objects, NOT strings. */
const criticalFlowSchema = z
  .object({ name: z.string(), path: z.string(), check: z.string(), surface: z.string().optional() })
  .passthrough();

/** title is `pattern` (not `name`); {pattern, whyCritical, attackerGoal} required. */
const criticalBugPatternSchema = z
  .object({
    pattern: z.string(),
    whyCritical: z.string(),
    attackerGoal: z.string(),
    mustTrace: stringList.optional(),
    invariantsToBreak: stringList.optional(),
    skepticalChecks: stringList.optional(),
  })
  .passthrough();

/** Unified superset of the two executableProbes generations (SCHEMA-3). */
const executableProbeSchema = z
  .object({
    name: z.string(),
    command: z.array(z.string()),
    reason: z.string(),
    surfaces: z.array(z.string()).optional(),
    invariantKeywords: z.array(z.string()).optional(),
    timeoutMs: z.number().optional(),
    invariantToAssert: z.string().optional(),
    targetFiles: z.array(z.string()).optional(),
    expectedTests: z.array(z.string()).optional(),
    assertionIds: z.array(z.string()).optional(),
    proofPolarity: z.enum(['failure-proves-violation', 'diagnostic-only']).optional(),
    targetIds: z.array(z.string()).optional(),
    claimIds: z.array(z.string()).optional(),
    findingIds: z.array(z.string()).optional(),
  })
  .passthrough();

/** Typed notABug rule — only the load-bearing fields are required (the rest are free-shape). */
const notABugRuleSchema = z
  .object({ id: z.string(), appliesTo: z.unknown(), verdict: z.string().optional() })
  .passthrough();

export const ProtocolEntrySchema = z
  .object({
    // Core fields present in every current profile.
    id: z.string(),
    displayName: z.string(),
    type: z.string(),
    trustModel: z.string(),
    notABug: z.array(z.string()),
    // Optional content fields — sparse/stub profiles (e.g. lombard-finance) legitimately
    // omit these and still load + function; consumers guard with `?? []`. Requiring them
    // would DROP a valid profile under skip-on-fail. fingerprint is optional too (the
    // matcher handles a missing one), but MUST be an object when present (catches SCHEMA-2).
    fingerprint: fingerprintSchema.optional(),
    invariants: z.array(z.string()).optional(),
    historicalExploitClasses: z.array(z.string()).optional(),
    auditorHeuristics: z.array(z.string()).optional(),
    // Optional fields whose ELEMENT SHAPE crashes/silently-breaks a consumer if wrong.
    aggressiveSearchAreas: z.array(aggressiveSearchAreaSchema).optional(),
    criticalFlows: z.array(criticalFlowSchema).optional(),
    criticalBugPatterns: z.array(criticalBugPatternSchema).optional(),
    executableProbes: z.array(executableProbeSchema).optional(),
    notABugRules: z.array(notABugRuleSchema).optional(),
  })
  .passthrough();

export interface ProfileValidationResult {
  ok: boolean;
  /** Human-readable, per-field error text (empty when ok). */
  error: string;
}

/**
 * Validate one parsed profile object. Never throws — returns a result so the loader can
 * SKIP + loudly log a bad profile rather than crash the whole run on one stale field
 * (preserving the loader's degrade-don't-crash posture).
 */
export function validateProtocolEntry(raw: unknown, fileName: string): ProfileValidationResult {
  const result = ProtocolEntrySchema.safeParse(raw);
  if (result.success) return { ok: true, error: '' };
  const issues = result.error.issues
    .map((i) => `  - ${i.path.join('.') || '(root)'}: ${i.message}`)
    .join('\n');
  return { ok: false, error: `profile '${fileName}' failed schema validation:\n${issues}` };
}
