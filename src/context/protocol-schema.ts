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
import { coerceStringArray } from '../utils/coerce.js';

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
  .object({
    name: z.string(), path: z.string(), check: z.string(), surface: z.string().optional(),
    targetFiles: z.array(z.string().min(1)).optional(),
  })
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

const specificCheckSchema = z.union([
  z.string(),
  z.object({
    id: z.string().min(1).optional(),
    title: z.string().min(1).optional(),
    check: z.string(),
    surface: z.string().optional(),
    surfaces: z.array(z.string().min(1)).optional(),
    hunters: z.array(z.string().min(1)).optional(),
    requiredEvidence: z.array(z.string().min(1)).optional(),
    falsifiers: z.array(z.string().min(1)).optional(),
    evidenceClass: z.enum(['implementation', 'abi', 'subgraph', 'config', 'docs', 'tests', 'audit-history']).optional(),
    targetFiles: z.array(z.string().min(1)).optional(),
  }).passthrough(),
]);

const hunterAssignmentSchema = z.object({
  hunter: z.string().min(1),
  goal: z.string().min(1).optional(),
  focus: z.string().min(1).optional(),
  playbookInputs: stringList.optional(),
  passes: stringList.optional(),
  checkIds: stringList.optional(),
}).passthrough().superRefine((assignment, ctx) => {
  if (!assignment.goal && !assignment.focus) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ['goal'],
      message: 'hunter assignment requires goal or legacy focus',
    });
  }
});

const compositeChainSchema = z.object({
  id: z.string().min(1),
  description: z.string().min(1),
  dispatchers: stringList,
  levers: stringList,
  crossContractSlots: stringList,
  breaksInvariant: z.string().min(1),
}).passthrough();

const compositeAttackProfileSchema = z.object({
  valueBearingSlots: z.array(z.string()).optional(),
  falsePositiveSlots: z.array(z.string()).optional(),
  callbackInterfaceMethods: z.array(z.string()).optional(),
  dispatcherFunctions: z.array(z.string()).optional(),
  snapshotBoundFunctions: z.array(z.string()).optional(),
  transientLockSlots: z.array(z.string()).optional(),
  highLeverageInvariants: z.array(z.object({ slot: z.string(), field: z.string().optional(), claim: z.string() }).passthrough()).optional(),
  compositeChains: z.array(compositeChainSchema).optional(),
  ranking: z.object({
    bonuses: z.record(z.string(), z.number()).optional(),
    penalties: z.record(z.string(), z.number()).optional(),
  }).passthrough().optional(),
}).passthrough();

/** Typed notABug rule — only the load-bearing fields are required (the rest are free-shape). */
const notABugRuleSchema = z
  .object({ id: z.string(), appliesTo: z.unknown(), verdict: z.string().optional() })
  .passthrough();

const claimSourceSchema = z.object({
  kind: z.enum([
    'audit-report',
    'release-changelog',
    'architecture-decision-record',
    'security-advisory',
    'project-documentation',
    'source-code',
  ]),
  reference: z.string().min(1),
  pinnedRevision: z.string().min(1).optional(),
  release: z.string().min(1).optional(),
  date: z.string().min(1).optional(),
}).passthrough();

const knownIssueClaimSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  claim: z.string().min(1),
  status: z.enum(['fixed', 'acknowledged', 'open', 'unknown']),
  source: claimSourceSchema,
  affectedSurfaces: z.array(z.string().min(1)).min(1),
  auditTreatment: z.string().min(1),
  fixedIn: z.string().min(1).optional(),
  applicability: z.string().min(1).optional(),
  regressionChecks: z.array(z.string().min(1)).optional(),
}).passthrough();

const intendedDesignClaimSchema = z.object({
  id: z.string().min(1),
  title: z.string().min(1),
  claim: z.string().min(1),
  status: z.enum(['accepted', 'draft', 'superseded', 'unknown']),
  source: claimSourceSchema,
  affectedSurfaces: z.array(z.string().min(1)).min(1),
  auditTreatment: z.string().min(1),
  applicability: z.string().min(1).optional(),
  verifyAgainst: z.array(z.string().min(1)).optional(),
}).passthrough();

const priorAuditCorpusSchema = z.object({
  status: z.enum(['available', 'partial', 'not-publicly-released', 'unknown']),
  asOf: z.string().min(1),
  limitation: z.string().min(1),
  sourcesChecked: z.array(z.object({
    reference: z.string().min(1),
    result: z.string().min(1),
  }).passthrough()),
}).passthrough();

export const UNKNOWN_PROGRAM_ELIGIBILITY_GUIDANCE = 'Unknown eligibility or severity ceiling means policy evidence is missing, not that the asset is excluded or that technical severity is capped. It does not establish bounty eligibility or authorize execution.';

const programContextSchema = z.object({
  platform: z.string().min(1),
  programUrl: z.string().url(),
  acquiredAt: z.string().min(1),
  asset: z.object({
    identifier: z.string().min(1),
    assetType: z.string().min(1),
    eligibleForSubmission: z.union([z.boolean(), z.literal('unknown')]),
    eligibleForBounty: z.union([z.boolean(), z.literal('unknown')]),
    maxSeverity: z.enum(['unknown', 'none', 'low', 'medium', 'high', 'critical']),
  }).strict(),
  attackerModel: z.array(z.string().min(1)).min(1),
  validationBoundary: z.array(z.string().min(1)).min(1),
  policySources: z.array(z.object({
    kind: z.enum(['asset-scope', 'campaign-policy', 'program-policy']),
    reference: z.string().min(1),
    priority: z.number().int().positive(),
    appliesTo: z.string().min(1),
    sha256: z.string().regex(/^[a-f0-9]{64}$/u).optional(),
  }).strict()).min(1),
  conflictRule: z.string().min(1),
  behaviorClaimPrecedence: z.literal('pinned-source'),
}).strict();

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
    priorAuditCorpus: priorAuditCorpusSchema.optional(),
    programContext: programContextSchema.optional(),
    knownIssueClaims: z.array(knownIssueClaimSchema).optional(),
    intendedDesignClaims: z.array(intendedDesignClaimSchema).optional(),
    specificChecks: z.array(specificCheckSchema).optional(),
    hunterAssignments: z.array(hunterAssignmentSchema).optional(),
    compositeAttackProfile: compositeAttackProfileSchema.optional(),
  })
  .passthrough()
  .superRefine((profile, ctx) => {
    const checkIds = new Set<string>();
    for (const [index, check] of (profile.specificChecks ?? []).entries()) {
      if (typeof check === 'string' || !check.id) continue;
      if (checkIds.has(check.id)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['specificChecks', index, 'id'],
          message: 'duplicate specific-check id',
        });
      }
      checkIds.add(check.id);
    }
    for (const [assignmentIndex, assignment] of (profile.hunterAssignments ?? []).entries()) {
      const assignedIds = coerceStringArray(assignment.checkIds);
      for (const [checkIndex, checkId] of assignedIds.entries()) {
        if (!checkIds.has(checkId)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['hunterAssignments', assignmentIndex, 'checkIds', checkIndex],
            message: 'references an unknown specific-check id',
          });
        }
      }
    }
  });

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
