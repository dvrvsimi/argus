import { createHash } from 'node:crypto';
import { z } from 'zod';
import { UNKNOWN_PROGRAM_ELIGIBILITY_GUIDANCE } from './protocol-schema.js';
import type { PromptBudgetPolicy } from '../providers/model-context-limits.js';
import type {
  CriticalBugPatternEntry,
  FixRegressionCheckEntry,
  KnownIssueClaimEntry,
  ProtocolMatch,
  ResearchReferenceEntry,
} from './protocol-context.js';
import type { HunterType } from '../agents/hunters.js';
import { normalizeClaimFunction, normalizeClaimPath } from '../phases/canonical-claims.js';
import { coerceStringArray } from '../utils/coerce.js';
import type {
  PromptBudgetCalibrationSample,
  PromptBudgetDecision,
  PromptBudgetEstimator,
} from './prompt-budget.js';

export type ProtocolContextPhase = 'hunter' | 'meta' | 'validator';
export type ProtocolContextConsumer = 'provider' | 'deterministic' | 'manual';
export type ProtocolContextUnitKind =
  | 'core'
  | 'generic-core'
  | 'invariant'
  | 'heuristic'
  | 'entry-point'
  | 'hunter-assignment'
  | 'search-area'
  | 'critical-flow'
  | 'specific-check'
  | 'known-issue-claim'
  | 'intended-design-claim'
  | 'critical-pattern'
  | 'fix-regression'
  | 'post-mortem-playbook'
  | 'historical-analogue'
  | 'relevant-exploit'
  | 'research-reference'
  | 'composite-chain'
  | 'deployment-frontier'
  | 'program-context'
  | 'prior-audit-corpus'
  | 'not-a-bug'
  | 'typed-not-a-bug'
  | 'executable-probe'
  | 'profile-metadata'
  | 'manual-memory-hint';

export type ProtocolContextSelectionReason =
  | 'mandatory-core'
  | 'hunter-assignment'
  | 'surface-match'
  | 'file-match'
  | 'function-match'
  | 'candidate-match'
  | 'phase-fallback'
  | 'consumer-excluded'
  | 'lane-excluded'
  | 'lifecycle-excluded'
  | 'no-projection'
  | 'no-routing-match';

export interface ProtocolContextUnit {
  id: string;
  kind: ProtocolContextUnitKind;
  content: string;
  surfaces: string[];
  hunters: string[];
  files: string[];
  functions: string[];
  claimIds: string[];
  keywords: string[];
  consumer: ProtocolContextConsumer;
  /** Broad historical narrative is never sent to an ordinary pattern lane. */
  broadHistorical: boolean;
  provenance?: string;
}

export interface ProtocolContextCatalog {
  profileId: string;
  profileSha256: string;
  catalogSha256: string;
  units: ProtocolContextUnit[];
}

export interface ProtocolContextScopeAlignment {
  schemaVersion: 1;
  explicitlyScoped: true;
  allowedFiles: string[];
  fileBoundProviderUnits: number;
  inScopeProviderUnits: number;
  excludedFromProvider: number;
  excludedUnitIds: string[];
}

export interface ProtocolRoutingCandidate {
  id: string;
  status?: string;
  file?: string;
  function?: string;
  type?: string;
  actor?: string;
  invariant?: string;
  invariantTargetId?: string;
  rootCause?: string;
  impactAsset?: string;
  hypothesis?: string;
}

export interface ProtocolContextRequest {
  phase: ProtocolContextPhase;
  hunter?: HunterType | string;
  round?: number;
  batchFiles?: readonly string[];
  /** Files present in full in this prompt; omitted preserves full-source caller compatibility. */
  completeBatchFiles?: readonly string[];
  batchFunctions?: readonly string[];
  surfaces?: readonly string[];
  /** File-bound specific checks whose complete declared source bundle is present. */
  checkIds?: readonly string[];
  candidates?: readonly ProtocolRoutingCandidate[];
}

export interface ProtocolContextSelection {
  unitId: string;
  reason: ProtocolContextSelectionReason;
  bytes: number;
  layer: 'stable' | 'variable';
}

export interface ProtocolContextOmission {
  unitId: string;
  reason: ProtocolContextSelectionReason;
}

export interface ProtocolContextRoutingManifest {
  schemaVersion: 1;
  selectorVersion: '1';
  profileId: string;
  profileSha256: string;
  catalogSha256: string;
  stableRoutingKeySha256: string;
  routingInputSha256: string;
  projectionSha256: string;
  stableSha256: string;
  variableSha256: string;
  phase: ProtocolContextPhase;
  hunter?: string;
  round?: number;
  stableBytes: number;
  variableBytes: number;
  selected: ProtocolContextSelection[];
  omitted: ProtocolContextOmission[];
  /** Content-free admission decision; populated by the prompt assembler. */
  promptBudget?: PromptBudgetDecision;
  /** Full cacheable-user-prefix identity, populated by the prompt assembler. */
  cacheablePrefixSha256?: string;
  cacheablePrefixBytes?: number;
}

export interface ProtocolContextProjection {
  stableContent: string;
  stableLayers: {
    core: string;
    assignment: string;
    surface: string;
    claim: string;
  };
  variableContent: string;
  manifest: ProtocolContextRoutingManifest;
}

export type ProtocolContextTerminalDisposition =
  | 'delivered'
  | 'budget-rejected-only'
  | 'failed-delivery-only'
  | 'never-routed'
  | 'deterministic-consumer'
  | 'manual-only';

export interface ProtocolContextUnitCoverage {
  unitId: string;
  disposition: ProtocolContextTerminalDisposition;
  selectedCallNames: string[];
  deliveredCallNames: string[];
  degradedCallNames: string[];
  omissionReasons: ProtocolContextSelectionReason[];
}

/** Content-free identity of mandatory source work rejected before provider dispatch. */
export interface BudgetBlockedSourceWork {
  taskId: string;
  lane: string;
  file: string;
  sourceSha256: string;
  startLine: number;
  endLine: number;
  /** UTF-16 offsets, end exclusive; supplied together with totalSourceChars. */
  startOffset?: number;
  endOffset?: number;
  totalSourceChars?: number;
  reason: 'source-unit-too-large' | 'mandatory-context-too-large' | 'specific-check-bundle-too-large';
  decisionSha256: string;
  estimatedTokens: number;
  admissionTargetTokens: number;
}

export type BudgetSourceWorkIdentity = Pick<BudgetBlockedSourceWork,
  'taskId' | 'lane' | 'file' | 'sourceSha256' | 'startLine' | 'endLine' |
  'startOffset' | 'endOffset' | 'totalSourceChars'>;

const boundedWorkIdentifier = z.string().min(1).max(256).refine((value) =>
  [...value].every((char) => char.charCodeAt(0) > 32 && char.charCodeAt(0) !== 127), 'work identifier contains whitespace or controls');
const budgetSourceWorkIdentityShape = {
  taskId: boundedWorkIdentifier,
  lane: boundedWorkIdentifier,
  file: z.string().min(1).max(1024).refine((value) =>
    [...value].every((char) => char.charCodeAt(0) >= 32 && char.charCodeAt(0) !== 127) &&
    !value.includes('\\') && !value.startsWith('/') &&
    !value.includes(':') && value.split('/').every((part) => part !== '' && part !== '.' && part !== '..'),
  'source work file must be a canonical relative path'),
  sourceSha256: z.string().regex(/^[a-f0-9]{64}$/u),
  startLine: z.number().int().positive().safe(),
  endLine: z.number().int().positive().safe(),
  startOffset: z.number().int().nonnegative().safe().optional(),
  endOffset: z.number().int().nonnegative().safe().optional(),
  totalSourceChars: z.number().int().nonnegative().safe().optional(),
};

function validSourceWorkOffsets(value: BudgetSourceWorkIdentity): boolean {
  const offsets = [value.startOffset, value.endOffset, value.totalSourceChars];
  return offsets.every((item) => item === undefined) ||
    (offsets.every((item) => item !== undefined) && value.startOffset! <= value.endOffset! &&
     value.endOffset! <= value.totalSourceChars!);
}

const budgetSourceWorkIdentitySchema = z.object(budgetSourceWorkIdentityShape).strict()
  .refine((value) => value.endLine >= value.startLine, 'source line range is reversed')
  .refine(validSourceWorkOffsets, 'source offsets must form a complete bounded end-exclusive range');

function sourceWorkIdentity(work: BudgetSourceWorkIdentity): BudgetSourceWorkIdentity {
  const { taskId, lane, file, sourceSha256, startLine, endLine, startOffset, endOffset, totalSourceChars } = work;
  return { taskId, lane, file, sourceSha256, startLine, endLine,
    ...(startOffset === undefined ? {} : { startOffset, endOffset, totalSourceChars }) };
}

function sourceWorkFamily(work: BudgetSourceWorkIdentity): string {
  return sha256(stableJson({ lane: work.lane, file: work.file, sourceSha256: work.sourceSha256,
    totalSourceChars: work.totalSourceChars }));
}

export const MAX_BUDGET_DELIVERED_INTERVALS = 10_000;
const MAX_RECORDED_BUDGET_POLICIES = 256;
const ACCOUNTING_CAPACITY_LIMITS = {
  'blocked-source-work': 10_000,
  'delivered-source-intervals': MAX_BUDGET_DELIVERED_INTERVALS,
  'legacy-source-deliveries': 10_000,
  'prompt-budget-policies': MAX_RECORDED_BUDGET_POLICIES,
} as const;
type ProtocolContextAccountingResource = keyof typeof ACCOUNTING_CAPACITY_LIMITS;
export type ProtocolContextAccountingFailure =
  | { code: 'capacity-exceeded'; resource: ProtocolContextAccountingResource; limit: number }
  | { code: 'invalid-metadata'; resource: 'delivered-source-intervals' };

export const protocolContextAccountingFailureSchema = z.union([
  z.object({
    code: z.literal('capacity-exceeded'),
    resource: z.enum(['blocked-source-work', 'delivered-source-intervals', 'legacy-source-deliveries', 'prompt-budget-policies']),
    limit: z.number().int().positive(),
  }).strict().refine((value) => value.limit === ACCOUNTING_CAPACITY_LIMITS[value.resource], 'invalid accounting capacity'),
  z.object({ code: z.literal('invalid-metadata'), resource: z.literal('delivered-source-intervals') }).strict(),
]);
type DeliveredSourceInterval = readonly [start: number, end: number];

function mergeSourceIntervals(intervals: readonly DeliveredSourceInterval[]): DeliveredSourceInterval[] {
  const merged: Array<[number, number]> = [];
  for (const [start, end] of [...intervals].sort(([a, b], [c, d]) => a - c || b - d)) {
    const previous = merged.at(-1);
    if (previous && start <= previous[1]) previous[1] = Math.max(previous[1], end);
    else merged.push([start, end]);
  }
  return merged;
}

const tokenCountSchema = z.number().int().positive().safe();
const nonnegativeTokenCountSchema = z.number().int().nonnegative().safe();
export const promptBudgetPolicySchema = z.object({
  schemaVersion: z.literal(1),
  provider: z.string().min(1).max(256),
  model: z.string().min(1).max(256),
  logicalCeilingTokens: tokenCountSchema,
  maxOutputTokens: tokenCountSchema.optional(),
  outputReserveTokens: nonnegativeTokenCountSchema,
  outputReserveSource: z.enum(['configured', 'model-maximum', 'legacy-assumption']),
  safetyMarginTokens: nonnegativeTokenCountSchema,
  operationalInputCapTokens: tokenCountSchema,
  admissionTargetTokens: nonnegativeTokenCountSchema,
  provenance: z.object({
    kind: z.enum(['official-model-documentation', 'conservative-unknown']),
    sourceUrl: z.string().url().max(2048).optional(),
    checkedDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/u).optional(),
    note: z.string().max(1024).optional(),
  }).strict(),
}).strict().refine((value) =>
  value.admissionTargetTokens <= value.operationalInputCapTokens &&
  value.admissionTargetTokens <= Math.max(0, value.logicalCeilingTokens - value.outputReserveTokens - value.safetyMarginTokens),
'prompt budget reserves and input target exceed policy limits');

export const budgetBlockedSourceWorkSchema = z.object({
  ...budgetSourceWorkIdentityShape,
  reason: z.enum(['source-unit-too-large', 'mandatory-context-too-large', 'specific-check-bundle-too-large']),
  decisionSha256: z.string().regex(/^[a-f0-9]{64}$/u),
  estimatedTokens: z.number().int().nonnegative().safe(),
  admissionTargetTokens: z.number().int().nonnegative().safe(),
}).strict().refine((value) => value.endLine >= value.startLine, 'source line range is reversed')
  .refine((value) => value.admissionTargetTokens === 0 || value.estimatedTokens > value.admissionTargetTokens,
    'blocked source work must exceed admission')
  .refine(validSourceWorkOffsets, 'source offsets must form a complete bounded end-exclusive range');

export interface ProtocolContextRoutingCoverage {
  schemaVersion: 1;
  profileId: string;
  profileSha256: string;
  catalogSha256: string;
  totalUnits: number;
  delivered: number;
  failedDeliveryOnly: number;
  budgetRejectedOnly?: number;
  budgetBlockedWork?: BudgetBlockedSourceWork[];
  accountingFailures?: ProtocolContextAccountingFailure[];
  neverRouted: number;
  deterministicConsumer: number;
  manualOnly: number;
  routingMetadataCoverage: number;
  promptBudget?: {
    estimatorVersion: '1';
    logicalCeilingTokens: number;
    admissionTargetTokens: number;
    calibrationSamples: readonly PromptBudgetCalibrationSample[];
    policies?: readonly PromptBudgetPolicy[];
  };
  /** Content-free per-call manifests retain selector and prefix identities for replay/audit. */
  projections: Array<{ callName: string; manifest: ProtocolContextRoutingManifest }>;
  units: ProtocolContextUnitCoverage[];
}

interface CallDelivery {
  delivered: boolean;
  degraded: boolean;
}

const TERMINAL_CANDIDATE_STATUSES = new Set([
  'falsified', 'rejected', 'false-positive', 'not-applicable', 'excluded',
]);
const META_HUNTERS = new Set(['adversarial', 'chain-hunter', 'path-hunter']);
const MANDATORY_CONTEXT_KINDS = new Set<ProtocolContextUnitKind>([
  'core', 'generic-core',
]);
/**
 * Global reasoning material belongs in synthesis/validation lanes. Ordinary
 * lanes receive it only through an exact surface/file/function/candidate
 * match, preventing every profile invariant from becoming repeated prefix
 * payload while retaining a terminally-accounted consumer.
 */
const SYNTHESIS_CONTEXT_KINDS = new Set<ProtocolContextUnitKind>([
  'invariant', 'heuristic', 'deployment-frontier',
]);

const ROUTING_STOP_WORDS = new Set([
  'about', 'after', 'against', 'amount', 'before', 'being', 'between', 'caller',
  'check', 'contract', 'could', 'every', 'function', 'should', 'state', 'token',
  'trace', 'transfer', 'using', 'value', 'where', 'which', 'would',
]);

function sha256(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${stableJson(record[key])}`).join(',')}}`;
}

function xml(value: unknown): string {
  return String(value ?? '')
    .replace(/&/gu, '&amp;')
    .replace(/</gu, '&lt;')
    .replace(/>/gu, '&gt;')
    .replace(/"/gu, '&quot;');
}

/** Shared path identity for profile routing. Candidate claim canonicalization uses the same policy. */
export function normalizeProtocolRoutingPath(path: string | undefined): string {
  return normalizeClaimPath(String(path ?? ''));
}

function baseFunctionName(value: string): string {
  const normalized = normalizeClaimFunction(value) ?? '';
  const unqualified = normalized.split('.').at(-1) ?? normalized;
  return unqualified.replace(/\([^)]*\)$/u, '');
}

export function protocolRoutingFunctionAliases(value: string | undefined): string[] {
  const normalized = normalizeClaimFunction(value) ?? '';
  if (!normalized) return [];
  const unqualified = normalized.split('.').at(-1) ?? normalized;
  const qualifiedBase = normalized.replace(/\([^)]*\)$/u, '');
  const base = baseFunctionName(normalized);
  return [...new Set([normalized, unqualified, qualifiedBase, base].filter(Boolean))];
}

function terms(values: readonly unknown[]): string[] {
  return [...new Set(values
    .flatMap((value) => String(value ?? '').toLowerCase().split(/[^a-z0-9_./:-]+/u))
    .map((value) => value.trim())
    .filter((value) => value.length >= 3 && !ROUTING_STOP_WORDS.has(value)))];
}

function uniqueStrings(values: readonly string[]): string[] {
  return [...new Set(values.map((value) => value.trim()).filter(Boolean))];
}

function invariantId(value: string, index: number): string {
  return value.match(/^\s*([A-Za-z]+\d+[A-Za-z0-9-]*)\b/u)?.[1] ?? `index-${index + 1}`;
}

function renderKnownIssue(claim: KnownIssueClaimEntry): string {
  return `<known_issue_claim id="${xml(claim.id)}" status="${xml(claim.status)}">
  <title>${xml(claim.title)}</title>
  <claim_text>${xml(claim.claim)}</claim_text>
  <source kind="${xml(claim.source.kind)}" pinned_revision="${xml(claim.source.pinnedRevision)}" acquired_at="${xml(claim.source.date)}">${xml(claim.source.reference)}</source>
  <additional_sources>${(claim.source.additionalReferences ?? []).map(xml).join(' | ')}</additional_sources>
  <fixed_in>${xml(claim.fixedIn)}</fixed_in>
  <affected_surfaces>${claim.affectedSurfaces.map(xml).join(' | ')}</affected_surfaces>
  <applicability>${xml(claim.applicability)}</applicability>
  <audit_treatment>${xml(claim.auditTreatment)}</audit_treatment>
  <regression_checks>${(claim.regressionChecks ?? []).map(xml).join(' | ')}</regression_checks>
</known_issue_claim>`;
}

function renderIntendedDesign(claim: import('./protocol-context.js').IntendedDesignClaimEntry): string {
  return `<intended_design_claim id="${xml(claim.id)}" status="${xml(claim.status)}">
  <title>${xml(claim.title)}</title>
  <claim_text>${xml(claim.claim)}</claim_text>
  <source kind="${xml(claim.source.kind)}" pinned_revision="${xml(claim.source.pinnedRevision)}" acquired_at="${xml(claim.source.date)}">${xml(claim.source.reference)}</source>
  <additional_sources>${(claim.source.additionalReferences ?? []).map(xml).join(' | ')}</additional_sources>
  <affected_surfaces>${claim.affectedSurfaces.map(xml).join(' | ')}</affected_surfaces>
  <applicability>${xml(claim.applicability)}</applicability>
  <audit_treatment>${xml(claim.auditTreatment)}</audit_treatment>
  <verify_against>${(claim.verifyAgainst ?? []).map(xml).join(' | ')}</verify_against>
</intended_design_claim>`;
}

function renderCriticalPattern(pattern: CriticalBugPatternEntry, id: string): string {
  return `<critical_pattern id="${xml(id)}">
  <name>${xml(pattern.pattern)}</name>
  <why_critical>${xml(pattern.whyCritical)}</why_critical>
  <attacker_goal>${xml(pattern.attackerGoal)}</attacker_goal>
  <must_trace>${coerceStringArray(pattern.mustTrace).map(xml).join(' | ')}</must_trace>
  <invariants>${coerceStringArray(pattern.invariantsToBreak).map(xml).join(' | ')}</invariants>
  <skeptical_checks>${coerceStringArray(pattern.skepticalChecks).map(xml).join(' | ')}</skeptical_checks>
</critical_pattern>`;
}

function renderRegression(check: FixRegressionCheckEntry, id: string): string {
  const legacy = check as unknown as Record<string, unknown>;
  const issue = check.issue || String(legacy.finding ?? '');
  return `<fix_regression id="${xml(id)}">
  <issue>${xml(issue)}</issue>
  <lesson>${xml(check.lesson)}</lesson>
  <attacker_objective>${xml(check.attackerObjective)}</attacker_objective>
  <targets>${coerceStringArray(check.targets).map(xml).join(' | ')}</targets>
  <probe_ideas>${coerceStringArray(check.probeIdeas).map(xml).join(' | ')}</probe_ideas>
  <falsifies_if>${coerceStringArray(check.falsifiesIf).map(xml).join(' | ')}</falsifies_if>
</fix_regression>`;
}

function renderResearch(reference: ResearchReferenceEntry, id: string): string {
  const legacy = reference as unknown as Record<string, unknown>;
  const source = reference.source ?? String(legacy.onDisk ?? '');
  const takeaway = reference.takeaway || String(legacy.lesson ?? '');
  return `<research_reference id="${xml(id)}" source_class="${xml(reference.sourceClass)}" pinned_revision="${xml(reference.pinnedRevision)}" acquired_at="${xml(reference.acquiredAt)}" confidence="${xml(reference.confidence)}">
  <title>${xml(reference.title)}</title>
  <source>${xml(source)}</source>
  <applicability>${xml(reference.applicability)}</applicability>
  <takeaway>${xml(takeaway)}</takeaway>
  <offensive_use>${xml(reference.offensiveUse)}</offensive_use>
</research_reference>`;
}

function unit(
  input: Omit<ProtocolContextUnit, 'surfaces' | 'hunters' | 'files' | 'functions' | 'claimIds' | 'keywords' | 'consumer' | 'broadHistorical'> &
    Partial<Pick<ProtocolContextUnit, 'surfaces' | 'hunters' | 'files' | 'functions' | 'claimIds' | 'keywords' | 'consumer' | 'broadHistorical'>>,
): ProtocolContextUnit {
  return {
    ...input,
    surfaces: [...new Set((input.surfaces ?? []).map((value) => value.toLowerCase()))],
    hunters: [...new Set(input.hunters ?? [])],
    files: [...new Set((input.files ?? []).map(normalizeProtocolRoutingPath).filter(Boolean))],
    functions: [...new Set((input.functions ?? []).flatMap(protocolRoutingFunctionAliases))],
    claimIds: [...new Set(input.claimIds ?? [])],
    keywords: [...new Set((input.keywords ?? []).map((value) => value.toLowerCase()))],
    consumer: input.consumer ?? 'provider',
    broadHistorical: input.broadHistorical ?? false,
  };
}

export function buildProtocolContextCatalog(match: ProtocolMatch): ProtocolContextCatalog {
  const entry = match.entry;
  const generic = match.genericEntry && match.genericEntry.id !== entry.id
    ? match.genericEntry
    : null;
  const units: ProtocolContextUnit[] = [];
  units.push(unit({
    id: 'core:protocol', kind: 'core',
    content: `<protocol_core id="${xml(entry.id)}" display_name="${xml(entry.displayName)}" type="${xml(entry.type)}" confidence="${match.confidence.toFixed(2)}" context_degraded="${entry.contextDegraded === true ? 'true' : 'false'}">
  <trust_model>${xml(entry.trustModel)}</trust_model>
  <match_reason>${xml(match.matchReason)}</match_reason>
  <runtime_signals>${(match.runtimeSignals ?? []).map(xml).join(' | ')}</runtime_signals>
</protocol_core>`,
    keywords: terms([entry.id, entry.type, entry.trustModel]),
  }));

  const highLeverageInvariants = entry.compositeAttackProfile?.highLeverageInvariants ?? [];
  if (highLeverageInvariants.length > 0) {
    units.push(unit({
      id: 'core:high-leverage-invariants',
      kind: 'core',
      content: `<high_leverage_invariants>${highLeverageInvariants.map((invariant) =>
        `<invariant slot="${xml(invariant.slot)}"${invariant.field ? ` field="${xml(invariant.field)}"` : ''}>${xml(invariant.claim)}</invariant>`,
      ).join('')}</high_leverage_invariants>`,
      keywords: terms(highLeverageInvariants.flatMap((invariant) => [
        invariant.slot,
        invariant.field,
        invariant.claim,
      ])),
    }));
  }

  if (generic) {
    units.push(unit({
      id: `generic-core:${generic.id}`,
      kind: 'generic-core',
      content: `<generic_protocol_core id="${xml(generic.id)}" type="${xml(generic.type)}"><trust_model>${xml(generic.trustModel)}</trust_model></generic_protocol_core>`,
      keywords: terms([generic.id, generic.type, generic.trustModel]),
    }));
  }

  const invariants = uniqueStrings([
    ...entry.invariants,
    ...(generic?.invariants ?? []).filter((value) => !entry.invariants.includes(value)),
  ]);
  invariants.forEach((value, index) => {
    const id = invariantId(value, index);
    units.push(unit({ id: `invariant:${id}`, kind: 'invariant', content: `<protocol_invariant id="${xml(id)}">${xml(value)}</protocol_invariant>`, keywords: terms([value, id]) }));
  });
  uniqueStrings([...entry.auditorHeuristics, ...(generic?.auditorHeuristics ?? []), ...(match.runtimeHeuristics ?? [])])
    .forEach((value, index) => units.push(unit({ id: `heuristic:${index + 1}`, kind: 'heuristic', content: `<auditor_heuristic id="H-${index + 1}">${xml(value)}</auditor_heuristic>`, keywords: terms([value]) })));

  uniqueStrings(entry.entryPoints ?? []).forEach((value, index) => {
    units.push(unit({
      id: `entry-point:${index + 1}`,
      kind: 'entry-point',
      content: `<profile_entry_point id="EP-${index + 1}">${xml(value)}</profile_entry_point>`,
      functions: [value],
      keywords: terms([value]),
    }));
  });

  for (const [index, assignment] of (entry.hunterAssignments ?? []).entries()) {
    const checkIds = coerceStringArray(assignment.checkIds);
    const content = [assignment.goal ?? assignment.focus ?? '', ...coerceStringArray(assignment.playbookInputs), ...coerceStringArray(assignment.passes), ...checkIds].join(' | ');
    units.push(unit({ id: `assignment:${assignment.hunter}:${index + 1}`, kind: 'hunter-assignment', content: `<profile_hunter_assignment hunter="${xml(assignment.hunter)}" check_ids="${checkIds.map(xml).join(' | ')}">${xml(content)}</profile_hunter_assignment>`, hunters: [assignment.hunter], claimIds: checkIds, keywords: terms([content]) }));
  }
  const assignedHuntersByCheck = new Map<string, string[]>();
  const filesBySpecificCheck = new Map<string, string[]>();
  for (const assignment of entry.hunterAssignments ?? []) {
    for (const checkId of coerceStringArray(assignment.checkIds)) {
      assignedHuntersByCheck.set(
        checkId,
        uniqueStrings([...(assignedHuntersByCheck.get(checkId) ?? []), assignment.hunter]),
      );
    }
  }
  for (const value of entry.specificChecks ?? []) {
    if (typeof value === 'string' || !value.id) continue;
    filesBySpecificCheck.set(value.id, uniqueStrings(value.targetFiles ?? []));
  }
  for (const [index, area] of (entry.aggressiveSearchAreas ?? []).entries()) {
    units.push(unit({ id: `search-area:${index + 1}`, kind: 'search-area', content: `<attack_surface file="${xml(area.file)}" surface="${xml(area.surface)}" functions="${area.functions.map(xml).join(' | ')}"><vulnerabilities>${area.vulnerabilities.map(xml).join(' | ')}</vulnerabilities><search_patterns>${(area.searchPatterns ?? []).map(xml).join(' | ')}</search_patterns></attack_surface>`, surfaces: area.surface ? [area.surface] : [], files: [area.file], functions: area.functions, keywords: terms([...area.vulnerabilities, ...(area.searchPatterns ?? [])]) }));
  }
  for (const [index, flow] of (entry.criticalFlows ?? []).entries()) {
    units.push(unit({ id: `critical-flow:${index + 1}`, kind: 'critical-flow', content: `<critical_flow name="${xml(flow.name)}" surface="${xml(flow.surface)}"><path>${xml(flow.path)}</path><check>${xml(flow.check)}</check></critical_flow>`, surfaces: flow.surface ? [flow.surface] : [], files: flow.targetFiles ?? [], keywords: terms([flow.name, flow.path, flow.check]) }));
  }
  for (const [index, value] of (entry.specificChecks ?? []).entries()) {
    const check = typeof value === 'string' ? value : value.check;
    const surface = typeof value === 'string' ? undefined : value.surface;
    const authoredId = typeof value === 'string' ? undefined : value.id;
    const title = typeof value === 'string' ? undefined : value.title;
    const surfaces = typeof value === 'string'
      ? []
      : uniqueStrings([...(surface ? [surface] : []), ...(value.surfaces ?? [])]);
    const hunters = typeof value === 'string'
      ? []
      : uniqueStrings([
          ...(value.hunters ?? []),
          ...(authoredId ? assignedHuntersByCheck.get(authoredId) ?? [] : []),
        ]);
    const requiredEvidence = typeof value === 'string' ? [] : uniqueStrings(value.requiredEvidence ?? []);
    const falsifiers = typeof value === 'string' ? [] : uniqueStrings(value.falsifiers ?? []);
    units.push(unit({
      id: `specific-check:${authoredId ?? index + 1}`,
      kind: 'specific-check',
      content: `<specific_check id="${xml(authoredId ?? `SC-${index + 1}`)}" title="${xml(title)}" surfaces="${surfaces.map(xml).join(' | ')}"><check>${xml(check)}</check><required_evidence>${requiredEvidence.map(xml).join(' | ')}</required_evidence><falsifiers>${falsifiers.map(xml).join(' | ')}</falsifiers></specific_check>`,
      surfaces,
      hunters,
      files: typeof value === 'string' ? [] : value.targetFiles ?? [],
      claimIds: authoredId ? [authoredId] : [],
      keywords: terms([authoredId, title, check, ...requiredEvidence, ...falsifiers]),
    }));
  }
  for (const claim of entry.knownIssueClaims ?? []) {
    // Additional references on historical claims commonly point at local
    // reconciliation ledgers rather than target-repository source. Preserve
    // them as provenance, but bind only an explicitly local primary source.
    const sourceFiles = localProfileReferences([claim.source.reference]);
    units.push(unit({ id: `known-issue:${claim.id}`, kind: 'known-issue-claim', content: renderKnownIssue(claim), surfaces: claim.affectedSurfaces, files: sourceFiles, claimIds: [claim.id], keywords: terms([claim.title, claim.claim, claim.applicability, ...(claim.regressionChecks ?? [])]), provenance: [claim.source.pinnedRevision, claim.source.reference, ...(claim.source.additionalReferences ?? [])].filter(Boolean).join('|'), broadHistorical: true }));
  }
  for (const claim of entry.intendedDesignClaims ?? []) {
    const verifyAgainst = claim.verifyAgainst ?? [];
    const verificationCheckIds = verifyAgainst.filter((checkId) =>
      filesBySpecificCheck.has(checkId)
    );
    const sourceFiles = localProfileReferences([
      claim.source.reference,
      ...(claim.source.additionalReferences ?? []),
    ]);
    const verificationFiles = verificationCheckIds.flatMap((checkId) =>
      filesBySpecificCheck.get(checkId) ?? []
    );
    units.push(unit({ id: `intended-design:${claim.id}`, kind: 'intended-design-claim', content: renderIntendedDesign(claim), surfaces: claim.affectedSurfaces, files: [...sourceFiles, ...verificationFiles], claimIds: [claim.id, ...verificationCheckIds], keywords: terms([claim.title, claim.claim, claim.applicability, ...verifyAgainst]), provenance: [claim.source.pinnedRevision, claim.source.reference, ...(claim.source.additionalReferences ?? [])].filter(Boolean).join('|') }));
  }
  for (const [index, pattern] of (entry.criticalBugPatterns ?? []).entries()) {
    units.push(unit({ id: `critical-pattern:${index + 1}`, kind: 'critical-pattern', content: renderCriticalPattern(pattern, `CBP-${index + 1}`), keywords: terms([pattern.pattern, pattern.whyCritical, pattern.attackerGoal, ...coerceStringArray(pattern.mustTrace), ...coerceStringArray(pattern.invariantsToBreak)]), broadHistorical: true }));
  }
  for (const [index, check] of (entry.fixRegressionChecks ?? []).entries()) {
    const legacy = check as unknown as Record<string, unknown>;
    units.push(unit({ id: `fix-regression:${index + 1}`, kind: 'fix-regression', content: renderRegression(check, `FRC-${index + 1}`), keywords: terms([check.issue, legacy.finding, check.lesson, check.attackerObjective, ...coerceStringArray(check.targets), ...coerceStringArray(check.probeIdeas)]), broadHistorical: true }));
  }
  for (const [index, playbook] of (entry.postMortemAttackPlaybook ?? []).entries()) {
    const waysToBreak = [
      ...coerceStringArray(playbook.waysToBreak),
      ...coerceStringArray(playbook.waysToBreakSSV),
    ];
    const entryPoints = [
      ...coerceStringArray(playbook.entryPoints),
      ...coerceStringArray(playbook.ssvEntryPoints),
    ];
    const extraLessons = Object.entries(playbook as unknown as Record<string, unknown>)
      .filter(([key]) => !['incident', 'source', 'attackLesson', 'waysToBreak', 'waysToBreakSSV', 'entryPoints', 'ssvEntryPoints', 'validImpactShape'].includes(key))
      .flatMap(([, value]) => Array.isArray(value) ? value.map(String) : typeof value === 'string' ? [value] : []);
    units.push(unit({
      id: `post-mortem:${index + 1}`,
      kind: 'post-mortem-playbook',
      content: `<post_mortem_playbook id="PM-${index + 1}"><incident>${xml(playbook.incident)}</incident><source>${xml(playbook.source)}</source><lesson>${xml(playbook.attackLesson)}</lesson><architecture_details>${extraLessons.map(xml).join(' | ')}</architecture_details><ways_to_break>${waysToBreak.map(xml).join(' | ')}</ways_to_break><entry_points>${entryPoints.map(xml).join(' | ')}</entry_points><valid_impact_shape>${xml(playbook.validImpactShape)}</valid_impact_shape></post_mortem_playbook>`,
      keywords: terms([playbook.incident, playbook.attackLesson, ...extraLessons, ...waysToBreak, ...entryPoints, playbook.validImpactShape]),
      broadHistorical: true,
      provenance: playbook.source,
    }));
  }
  for (const [index, value] of (entry.historicalExploitClasses ?? []).entries()) {
    units.push(unit({ id: `historical:${index + 1}`, kind: 'historical-analogue', content: `<historical_analogue id="HX-${index + 1}">${xml(value)}</historical_analogue>`, keywords: terms([value]), broadHistorical: true }));
  }
  for (const [index, reference] of (entry.researchReferences ?? []).entries()) {
    units.push(unit({ id: `research:${index + 1}`, kind: 'research-reference', content: renderResearch(reference, `REF-${index + 1}`), keywords: terms([reference.title, reference.takeaway, reference.applicability]), broadHistorical: true, provenance: [reference.sourceClass, reference.pinnedRevision, reference.acquiredAt, reference.source].filter(Boolean).join('|') }));
  }
  for (const [index, exploit] of (match.relevantExploits ?? []).entries()) {
    units.push(unit({
      id: `relevant-exploit:${index + 1}`,
      kind: 'relevant-exploit',
      content: `<relevant_exploit id="RX-${index + 1}"><name>${xml(exploit.name)}</name><example>${xml(exploit.example)}</example><loss>${xml(exploit.loss)}</loss><signal>${xml(exploit.signal)}</signal><check>${xml(exploit.check)}</check></relevant_exploit>`,
      keywords: terms([exploit.name, exploit.signal, exploit.check]),
      broadHistorical: true,
    }));
  }
  const compositeChains = (entry.compositeAttackProfile?.compositeChains ?? []) as unknown as Array<Record<string, unknown>>;
  for (const [index, chain] of compositeChains.entries()) {
    units.push(unit({
      id: `composite-chain:${String(chain.id ?? index + 1)}`,
      kind: 'composite-chain',
      content: `<composite_attack_chain id="${xml(chain.id ?? `CC-${index + 1}`)}">${xml(stableJson(chain))}</composite_attack_chain>`,
      keywords: terms(Object.values(chain)),
      broadHistorical: true,
    }));
  }
  const extendedEntry = entry as unknown as Record<string, unknown>;
  const deploymentFrontier = {
    deployedVsRepo: extendedEntry.deployedVsRepo,
    eligibleFrontier: extendedEntry.eligibleFrontier,
  };
  if (deploymentFrontier.deployedVsRepo !== undefined || deploymentFrontier.eligibleFrontier !== undefined) {
    units.push(unit({
      id: 'deployment-frontier',
      kind: 'deployment-frontier',
      content: `<deployment_frontier>${xml(stableJson(deploymentFrontier))}</deployment_frontier>`,
      keywords: terms([stableJson(deploymentFrontier)]),
    }));
  }
  if (entry.programContext) {
    const policySources = entry.programContext.policySources.map((source) => (
      `<source kind="${xml(source.kind)}" priority="${source.priority}" applies_to="${xml(source.appliesTo)}"${source.sha256 ? ` sha256="${xml(source.sha256)}"` : ''}>${xml(source.reference)}</source>`
    )).join('');
    units.push(unit({
      id: 'program-context',
      kind: 'program-context',
      content: `<program_context platform="${xml(entry.programContext.platform)}" acquired_at="${xml(entry.programContext.acquiredAt)}"><program_url>${xml(entry.programContext.programUrl)}</program_url><asset identifier="${xml(entry.programContext.asset.identifier)}" type="${xml(entry.programContext.asset.assetType)}" eligible_for_submission="${entry.programContext.asset.eligibleForSubmission}" eligible_for_bounty="${entry.programContext.asset.eligibleForBounty}" max_severity="${xml(entry.programContext.asset.maxSeverity)}"/><attacker_model>${entry.programContext.attackerModel.map(xml).join(' | ')}</attacker_model><validation_boundary>${entry.programContext.validationBoundary.map(xml).join(' | ')}</validation_boundary><policy_sources>${policySources}</policy_sources><conflict_rule>${xml(entry.programContext.conflictRule)}</conflict_rule><behavior_claim_precedence>${xml(entry.programContext.behaviorClaimPrecedence)}</behavior_claim_precedence><interpretation>${xml(UNKNOWN_PROGRAM_ELIGIBILITY_GUIDANCE)}</interpretation></program_context>`,
      keywords: terms([...entry.programContext.attackerModel, ...entry.programContext.validationBoundary]),
      provenance: [entry.programContext.acquiredAt, ...entry.programContext.policySources.map((source) => source.sha256 ?? source.reference)].join('|'),
    }));
  }
  if (entry.priorAuditCorpus) {
    const sourcesChecked = entry.priorAuditCorpus.sourcesChecked.map((source) => (
      `<source reference="${xml(source.reference)}">${xml(source.result)}</source>`
    )).join('');
    units.push(unit({
      id: 'prior-audit-corpus',
      kind: 'prior-audit-corpus',
      content: `<prior_audit_corpus status="${xml(entry.priorAuditCorpus.status)}" as_of="${xml(entry.priorAuditCorpus.asOf)}"><limitation>${xml(entry.priorAuditCorpus.limitation)}</limitation><sources_checked>${sourcesChecked}</sources_checked></prior_audit_corpus>`,
      keywords: terms([entry.priorAuditCorpus.status, entry.priorAuditCorpus.limitation]),
      provenance: entry.priorAuditCorpus.sourcesChecked.map((source) => source.reference).join('|'),
    }));
  }
  uniqueStrings([
    ...entry.notABug,
    ...(generic?.notABug ?? []).filter((value) => !entry.notABug.includes(value)),
    ...(match.overflowChecksEnabled === true
      ? ['Release overflow checks are enabled; arithmetic panics on overflow instead of silently wrapping.']
      : []),
  ]).forEach((value, index) => units.push(unit({ id: `not-a-bug:${index + 1}`, kind: 'not-a-bug', content: `<not_a_bug id="NAB-${index + 1}">${xml(value)}</not_a_bug>`, keywords: terms([value]) })));
  for (const [index, rule] of (entry.notABugRules ?? []).entries()) {
    units.push(unit({
      id: `typed-not-a-bug:${rule.id ?? index + 1}`,
      kind: 'typed-not-a-bug',
      content: '',
      consumer: 'deterministic',
      keywords: terms([rule.id, rule.killReason, rule.rationale]),
      provenance: rule.evidenceSource,
    }));
  }
  for (const [index, probe] of (entry.executableProbes ?? []).entries()) {
    units.push(unit({ id: `probe:${index + 1}`, kind: 'executable-probe', content: '', surfaces: probe.surfaces ?? [], files: probe.targetFiles ?? [], claimIds: probe.claimIds ?? [], keywords: terms([probe.name, probe.reason, ...(probe.invariantKeywords ?? [])]), consumer: 'deterministic', provenance: probe.targetIds?.join('|') }));
  }
  (entry.memoryInjectionHints ?? []).forEach((value, index) => units.push(unit({ id: `manual-memory-hint:${index + 1}`, kind: 'manual-memory-hint', content: '', keywords: terms([value]), consumer: 'manual' })));

  for (const [id, value] of [
    ['fingerprint', entry.fingerprint],
    ['composite-attack-profile', entry.compositeAttackProfile],
    ['bounty', entry.bountyMeta],
    ['immunefi-slug', entry.immunefiSlug],
    ['provenance', extendedEntry._provenance],
    ['composite-provenance', extendedEntry._compositeAttackProfile_provenance],
  ] as const) {
    if (value === undefined) continue;
    units.push(unit({
      id: `profile-metadata:${id}`,
      kind: 'profile-metadata',
      content: '',
      consumer: 'deterministic',
      provenance: sha256(stableJson(value)),
    }));
  }

  const profileSha256 = sha256(stableJson(entry));
  const canonicalUnits = units.map(({ content, ...metadata }) => ({ ...metadata, contentSha256: sha256(content) }));
  return { profileId: entry.id, profileSha256, catalogSha256: sha256(stableJson(canonicalUnits)), units };
}

/**
 * Keep the full profile identity while removing file-bound, out-of-scope
 * units from provider eligibility. They remain terminally accounted as
 * manual-only instead of disappearing or entering a prompt as false context.
 */
export function scopeProtocolContextCatalog(
  catalog: ProtocolContextCatalog,
  allowedFiles: readonly string[],
): { catalog: ProtocolContextCatalog; alignment: ProtocolContextScopeAlignment } {
  const allowed = new Set(allowedFiles.map(normalizeProtocolRoutingPath).filter(Boolean));
  const resolveAllowedFile = (file: string): string | undefined => {
    const normalized = normalizeProtocolRoutingPath(file);
    if (!normalized) return undefined;
    if (allowed.has(normalized)) return normalized;

    // Multi-checkout scopes qualify each path with its checkout directory,
    // while protocol profiles intentionally remain checkout-relative. Admit a
    // relative profile identity only when it resolves to exactly one scoped
    // file. Ambiguous suffixes fail closed instead of guessing a checkout.
    const suffix = `/${normalized}`;
    const matches = [...allowed].filter((candidate) => candidate.endsWith(suffix));
    return matches.length === 1 ? matches[0] : undefined;
  };
  const excludedUnitIds: string[] = [];
  let fileBoundProviderUnits = 0;
  let inScopeProviderUnits = 0;
  const units = catalog.units.map((contextUnit) => {
    if (contextUnit.consumer !== 'provider' || contextUnit.files.length === 0) return contextUnit;
    fileBoundProviderUnits += 1;
    const resolvedFiles = contextUnit.files
      .map(resolveAllowedFile)
      .filter((file): file is string => Boolean(file));
    const inScope = contextUnit.kind === 'specific-check'
      ? resolvedFiles.length === contextUnit.files.length
      : resolvedFiles.length > 0;
    if (inScope) {
      inScopeProviderUnits += 1;
      return { ...contextUnit, files: [...new Set(resolvedFiles)] };
    }
    excludedUnitIds.push(contextUnit.id);
    return { ...contextUnit, consumer: 'manual' as const };
  });
  const canonicalUnits = units.map(({ content, ...metadata }) => ({
    ...metadata,
    contentSha256: sha256(content),
  }));
  return {
    catalog: {
      ...catalog,
      catalogSha256: sha256(stableJson(canonicalUnits)),
      units,
    },
    alignment: {
      schemaVersion: 1,
      explicitlyScoped: true,
      allowedFiles: [...allowed].sort(),
      fileBoundProviderUnits,
      inScopeProviderUnits,
      excludedFromProvider: excludedUnitIds.length,
      excludedUnitIds: excludedUnitIds.sort(),
    },
  };
}

/**
 * Keep terminal accounting honest when an optional hunter is unavailable for
 * this audit (for example, slot-graph without a sealed analyzer runtime).
 * Only units whose declared consumers are all absent are made manual-only;
 * checks that also have an active assigned hunter remain provider work.
 */
export function scopeProtocolContextCatalogToAvailableHunters(
  catalog: ProtocolContextCatalog,
  availableHunters: readonly string[],
): ProtocolContextCatalog {
  const available = uniqueStrings(availableHunters);
  const units = catalog.units.map((contextUnit) => {
    if (
      contextUnit.consumer !== 'provider' ||
      contextUnit.hunters.length === 0 ||
      !['hunter-assignment', 'specific-check'].includes(contextUnit.kind) ||
      contextUnit.hunters.some((hunter) =>
        available.some((activeHunter) => hunterAssignmentMatches([hunter], activeHunter))
      )
    ) {
      return contextUnit;
    }
    return { ...contextUnit, consumer: 'manual' as const };
  });
  const canonicalUnits = units.map(({ content, ...metadata }) => ({
    ...metadata,
    contentSha256: sha256(content),
  }));
  return {
    ...catalog,
    catalogSha256: sha256(stableJson(canonicalUnits)),
    units,
  };
}

function localProfileReference(reference: string): string | null {
  if (/^[a-z][a-z0-9+.-]*:/iu.test(reference)) return null;
  const normalized = normalizeProtocolRoutingPath(reference);
  return normalized || null;
}

function localProfileReferences(references: readonly string[]): string[] {
  return uniqueStrings(references.flatMap((reference) => {
    const local = localProfileReference(reference);
    return local ? [local] : [];
  }));
}

/** Provider-facing legacy profile view for an explicit source scope. */
export function scopeProtocolMatchForProvider(
  match: ProtocolMatch,
  allowedFiles: readonly string[],
): ProtocolMatch {
  const allowed = new Set(allowedFiles.map(normalizeProtocolRoutingPath).filter(Boolean));
  const inScope = (paths: readonly string[] | undefined): boolean => {
    if (!paths || paths.length === 0) return true;
    return paths.map(normalizeProtocolRoutingPath).some((path) => allowed.has(path));
  };
  const entry = match.entry;
  const filesBySpecificCheck = new Map<string, string[]>();
  for (const check of entry.specificChecks ?? []) {
    if (typeof check === 'string' || !check.id) continue;
    filesBySpecificCheck.set(check.id, uniqueStrings(check.targetFiles ?? []));
  }
  const specificChecks = (entry.specificChecks ?? []).filter((check) =>
    typeof check === 'string' || inScope(check.targetFiles)
  );
  const allCheckIds = new Set((entry.specificChecks ?? []).flatMap((check) =>
    typeof check === 'string' || !check.id ? [] : [check.id]
  ));
  const retainedCheckIds = new Set(specificChecks.flatMap((check) =>
    typeof check === 'string' || !check.id ? [] : [check.id]
  ));
  const sourceClaimInScope = (
    reference: string,
    additionalReferences: readonly string[] = [],
    verificationIds: readonly string[] = [],
  ): boolean => {
    const paths = [
      ...localProfileReferences([reference, ...additionalReferences]),
      ...verificationIds.flatMap((checkId) => filesBySpecificCheck.get(checkId) ?? []),
    ];
    return inScope(paths);
  };
  return {
    ...match,
    entry: {
      ...entry,
      aggressiveSearchAreas: (entry.aggressiveSearchAreas ?? []).filter((area) =>
        allowed.has(normalizeProtocolRoutingPath(area.file))
      ),
      criticalFlows: (entry.criticalFlows ?? []).filter((flow) => inScope(flow.targetFiles)),
      specificChecks,
      hunterAssignments: (entry.hunterAssignments ?? []).map((assignment) => ({
        ...assignment,
        ...(assignment.checkIds ? {
          checkIds: coerceStringArray(assignment.checkIds).filter((id) =>
            !allCheckIds.has(id) || retainedCheckIds.has(id)
          ),
        } : {}),
      })),
      knownIssueClaims: (entry.knownIssueClaims ?? []).filter((claim) =>
        sourceClaimInScope(claim.source.reference)
      ),
      intendedDesignClaims: (entry.intendedDesignClaims ?? []).filter((claim) =>
        sourceClaimInScope(
          claim.source.reference,
          claim.source.additionalReferences,
          claim.verifyAgainst,
        )
      ),
      executableProbes: (entry.executableProbes ?? []).filter((probe) =>
        inScope(probe.targetFiles)
      ),
    },
  };
}

function candidateText(candidate: ProtocolRoutingCandidate): string {
  return [candidate.type, candidate.actor, candidate.invariant, candidate.invariantTargetId, candidate.rootCause, candidate.impactAsset, candidate.hypothesis]
    .filter(Boolean).join(' ').toLowerCase();
}

function candidateMatchesUnit(
  contextUnit: ProtocolContextUnit,
  candidate: ProtocolRoutingCandidate,
): boolean {
  const candidateFile = normalizeProtocolRoutingPath(candidate.file);
  if (candidateFile && contextUnit.files.includes(candidateFile)) return true;
  const candidateFunctions = new Set(protocolRoutingFunctionAliases(candidate.function));
  if (intersects(contextUnit.functions, candidateFunctions)) return true;
  const text = candidateText(candidate);
  if (contextUnit.claimIds.some((id) => text.includes(id.toLowerCase()))) return true;
  const candidateTerms = new Set(terms([text]));
  const keywordHits = contextUnit.keywords.filter((word) => candidateTerms.has(word));
  // A single generic word is not enough to re-inflate a later-round prompt.
  // One unusually distinctive identifier may match alone; ordinary language
  // requires two exact normalized terms.
  return keywordHits.some((word) => word.length >= 12) || keywordHits.length >= 2;
}

function intersects(left: readonly string[], right: ReadonlySet<string>): boolean {
  return left.some((value) => right.has(value));
}

function stableSectionForKind(kind: ProtocolContextUnitKind): keyof ProtocolContextProjection['stableLayers'] {
  if (MANDATORY_CONTEXT_KINDS.has(kind)) return 'core';
  if (kind === 'hunter-assignment' || kind === 'entry-point') return 'assignment';
  if (['search-area', 'critical-flow', 'specific-check'].includes(kind)) return 'surface';
  return 'claim';
}

function renderStableSection(
  section: keyof ProtocolContextProjection['stableLayers'],
  contents: readonly string[],
): string {
  return contents.length > 0
    ? `<protocol_context_projection layer="stable" section="${section}">\n${contents.join('\n')}\n</protocol_context_projection>`
    : '';
}

function broadHistoricalAllowed(
  contextUnit: ProtocolContextUnit,
  request: ProtocolContextRequest,
): boolean {
  if (!contextUnit.broadHistorical) return true;
  if (request.phase === 'validator' || request.hunter === 'adversarial') return true;
  return contextUnit.kind === 'composite-chain' &&
    (request.phase === 'meta' || META_HUNTERS.has(request.hunter ?? ''));
}

function hunterAssignmentMatches(unitHunters: readonly string[], hunter: string): boolean {
  if (unitHunters.includes(hunter)) return true;
  const chainAliases = new Set(['chain-hunter', 'path-hunter']);
  return chainAliases.has(hunter) && unitHunters.some((value) => chainAliases.has(value));
}

function matchUnit(
  contextUnit: ProtocolContextUnit,
  request: ProtocolContextRequest,
  activeCandidates: readonly ProtocolRoutingCandidate[],
): { reason: ProtocolContextSelectionReason; layer: 'stable' | 'variable' } | null {
  if (contextUnit.consumer !== 'provider') return null;
  if (MANDATORY_CONTEXT_KINDS.has(contextUnit.kind)) {
    return { reason: 'mandatory-core', layer: 'stable' };
  }
  const hunter = request.hunter ?? '';
  const isMeta = request.phase === 'meta' || META_HUNTERS.has(hunter);
  if (!broadHistoricalAllowed(contextUnit, request)) return null;
  if (contextUnit.kind === 'program-context' || contextUnit.kind === 'prior-audit-corpus' || contextUnit.kind === 'not-a-bug') {
    return request.phase === 'validator' || isMeta ? { reason: 'phase-fallback', layer: request.phase === 'validator' ? 'variable' : 'stable' } : null;
  }
  if (contextUnit.kind === 'entry-point' && (request.phase === 'validator' || isMeta)) {
    return { reason: 'phase-fallback', layer: 'stable' };
  }
  if (contextUnit.kind === 'critical-flow' && isMeta) {
    return { reason: 'phase-fallback', layer: 'stable' };
  }
  if (SYNTHESIS_CONTEXT_KINDS.has(contextUnit.kind) && (request.phase === 'validator' || isMeta)) {
    return { reason: 'phase-fallback', layer: request.phase === 'validator' ? 'variable' : 'stable' };
  }
  const requestedCheckIds = new Set(request.checkIds ?? []);
  const files = new Set((request.batchFiles ?? []).map(normalizeProtocolRoutingPath));
  const completeFiles = new Set((request.completeBatchFiles ?? request.batchFiles ?? []).map(normalizeProtocolRoutingPath));
  if (
    contextUnit.kind === 'specific-check' &&
    contextUnit.files.length > 0
  ) {
    const hunterEligible = contextUnit.hunters.length === 0 ||
      hunterAssignmentMatches(contextUnit.hunters, hunter);
    const completeBundle = contextUnit.files.every((file) => files.has(file) && completeFiles.has(file));
    if (
      hunterEligible &&
      completeBundle &&
      (
        requestedCheckIds.has(contextUnit.id) ||
        contextUnit.claimIds.some((id) => requestedCheckIds.has(id))
      )
    ) {
      return { reason: 'hunter-assignment', layer: 'stable' };
    }
    if (completeBundle) {
      for (const candidate of activeCandidates) {
        if (candidateMatchesUnit(contextUnit, candidate)) {
          return { reason: 'candidate-match', layer: 'variable' };
        }
      }
    }
    return null;
  }
  if (hunterAssignmentMatches(contextUnit.hunters, hunter)) {
    return { reason: 'hunter-assignment', layer: 'stable' };
  }
  if (contextUnit.kind === 'hunter-assignment') return null;
  if (intersects(contextUnit.files, files)) return { reason: 'file-match', layer: 'stable' };
  const functions = new Set((request.batchFunctions ?? []).flatMap(protocolRoutingFunctionAliases));
  if (intersects(contextUnit.functions, functions)) return { reason: 'function-match', layer: 'stable' };
  const surfaces = new Set((request.surfaces ?? []).map((value) => value.toLowerCase()));
  if (intersects(contextUnit.surfaces, surfaces)) return { reason: 'surface-match', layer: 'stable' };
  for (const candidate of activeCandidates) {
    if (candidateMatchesUnit(contextUnit, candidate)) {
      return { reason: 'candidate-match', layer: 'variable' };
    }
  }
  if (contextUnit.broadHistorical && broadHistoricalAllowed(contextUnit, request)) {
    return { reason: 'phase-fallback', layer: request.phase === 'validator' ? 'variable' : 'stable' };
  }
  return null;
}

export function projectProtocolContext(catalog: ProtocolContextCatalog, request: ProtocolContextRequest): ProtocolContextProjection {
  const activeCandidates = (request.candidates ?? []).filter((candidate) =>
    !candidate.status || !TERMINAL_CANDIDATE_STATUSES.has(candidate.status.toLowerCase()),
  );
  const terminalCandidates = (request.candidates ?? []).filter((candidate) =>
    Boolean(candidate.status && TERMINAL_CANDIDATE_STATUSES.has(candidate.status.toLowerCase())),
  );
  const selected: ProtocolContextSelection[] = [];
  const omitted: ProtocolContextOmission[] = [];
  const stable: Record<keyof ProtocolContextProjection['stableLayers'], string[]> = {
    core: [], assignment: [], surface: [], claim: [],
  };
  const variable: string[] = [];
  const emittedContentHashes = new Set<string>();
  for (const contextUnit of catalog.units) {
    if (contextUnit.consumer !== 'provider') {
      omitted.push({ unitId: contextUnit.id, reason: 'consumer-excluded' });
      continue;
    }
    const match = matchUnit(contextUnit, request, activeCandidates);
    if (!match) {
      const hunter = request.hunter ?? '';
      const laneExcluded = !broadHistoricalAllowed(contextUnit, request) ||
        (contextUnit.kind === 'hunter-assignment' && !hunterAssignmentMatches(contextUnit.hunters, hunter));
      omitted.push({
        unitId: contextUnit.id,
        reason: laneExcluded
          ? 'lane-excluded'
          : terminalCandidates.some((candidate) => candidateMatchesUnit(contextUnit, candidate))
          ? 'lifecycle-excluded'
          : 'no-routing-match',
      });
      continue;
    }
    const contentSha256 = sha256(contextUnit.content);
    const duplicateContent = emittedContentHashes.has(contentSha256);
    const bytes = duplicateContent ? 0 : Buffer.byteLength(contextUnit.content, 'utf8');
    selected.push({ unitId: contextUnit.id, reason: match.reason, bytes, layer: match.layer });
    if (duplicateContent) continue;
    emittedContentHashes.add(contentSha256);
    if (match.layer === 'stable') {
      stable[stableSectionForKind(contextUnit.kind)].push(contextUnit.content);
    } else {
      variable.push(contextUnit.content);
    }
  }
  const stableLayers = {
    core: renderStableSection('core', stable.core),
    assignment: renderStableSection('assignment', stable.assignment),
    surface: renderStableSection('surface', stable.surface),
    claim: renderStableSection('claim', stable.claim),
  };
  const stableContent = [stableLayers.core, stableLayers.assignment, stableLayers.surface, stableLayers.claim]
    .filter(Boolean)
    .join('\n');
  const variableContent = variable.length > 0 ? `<protocol_context_projection layer="variable">\n${variable.join('\n')}\n</protocol_context_projection>` : '';
  const stableRoutingInput = {
    phase: request.phase,
    hunter: request.hunter ?? null,
    batchFiles: [...new Set((request.batchFiles ?? []).map(normalizeProtocolRoutingPath))].sort(),
    completeBatchFiles: [...new Set((request.completeBatchFiles ?? request.batchFiles ?? []).map(normalizeProtocolRoutingPath))].sort(),
    batchFunctions: [...new Set((request.batchFunctions ?? []).flatMap(protocolRoutingFunctionAliases))].sort(),
    surfaces: [...new Set((request.surfaces ?? []).map((value) => value.toLowerCase()))].sort(),
    checkIds: [...new Set(request.checkIds ?? [])].sort(),
  };
  return {
    stableContent,
    stableLayers,
    variableContent,
    manifest: {
      schemaVersion: 1,
      selectorVersion: '1',
      profileId: catalog.profileId,
      profileSha256: catalog.profileSha256,
      catalogSha256: catalog.catalogSha256,
      stableRoutingKeySha256: sha256(stableJson(stableRoutingInput)),
      routingInputSha256: sha256(stableJson({
        ...stableRoutingInput,
        round: request.round ?? null,
        candidates: (request.candidates ?? [])
          .map((candidate) => ({
            id: candidate.id,
            status: candidate.status?.toLowerCase() ?? null,
            file: normalizeProtocolRoutingPath(candidate.file) || null,
            functions: protocolRoutingFunctionAliases(candidate.function).sort(),
            selectorFieldsSha256: sha256(stableJson({
              type: candidate.type ?? null,
              actor: candidate.actor ?? null,
              invariant: candidate.invariant ?? null,
              invariantTargetId: candidate.invariantTargetId ?? null,
              rootCause: candidate.rootCause ?? null,
              impactAsset: candidate.impactAsset ?? null,
              hypothesis: candidate.hypothesis ?? null,
            })),
          }))
          .sort((left, right) => left.id.localeCompare(right.id)),
      })),
      projectionSha256: sha256(`${stableContent}\0${variableContent}`),
      stableSha256: sha256(stableContent),
      variableSha256: sha256(variableContent),
      phase: request.phase,
      ...(request.hunter ? { hunter: request.hunter } : {}),
      ...(request.round !== undefined ? { round: request.round } : {}),
      stableBytes: Buffer.byteLength(stableContent, 'utf8'),
      variableBytes: Buffer.byteLength(variableContent, 'utf8'),
      selected,
      omitted,
    },
  };
}

export function bindProtocolContextPrompt(
  projection: ProtocolContextProjection,
  cacheablePrefix: string,
  promptBudget: PromptBudgetDecision,
): void {
  projection.manifest.promptBudget = promptBudget;
  projection.manifest.cacheablePrefixSha256 = sha256(cacheablePrefix);
  projection.manifest.cacheablePrefixBytes = Buffer.byteLength(cacheablePrefix, 'utf8');
}

export class ProtocolContextRoutingTracker {
  readonly catalog: ProtocolContextCatalog;
  private readonly budgetEstimator?: PromptBudgetEstimator;
  private readonly projections = new Map<string, ProtocolContextRoutingManifest>();
  private readonly deliveries = new Map<string, CallDelivery>();
  private readonly budgetBlockedWork = new Map<string, BudgetBlockedSourceWork>();
  private readonly deliveredSourceIntervals = new Map<string, readonly DeliveredSourceInterval[]>();
  private readonly deliveredLegacySourceIdentities = new Set<string>();
  private readonly accountingFailures = new Map<ProtocolContextAccountingResource, ProtocolContextAccountingFailure>();
  private deliveredSourceIntervalCount = 0;
  private recordedBudgetLimits?: { logicalCeilingTokens: number; admissionTargetTokens: number };
  private readonly recordedBudgetPolicies = new Map<string, PromptBudgetPolicy>();

  constructor(catalog: ProtocolContextCatalog, budgetEstimator?: PromptBudgetEstimator) {
    this.catalog = catalog;
    this.budgetEstimator = budgetEstimator;
  }

  recordProjection(callName: string, manifest: ProtocolContextRoutingManifest): void {
    if (manifest.catalogSha256 !== this.catalog.catalogSha256 || manifest.profileSha256 !== this.catalog.profileSha256) {
      throw new Error('protocol-context routing manifest does not bind to the active catalog/profile');
    }
    this.projections.set(callName, manifest);
  }

  /** Source-only current-run coverage; changed prompt obligations are tracked by manifests/units. */
  recordBudgetBlockedWork(input: BudgetBlockedSourceWork): boolean {
    const work = budgetBlockedSourceWorkSchema.parse(input);
    const alreadyDelivered = work.startOffset === undefined
      ? this.deliveredLegacySourceIdentities.has(sha256(stableJson(sourceWorkIdentity(work))))
      : this.deliveredSourceIntervals.get(sourceWorkFamily(work))?.some(([start, end]) =>
        start <= work.startOffset! && end >= work.endOffset!);
    if (alreadyDelivered) return true;
    const key = sha256(stableJson(work));
    if (!this.budgetBlockedWork.has(key) && this.budgetBlockedWork.size >= ACCOUNTING_CAPACITY_LIMITS['blocked-source-work']) {
      this.recordAccountingFailure({ code: 'capacity-exceeded', resource: 'blocked-source-work', limit: 10_000 });
      return false;
    }
    this.budgetBlockedWork.set(key, work);
    return true;
  }

  /** Fixed, content-free diagnostics; first failure per resource is sticky for this run. */
  recordAccountingFailure(failure: ProtocolContextAccountingFailure): void {
    if (this.accountingFailures.has(failure.resource)) return;
    if (failure.code === 'invalid-metadata' && failure.resource === 'delivered-source-intervals') {
      this.accountingFailures.set(failure.resource, { code: failure.code, resource: failure.resource });
    } else if (failure.code === 'capacity-exceeded' && Object.hasOwn(ACCOUNTING_CAPACITY_LIMITS, failure.resource)) {
      this.accountingFailures.set(failure.resource, { code: failure.code, resource: failure.resource,
        limit: ACCOUNTING_CAPACITY_LIMITS[failure.resource] });
    }
  }

  /** Aggregate terminal preflight/final admission metadata, never transient prompt components. */
  recordBudgetDecision(decision: PromptBudgetDecision): boolean {
    const logicalCeilingTokens = tokenCountSchema.parse(decision.logicalCeilingTokens);
    const admissionTargetTokens = nonnegativeTokenCountSchema.parse(decision.admissionTargetTokens);
    if (admissionTargetTokens > logicalCeilingTokens) throw new Error('invalid prompt budget decision limits');
    const policy = decision.policy ? promptBudgetPolicySchema.parse(decision.policy) : undefined;
    if (policy && (policy.logicalCeilingTokens !== logicalCeilingTokens || policy.admissionTargetTokens !== admissionTargetTokens)) {
      throw new Error('prompt budget decision limits do not match policy');
    }
    const policyKey = policy ? sha256(stableJson(policy)) : undefined;
    if (policyKey && !this.recordedBudgetPolicies.has(policyKey) && this.recordedBudgetPolicies.size >= MAX_RECORDED_BUDGET_POLICIES) {
      this.recordAccountingFailure({ code: 'capacity-exceeded', resource: 'prompt-budget-policies', limit: MAX_RECORDED_BUDGET_POLICIES });
      return false;
    }
    if (policy && policyKey) this.recordedBudgetPolicies.set(policyKey, policy);
    this.recordedBudgetLimits = {
      logicalCeilingTokens: Math.min(logicalCeilingTokens, this.recordedBudgetLimits?.logicalCeilingTokens ?? logicalCeilingTokens),
      admissionTargetTokens: Math.min(admissionTargetTokens, this.recordedBudgetLimits?.admissionTargetTokens ?? admissionTargetTokens),
    };
    return true;
  }

  /** Call only after consumable output, not after admission or a failed provider attempt. */
  recordBudgetWorkDelivered(input: BudgetSourceWorkIdentity): boolean {
    const identity = budgetSourceWorkIdentitySchema.parse(input);
    if (identity.startOffset === undefined) {
      // Older callers lack offsets: never infer coverage from line overlap.
      const key = stableJson(sourceWorkIdentity(identity));
      const keyHash = sha256(key);
      if (!this.deliveredLegacySourceIdentities.has(keyHash) &&
          this.deliveredLegacySourceIdentities.size >= ACCOUNTING_CAPACITY_LIMITS['legacy-source-deliveries']) {
        this.recordAccountingFailure({ code: 'capacity-exceeded', resource: 'legacy-source-deliveries', limit: 10_000 });
        return false;
      }
      this.deliveredLegacySourceIdentities.add(keyHash);
      for (const [blockedKey, work] of this.budgetBlockedWork) {
        if (stableJson(sourceWorkIdentity(work)) === key) this.budgetBlockedWork.delete(blockedKey);
      }
      return true;
    }
    const family = sourceWorkFamily(identity);
    const previous = this.deliveredSourceIntervals.get(family) ?? [];
    const intervals = mergeSourceIntervals([...previous, [identity.startOffset, identity.endOffset!]]);
    const count = this.deliveredSourceIntervalCount - previous.length + intervals.length;
    if (count > MAX_BUDGET_DELIVERED_INTERVALS) {
      this.recordAccountingFailure({ code: 'capacity-exceeded', resource: 'delivered-source-intervals', limit: MAX_BUDGET_DELIVERED_INTERVALS });
      return false;
    }
    this.deliveredSourceIntervals.set(family, intervals);
    this.deliveredSourceIntervalCount = count;
    for (const [blockedKey, work] of this.budgetBlockedWork) {
      if (work.startOffset === undefined || sourceWorkFamily(work) !== family) continue;
      if (intervals.some(([start, end]) => start <= work.startOffset! && end >= work.endOffset!)) {
        this.budgetBlockedWork.delete(blockedKey);
      }
    }
    return true;
  }

  recordOutcome(callName: string, outputStatus: string, acceptedArtifacts: number): void {
    const ordinarySuccess = outputStatus === 'ok' ||
      (outputStatus === 'partial-invalid' && acceptedArtifacts > 0);
    const consumedSalvage = acceptedArtifacts > 0 && ['provider-failure', 'content-filter'].includes(outputStatus);
    this.deliveries.set(callName, {
      delivered: ordinarySuccess || consumedSalvage,
      degraded: !ordinarySuccess,
    });
  }

  coverage(): ProtocolContextRoutingCoverage {
    this.budgetEstimator?.flushCalibration();
    for (const manifest of this.projections.values()) {
      if (manifest.promptBudget) this.recordBudgetDecision(manifest.promptBudget);
    }
    const unitCoverage = this.catalog.units.map<ProtocolContextUnitCoverage>((contextUnit) => {
      if (contextUnit.consumer === 'deterministic') {
        return { unitId: contextUnit.id, disposition: 'deterministic-consumer', selectedCallNames: [], deliveredCallNames: [], degradedCallNames: [], omissionReasons: ['consumer-excluded'] };
      }
      if (contextUnit.consumer === 'manual') {
        return { unitId: contextUnit.id, disposition: 'manual-only', selectedCallNames: [], deliveredCallNames: [], degradedCallNames: [], omissionReasons: ['consumer-excluded'] };
      }
      const selectedCallNames: string[] = [];
      const deliveredCallNames: string[] = [];
      const degradedCallNames: string[] = [];
      let budgetRejectedCalls = 0;
      const omissionReasons = new Set<ProtocolContextSelectionReason>();
      for (const [callName, manifest] of this.projections) {
        if (manifest.selected.some((selection) => selection.unitId === contextUnit.id)) {
          selectedCallNames.push(callName);
          if (manifest.promptBudget?.admitted === false) {
            budgetRejectedCalls++;
            continue;
          }
          const delivery = this.deliveries.get(callName);
          if (delivery?.delivered) deliveredCallNames.push(callName);
          if (delivery?.degraded) degradedCallNames.push(callName);
        }
        manifest.omitted.filter((omission) => omission.unitId === contextUnit.id).forEach((omission) => omissionReasons.add(omission.reason));
      }
      if (selectedCallNames.length === 0 && omissionReasons.size === 0) {
        omissionReasons.add('no-projection');
      }
      const disposition: ProtocolContextTerminalDisposition = deliveredCallNames.length > 0
        ? 'delivered'
        : selectedCallNames.length > 0
          ? budgetRejectedCalls === selectedCallNames.length ? 'budget-rejected-only' : 'failed-delivery-only'
          : 'never-routed';
      return { unitId: contextUnit.id, disposition, selectedCallNames, deliveredCallNames, degradedCallNames, omissionReasons: [...omissionReasons].sort() };
    });
    const providerUnits = this.catalog.units.filter((contextUnit) => contextUnit.consumer === 'provider');
    const metadataBound = providerUnits.filter((contextUnit) =>
      MANDATORY_CONTEXT_KINDS.has(contextUnit.kind) ||
      SYNTHESIS_CONTEXT_KINDS.has(contextUnit.kind) ||
      contextUnit.hunters.length > 0 ||
      contextUnit.surfaces.length > 0 ||
      contextUnit.files.length > 0 ||
      contextUnit.functions.length > 0 ||
      contextUnit.claimIds.length > 0 ||
      contextUnit.broadHistorical,
    ).length;
    const count = (disposition: ProtocolContextTerminalDisposition) => unitCoverage.filter((value) => value.disposition === disposition).length;
    const budgetBasis = this.recordedBudgetLimits ? [this.recordedBudgetLimits]
      : this.budgetEstimator ? [this.budgetEstimator.decision([])] : [];
    return {
      schemaVersion: 1,
      profileId: this.catalog.profileId,
      profileSha256: this.catalog.profileSha256,
      catalogSha256: this.catalog.catalogSha256,
      totalUnits: unitCoverage.length,
      delivered: count('delivered'),
      failedDeliveryOnly: count('failed-delivery-only'),
      budgetRejectedOnly: count('budget-rejected-only'),
      budgetBlockedWork: [...this.budgetBlockedWork.entries()].sort(([left], [right]) => left.localeCompare(right))
        .map(([, work]) => ({ ...work })),
      accountingFailures: [...this.accountingFailures.entries()].sort(([left], [right]) => left.localeCompare(right))
        .map(([, failure]) => ({ ...failure })),
      neverRouted: count('never-routed'),
      deterministicConsumer: count('deterministic-consumer'),
      manualOnly: count('manual-only'),
      routingMetadataCoverage: providerUnits.length > 0 ? metadataBound / providerUnits.length : 1,
      ...(budgetBasis.length > 0 ? {
        promptBudget: {
          estimatorVersion: '1' as const,
          logicalCeilingTokens: Math.min(...budgetBasis.map((decision) => decision.logicalCeilingTokens)),
          admissionTargetTokens: Math.min(...budgetBasis.map((decision) => decision.admissionTargetTokens)),
          calibrationSamples: this.budgetEstimator?.calibrationSamples() ?? [],
          ...(this.recordedBudgetPolicies.size > 0 ? {
            policies: [...this.recordedBudgetPolicies.entries()].sort(([a], [b]) => a.localeCompare(b))
              .map(([, policy]) => ({ ...policy, provenance: { ...policy.provenance } })),
          } : {}),
        },
      } : {}),
      projections: [...this.projections.entries()]
        .sort(([left], [right]) => left.localeCompare(right))
        .map(([callName, manifest]) => ({ callName, manifest })),
      units: unitCoverage,
    };
  }
}
