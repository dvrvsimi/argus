/**
 * Immutable observation instrumentation for PoC harnesses (roadmap §6.4).
 *
 * The generated Foundry harness is split into two trust zones:
 *
 *   - IMMUTABLE wrapper — fork setup, pre/post observations, assertion IDs,
 *     and structured `argusobs_*` events. Generated here from declared
 *     {@link ObservationSpec}s; the model never writes it.
 *   - EDITABLE sections — clearly delimited `ARGUS EDITABLE SECTION <i>`
 *     regions the model fills with target-specific setup + action sequence.
 *
 * Compiler/trace repair rounds re-extract ONLY the editable sections from the
 * model's output and splice them into a freshly rendered wrapper
 * ({@link extractEditableSections} + {@link injectEditableSections}), so a
 * repair round structurally cannot alter fork setup, observations, or
 * assertions.
 *
 * Assertion policy (§6.4): only strict-change evidence counts. The 'equals'
 * relation is a zero-delta equality form and is rejected outright, and
 * approximate-equality assertions never qualify as strict-change proof (see
 * findClaimBoundPoCObservation in poc-generator).
 */

import { createHash } from 'crypto';

/** Emitted exactly once after every immutable observation assertion passes. */
export const ARGUS_WRAPPER_COMPLETE = 'argus_wrapper_complete';

// ─── ObservationSpec (roadmap §6.4) ─────────────────────────────────────────

export type ObservationSubjectRole = 'attacker' | 'victim' | 'protocol' | 'target';

export type ObservationMetric =
  | 'erc20-balance'
  | 'native-balance'
  | 'storage-getter'
  | 'total-assets'
  | 'total-liabilities'
  | 'nonce'
  | 'reentry-count'
  | 'return-value'
  | 'revert-selector'
  | 'event'
  | 'authorization-result';

export type ObservationRelation =
  | 'increase'
  | 'decrease'
  | 'changed'
  | 'equals'
  | 'not-equals'
  | 'unexpected-success'
  | 'panic-selector'
  | 'invariant-deficit';

export interface ObservationSpec {
  /** Stable assertion/event identity, surfaced as `ARGUS:<id>`. */
  id: string;
  subjectRole: ObservationSubjectRole;
  /** Address literal or template-level subject expression override. */
  subjectAddress?: string;
  /** ERC-20 asset for erc20-balance observations. */
  assetAddress?: string;
  metric: ObservationMetric;
  relation: ObservationRelation;
  minimumMagnitude?: bigint;
  claimComponent: 'sink' | 'affected-asset' | 'broken-invariant';
}

/**
 * Metrics/relations the immutable wrapper can instrument as pre/post state
 * reads. Action-bound shapes (return-value, revert-selector, event,
 * authorization-result) and caller-parameterized getters (storage-getter,
 * nonce) are legitimate ObservationSpec values for evidence modeling, but
 * cannot be codegen'd as context-free pre/post state — they are rejected at
 * validation rather than silently mis-instrumented.
 */
const RENDERABLE_METRICS: ReadonlySet<ObservationMetric> = new Set([
  'erc20-balance',
  'native-balance',
  'total-assets',
  'total-liabilities',
  'reentry-count',
]);

const RENDERABLE_RELATIONS: ReadonlySet<ObservationRelation> = new Set([
  'increase',
  'decrease',
  'changed',
  'not-equals',
  'invariant-deficit',
]);

/**
 * Validate specs before harness generation. Returns a failure reason or null.
 * Rejects: empty/duplicate ids, metrics/relations the wrapper cannot render,
 * non-positive magnitudes, and — always — the zero-delta equality form.
 */
export function validateObservationSpecs(specs: readonly ObservationSpec[]): string | null {
  const seen = new Set<string>();
  for (const spec of specs) {
    if (!spec.id.trim()) return 'ObservationSpec id must not be empty';
    if (seen.has(spec.id)) return `Duplicate ObservationSpec id ${JSON.stringify(spec.id)}`;
    seen.add(spec.id);
    if (spec.relation === 'equals') {
      // §6.4: zero-delta equality (assertEq(after, before)) proves nothing.
      return `ObservationSpec ${JSON.stringify(spec.id)} uses the zero-delta equality form ('equals'), which cannot evidence a strict state change`;
    }
    if (!RENDERABLE_RELATIONS.has(spec.relation)) {
      return `ObservationSpec ${JSON.stringify(spec.id)} relation '${spec.relation}' is not a pre/post state relation the immutable wrapper can assert`;
    }
    if (!RENDERABLE_METRICS.has(spec.metric)) {
      return `ObservationSpec ${JSON.stringify(spec.id)} metric '${spec.metric}' is action-bound or parameterized; the immutable wrapper renders only: ${[...RENDERABLE_METRICS].join(', ')}`;
    }
    if (spec.metric === 'erc20-balance' && !spec.assetAddress) {
      return `ObservationSpec ${JSON.stringify(spec.id)} (erc20-balance) requires assetAddress`;
    }
    if (spec.minimumMagnitude !== undefined && spec.minimumMagnitude <= 0n) {
      return `ObservationSpec ${JSON.stringify(spec.id)} has a non-positive minimumMagnitude`;
    }
  }
  return null;
}

// ─── Spec derivation from a finding ─────────────────────────────────────────

// Mirrors the token heuristic in buildTemplateParams / fork-identity.
const ASSET_NAME_PATTERN = /token|erc20|usdc|usdt|dai|weth|wbtc/i;

interface ObservationFindingShape {
  type: string;
  brokenAssumption: string;
  exploit_path: {
    sink_operation: string;
    data_flow: Array<{ state_change: string }>;
  };
}

function observationClaimText(finding: ObservationFindingShape): string {
  return [
    finding.type,
    finding.brokenAssumption,
    finding.exploit_path.sink_operation,
    ...finding.exploit_path.data_flow.map((step) => step.state_change),
  ].join(' ').toLowerCase();
}

/**
 * True when the claimed positive evidence is an action reverting/failing.
 * A failed generated test cannot be used as negative evidence for these
 * findings: the revert is the observation the PoC must prove.
 */
export function findingExpectsRevert(finding: ObservationFindingShape): boolean {
  const claimText = observationClaimText(finding);
  return /\b(?:denial[ -]of[ -]service|dos|revert(?:s|ed|ing)?|freeze|frozen|liveness|unavailable|unusable|transactions? fail(?:s|ed|ing)?)\b/.test(claimText);
}

/**
 * Derive the observation plan for a finding: what the immutable harness
 * measures before/after the model's exploit action sequence.
 *
 *   - reentrancy claims     → attacker reentry-count increase (paired with
 *                             nested-call trace validation by the generator);
 *   - explicit asset-gain claims → attacker ERC-20/native balance increase;
 *   - unsupported/action-bound shapes → no plan. The caller records an
 *                             inconclusive result instead of inventing an
 *                             unrelated balance predicate.
 */
export function observationSpecsForFinding(
  finding: ObservationFindingShape,
  config: { addresses: Record<string, string> },
): ObservationSpec[] {
  const claimText = observationClaimText(finding);

  if (/reentran/.test(claimText)) {
    return [{
      id: 'reentry-count-attacker',
      subjectRole: 'attacker',
      metric: 'reentry-count',
      relation: 'increase',
      claimComponent: 'broken-invariant',
    }];
  }

  // Expected-revert/DoS findings need an action-bound revert-selector oracle,
  // which this pre/post wrapper does not yet render. Never invert them into an
  // attacker-balance assertion.
  if (findingExpectsRevert(finding)) return [];

  const tokens = Object.entries(config.addresses).filter(([name]) => ASSET_NAME_PATTERN.test(name));
  const explicitAttackerGain = /\b(?:attacker|caller|recipient|unauthori[sz]ed)\b/.test(claimText) &&
    /\b(?:gain|profit|drain|steal|stolen|theft|extract|withdraw|transfer|mint|claim|receive)\w*\b/.test(claimText);
  if (explicitAttackerGain && tokens.length === 1) {
    return tokens.map(([name, address]) => ({
      id: `erc20-balance-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-attacker`,
      subjectRole: 'attacker' as const,
      assetAddress: address,
      metric: 'erc20-balance' as const,
      relation: 'increase' as const,
      claimComponent: 'affected-asset' as const,
    }));
  }

  if (explicitAttackerGain && /\b(?:eth|ether|native (?:asset|currency|token)|wei)\b/.test(claimText)) {
    return [{
      id: 'native-balance-attacker',
      subjectRole: 'attacker',
      metric: 'native-balance',
      relation: 'increase',
      claimComponent: 'affected-asset',
    }];
  }

  return [];
}

// ─── Harness codegen ────────────────────────────────────────────────────────

/**
 * How a template addresses each subject role. Templates pass their concrete
 * expressions (e.g. generic: attacker = address(this); reentrancy: attacker =
 * address(attacker)); spec.subjectAddress wins when set.
 */
export type SubjectExpressions = Partial<Record<ObservationSubjectRole, string>>;

export interface ObservationRenderContext {
  subjects: SubjectExpressions;
  /**
   * Expression exposing the attacker's reentry counter (reentrancy template
   * only, e.g. `attacker.reentryCount()`). Required to render reentry-count.
   */
  reentryCounterExpression?: string;
}

function sanitizeIdentifier(id: string): string {
  return id.replace(/[^A-Za-z0-9_]/g, '_');
}

function metricExpression(
  spec: ObservationSpec,
  context: ObservationRenderContext,
): string {
  const subject = spec.subjectAddress ?? context.subjects[spec.subjectRole] ?? 'address(this)';
  switch (spec.metric) {
    case 'erc20-balance':
      return `IERC20(${spec.assetAddress}).balanceOf(${subject})`;
    case 'native-balance':
      return `address(${subject}).balance`;
    case 'total-assets':
      return `IArgusTotals(${subject}).totalAssets()`;
    case 'total-liabilities':
      return `IArgusTotals(${subject}).totalLiabilities()`;
    case 'reentry-count':
      return context.reentryCounterExpression ?? 'attacker.reentryCount()';
    default:
      // validateObservationSpecs rejects these before rendering.
      throw new Error(`metric '${spec.metric}' is not renderable as a pre/post state observation`);
  }
}

/** True when any rendered spec needs the IArgusTotals interface declaration. */
export function needsTotalsInterface(specs: readonly ObservationSpec[]): boolean {
  return specs.some((spec) => spec.metric === 'total-assets' || spec.metric === 'total-liabilities');
}

/** Pre/post capture lines for the immutable wrapper (8-space indented). */
export function renderObservationCapture(
  specs: readonly ObservationSpec[],
  phase: 'before' | 'after',
  context: ObservationRenderContext,
): string {
  return specs
    .map((spec, index) =>
      `        uint256 __argus_obs${index}_${phase} = ${metricExpression(spec, context)};`,
    )
    .join('\n');
}

/**
 * Assertion + structured-event lines for the immutable wrapper. Assertions
 * carry the `ARGUS:<id>` identity; `argusobs_<id>_{before,after}` events let
 * the execution-proof builder recover runtime observations from forge output.
 */
export function renderObservationAssertions(specs: readonly ObservationSpec[]): string {
  const lines: string[] = [];
  specs.forEach((spec, index) => {
    const before = `__argus_obs${index}_before`;
    const after = `__argus_obs${index}_after`;
    const label = `ARGUS:${spec.id}`;
    switch (spec.relation) {
      case 'increase':
        lines.push(`        assertGt(${after}, ${before}, "${label}: expected increase");`);
        if (spec.minimumMagnitude !== undefined) {
          lines.push(`        assertGe(${after} - ${before}, ${spec.minimumMagnitude}, "${label}: minimum magnitude");`);
        }
        break;
      case 'decrease':
        lines.push(`        assertLt(${after}, ${before}, "${label}: expected decrease");`);
        if (spec.minimumMagnitude !== undefined) {
          lines.push(`        assertGe(${before} - ${after}, ${spec.minimumMagnitude}, "${label}: minimum magnitude");`);
        }
        break;
      case 'invariant-deficit':
        lines.push(`        assertLt(${after}, ${before}, "${label}: invariant deficit (assets below liabilities)");`);
        if (spec.minimumMagnitude !== undefined) {
          lines.push(`        assertGe(${before} - ${after}, ${spec.minimumMagnitude}, "${label}: minimum deficit");`);
        }
        break;
      case 'changed':
      case 'not-equals':
        lines.push(`        assertTrue(${after} != ${before}, "${label}: expected a state change");`);
        break;
      default:
        // validateObservationSpecs rejects these before rendering.
        throw new Error(`relation '${spec.relation}' is not renderable as a strict-change assertion`);
    }
    const eventId = sanitizeIdentifier(spec.id);
    lines.push(`        emit log_named_int("argusobs_${eventId}_before", int256(${before}));`);
    lines.push(`        emit log_named_int("argusobs_${eventId}_after", int256(${after}));`);
  });
  return lines.join('\n');
}

/** Immutable end-of-wrapper marker used to reject early-return/spoofed traces. */
export function renderObservationCompletion(): string {
  return `        emit log("${ARGUS_WRAPPER_COMPLETE}");`;
}

// ─── Editable sections ──────────────────────────────────────────────────────

export function editableSectionBegin(index: number): string {
  return `// ==== ARGUS EDITABLE SECTION ${index} BEGIN ====`;
}

export function editableSectionEnd(index: number): string {
  return `// ==== ARGUS EDITABLE SECTION ${index} END ====`;
}

const SECTION_PATTERN =
  /\/\/ ==== ARGUS EDITABLE SECTION (\d+) BEGIN ====\n([\s\S]*?)\n[ \t]*\/\/ ==== ARGUS EDITABLE SECTION \1 END ====/g;

/**
 * Extract the model-editable sections from a generated/repaired source.
 * Returns null when markers are missing, unbalanced, or duplicated — callers
 * treat that as a failed generation/repair round, never as editable content.
 */
export function extractEditableSections(source: string): Map<number, string> | null {
  const sections = new Map<number, string>();
  SECTION_PATTERN.lastIndex = 0;
  let match: RegExpExecArray | null;
  let count = 0;
  while ((match = SECTION_PATTERN.exec(source))) {
    const index = Number.parseInt(match[1], 10);
    if (sections.has(index)) return null;
    sections.set(index, match[2]);
    count++;
  }
  // A lone BEGIN/END marker means the model mangled the delimiters.
  if (count === 0 && /ARGUS EDITABLE SECTION/.test(source)) return null;
  return count > 0 ? sections : null;
}

/**
 * Regenerate the harness around model-supplied editable content: the wrapper
 * comes from the freshly rendered template, so immutable sections (fork
 * setup, observations, assertions) are restored verbatim regardless of what
 * the model returned. Returns null when the editable set does not exactly
 * cover the template's regions.
 */
export function injectEditableSections(
  template: string,
  sections: ReadonlyMap<number, string>,
): string | null {
  const expected = extractEditableSections(template);
  if (!expected) return null;
  for (const index of expected.keys()) {
    if (!sections.has(index)) return null;
  }
  for (const index of sections.keys()) {
    if (!expected.has(index)) return null;
  }
  SECTION_PATTERN.lastIndex = 0;
  return template.replace(
    SECTION_PATTERN,
    (_whole, indexText: string) => {
      const index = Number.parseInt(indexText, 10);
      const content = sections.get(index) ?? '';
      return `${editableSectionBegin(index)}\n${content}\n        ${editableSectionEnd(index)}`;
    },
  );
}

/**
 * Identity hash of the immutable harness: the template with every editable
 * region blanked. Two runs share a harness identity exactly when their
 * wrapper (fork setup, observations, assertions) is byte-identical.
 */
export function harnessIdentityHash(template: string): string {
  const blanked = new Map<number, string>();
  const expected = extractEditableSections(template);
  if (expected) for (const index of expected.keys()) blanked.set(index, '');
  const normalized = expected ? injectEditableSections(template, blanked) : null;
  return createHash('sha256').update(normalized ?? template).digest('hex');
}

// ─── Runtime observation recovery ───────────────────────────────────────────

export interface ParsedRuntimeObservation {
  id: string;
  metric: ObservationMetric;
  subject: string;
  before: string;
  after: string;
  delta: string;
  claimComponent: ObservationSpec['claimComponent'];
}

/**
 * Recover runtime observations from forge output via the wrapper's
 * `argusobs_<id>_{before,after}` events. Only specs with BOTH phases logged
 * produce an observation.
 */
export function parseRuntimeObservations(
  output: string,
  specs: readonly ObservationSpec[],
  context: ObservationRenderContext = { subjects: {} },
): ParsedRuntimeObservation[] {
  const values = new Map<string, { before: string[]; after: string[] }>();
  // Foundry prints log_named_int entries on their own indented line. Do not
  // accept marker-shaped substrings embedded in arbitrary trace/console text.
  const pattern = /^[ \t]*argusobs_([A-Za-z0-9_]+)_(before|after):[ \t]*(-?\d+)[ \t]*$/gm;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(output))) {
    const entry = values.get(match[1]) ?? { before: [], after: [] };
    entry[match[2] as 'before' | 'after'].push(match[3]);
    values.set(match[1], entry);
  }
  const observations: ParsedRuntimeObservation[] = [];
  for (const spec of specs) {
    const entry = values.get(sanitizeIdentifier(spec.id));
    // Editable code can emit forge-std log events too. Requiring exactly one
    // wrapper-owned value per phase makes duplicates a proof-integrity
    // failure instead of letting the last spoofed value win.
    if (!entry || entry.before.length !== 1 || entry.after.length !== 1) continue;
    const before = BigInt(entry.before[0]);
    const after = BigInt(entry.after[0]);
    const relationSatisfied = spec.relation === 'increase'
      ? after > before
      : spec.relation === 'decrease' || spec.relation === 'invariant-deficit'
        ? after < before
        : after !== before;
    if (!relationSatisfied) continue;
    const magnitude = after >= before ? after - before : before - after;
    if (spec.minimumMagnitude !== undefined && magnitude < spec.minimumMagnitude) continue;
    observations.push({
      id: spec.id,
      metric: spec.metric,
      subject: spec.subjectAddress ?? context.subjects[spec.subjectRole] ?? spec.subjectRole,
      before: before.toString(),
      after: after.toString(),
      delta: (after - before).toString(),
      claimComponent: spec.claimComponent,
    });
  }
  return observations;
}

/** True only for the one wrapper-owned completion line. Duplicates fail. */
export function hasUniqueWrapperCompletion(output: string): boolean {
  const pattern = new RegExp(`^[ \\t]*${ARGUS_WRAPPER_COMPLETE}[ \\t]*$`, 'gm');
  return [...output.matchAll(pattern)].length === 1;
}
