/**
 * Phase 5: Hunter coordination.
 *
 * Architecture:
 *   - System prompt: loaded byte-for-byte from tuned .md files
 *   - User prompt: structured audit context + batched source code
 *   - Batching: 400K char max per batch, files never split
 *
 * Progressive rounds:
 *   Round 1: Fresh sweep, base effort
 *   Round 2: Prior findings+rejections injected, effort escalated
 *   Round 3: Full cumulative context, max effort
 *
 * Sequential BY ROUND, parallel WITHIN a round.
 */

import { readFile } from 'fs/promises';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

import {
  resolveHunters,
  partitionHunters,
  batchFilesSemantically,
  formatBatchCode,
  buildRoundConfigs,
  formatPriorRoundContext,
  HUNTER_ROUNDS,
  type HunterConfig,
  type FileContent,
  type RoundConfig,
  type PriorFinding,
  type PriorRejection,
  type PriorCandidate,
} from './hunters.js';
import { buildPathHunterPreamble } from '../context/hunter-preamble.js';
import { type HunterType } from './hunters.js';
import type { CallGraph } from '../context/deterministic.js';
import {
  buildHunterSurfaceIntent,
  selectFilesForHunter,
} from '../context/surface-context.js';
import { agentCallAuto, type AgentCallResult } from '../engine/sdk-client.js';
import { getRouter } from '../providers/index.js';
import { CandidateSchema, FindingSchema, type RawCandidate, type RawFinding } from '../engine/tools.js';
import type { Tracer } from '../trace/tracer.js';
import type { AuditContext, FindingV2 } from '../types/index.js';
import { inferReasoningFromRawFinding } from '../reasoning/chains.js';
import { capSeverity } from '../memory/store.js';
import { citedGraphNodes } from '../verify/static-checks.js';
import { preserveForTrace } from '../trace/tracer.js';
import {
  matchesHistoricalExploitClass,
  matchNotABugRules,
  pickActiveMatch,
  citesAuthoritativeDocumentation,
} from '../verify/notabug-matcher.js';
import { coerceStringArray } from '../utils/coerce.js';

// ─── Chain-hunter prompt-wiring helpers ─────────────────────────────────────

/**
 * Directive injected ABOVE the legacy preamble when the relational
 * pre-flight failed or produced an empty graph. Tells the chain-hunter to
 * stop pretending the graph is ground truth and fall back to source-reading.
 */
export const RELATIONAL_UNAVAILABLE_DIRECTIVE =
  '<relational_context_unavailable>The relational graph was unavailable for this audit (pre-flight failed or produced an empty graph). Do NOT cite graph edges. Instead, read source files directly via the Read tool to trace cross-contract chains. Each chain step must cite a specific file:line, not a graph edge.</relational_context_unavailable>';

/**
 * Strip the legacy `<call_graph>` and `<state_dependencies>` XML blocks
 * from a hunter preamble. Used ONLY for chain-hunter/path-hunter dispatch
 * so they don't double-pay tokens for the same call-graph view they
 * already get via `<relational_context>`. The blocks are matched with
 * `[\s\S]` so newlines inside are consumed.
 *
 * Exported for unit-test access (D4 regression coverage).
 */
export function stripLegacyGraphBlocks(preamble: string): string {
  return preamble
    .replace(/<call_graph>[\s\S]*?<\/call_graph>\s*/g, '')
    .replace(/<state_dependencies>[\s\S]*?<\/state_dependencies>\s*/g, '');
}

/**
 * Build the chain-hunter's relational-graph-related prompt segment:
 * either the personalized `<relational_context>` slice (when the graph
 * is available) OR the `<relational_context_unavailable>` directive
 * (when the pre-flight failed). Used by the meta + single dispatch paths
 * and exposed for D3 regression coverage.
 *
 * Returns `{ directive, slice }` so callers can splice them into the
 * larger prompt with appropriate ordering. When the graph is unavailable,
 * `slice` is always empty so we never inject the misleading empty XML
 * envelope.
 */
export function buildChainHunterRelationalSegment(
  hunterType: string,
  context: AuditContext,
): { directive: string; slice: string } {
  const isChainOrPath = hunterType === 'chain-hunter' || hunterType === 'path-hunter';
  if (!isChainOrPath) {
    return {
      directive: '',
      slice: context.relationalContextByHunter?.[hunterType]?.injectionText ?? '',
    };
  }
  if (context.relationalAvailable === false) {
    return { directive: RELATIONAL_UNAVAILABLE_DIRECTIVE, slice: '' };
  }
  return {
    directive: '',
    slice: context.relationalContextByHunter?.[hunterType]?.injectionText ?? '',
  };
}

/**
 * Build the slot-graph hunter's `<slot_graph_hypotheses>` segment.
 *
 * Returns '' for all non-slot-graph hunters. For slot-graph: emits the
 * ranked hypothesis list as an XML block the prompt template knows how
 * to consume. When the static-analysis pre-flight didn't run or failed,
 * emits a fallback directive that tells the LLM to bail (it has no
 * structured input to judge).
 *
 * Each hypothesis is rendered with stable id, slot, write/read sites,
 * reentry flags, score, and the score-breakdown rules that fired. The
 * structured shape keeps the LLM in JUDGMENT mode (per the prompt's
 * design) rather than letting it invent pairs.
 */
export function buildSlotGraphSegment(
  hunterType: string,
  context: AuditContext,
): string {
  if (hunterType !== 'slot-graph') return '';
  const ctx = context.slotGraphContext;
  if (!ctx || context.slotGraphAvailable === false) {
    return [
      '<slot_graph_unavailable>',
      'The slot-graph pre-flight did not produce hypotheses for this run.',
      'You MUST return {"findings":[],"candidates":[]} — the slot-graph hunter',
      'has no work to do without structured input.',
      '</slot_graph_unavailable>',
    ].join('\n');
  }
  const lines: string[] = [];
  lines.push('<slot_graph_hypotheses>');
  lines.push(
    '<!-- Pre-computed by slither + heuristic ranker. Each H-NNN is ONE ' +
    'composite-attack hypothesis. Judge each independently per the prompt ' +
    'procedure. Do NOT invent additional pairs. -->',
  );
  ctx.hypotheses.forEach((h, idx) => {
    const tag = `H-${String(idx + 1).padStart(3, '0')}`;
    const flags: string[] = [];
    if (h.pair.reentrant) flags.push('reentrant');
    if (h.pair.viaCallback) flags.push('viaCallback');
    const flagStr = flags.length ? ` flags="${flags.join(',')}"` : '';
    lines.push(`<hypothesis id="${tag}" score="${h.score}"${flagStr}>`);
    lines.push(`  slot: ${h.pair.slotId}`);
    lines.push(
      `  write: ${h.pair.write.file}:${h.pair.write.line} ` +
      `${h.pair.write.contract}.${h.pair.write.function} (${h.pair.write.functionVisibility})`,
    );
    if (h.pair.write.modifiers && h.pair.write.modifiers.length > 0) {
      lines.push(`  write_modifiers: ${h.pair.write.modifiers.join(', ')}`);
    }
    lines.push(
      `  read: ${h.pair.read.file}:${h.pair.read.line} ` +
      `${h.pair.read.contract}.${h.pair.read.function} (${h.pair.read.functionVisibility})`,
    );
    if (h.pair.read.modifiers && h.pair.read.modifiers.length > 0) {
      lines.push(`  read_modifiers: ${h.pair.read.modifiers.join(', ')}`);
    }
    lines.push('  score_breakdown:');
    for (const c of h.scoreBreakdown) {
      lines.push(`    ${c.rule} (${c.delta >= 0 ? '+' : ''}${c.delta}): ${c.reason}`);
    }
    if (h.pair.extractedGates && h.pair.extractedGates.length > 0) {
      // Tier 1 hook: when the gate extractor populates these, render them
      // so the LLM judges only the listed gates and doesn't re-enumerate.
      lines.push('  extracted_gates:');
      for (const g of h.pair.extractedGates) {
        lines.push(`    [${g.kind}] ${g.file}:${g.line}: ${g.predicate}`);
        if (g.readsSlots.length > 0) {
          lines.push(`      reads: ${g.readsSlots.join(', ')}`);
        }
      }
    }
    lines.push('</hypothesis>');
  });
  lines.push('</slot_graph_hypotheses>');
  return lines.join('\n');
}

/**
 * Build the chain-hunter's `<slot_graph_composition_seeds>` segment.
 *
 * Returns '' for any hunter other than chain-hunter / path-hunter.
 *
 * For chain-hunter, filters `priorCandidates` to those produced by the
 * slot-graph hunter that survived its own judgment (status !== 'falsified')
 * and renders them as a distinct XML block of HIGH-CONFIDENCE composition
 * seeds. These are W→R storage transitions the slot-graph hunter already
 * judged worth pursuing — chain-hunter should prefer chains that traverse
 * them over chains built from raw pattern-hunter candidates.
 *
 * Wire context: this segment only carries content when slot-graph runs
 * BEFORE chain-hunter in the meta phase. The meta-hunter dispatch is split
 * into two waves (slot-graph first, then chain-hunter + adversarial) so the
 * slot-graph candidates are available in `priorCandidates` at chain-hunter
 * dispatch time. Without that split, the two hunters run in parallel and
 * this segment is empty.
 */
export function buildSlotGraphCompositionSeedsSegment(
  hunterType: string,
  priorCandidates: PriorCandidate[],
): string {
  if (hunterType !== 'chain-hunter' && hunterType !== 'path-hunter') return '';

  // NOTE: this filter relies on every PriorCandidate carrying the `hunter`
  // field. Candidates flowing through `candidateToPriorCandidate` get it
  // populated from `CandidateV2.hunter`. Manually-constructed PriorCandidates
  // (e.g. older persisted state loaded from disk) may not have it, in which
  // case the filter silently misses them. The wave-1 → wave-2 wire only
  // depends on in-run conversions so the gap is theoretical for now, but
  // the diagnostic below surfaces it if any slot-graph candidate is
  // dropped purely because of the status filter.
  const slotGraphAll = priorCandidates.filter((c) => c.hunter === 'slot-graph');
  const slotGraphSeeds = slotGraphAll.filter((c) => c.status !== 'falsified');
  if (slotGraphSeeds.length === 0) {
    if (slotGraphAll.length > 0) {
      console.error(
        `[CHAIN-HUNTER] slot-graph candidates present (${slotGraphAll.length}) ` +
          `but all marked falsified — no composition seeds available.`,
      );
    }
    return '';
  }

  const out: string[] = [];
  out.push('<slot_graph_composition_seeds>');
  out.push(
    '<!-- Slot-graph hunter judged these W→R pairs as worth pursuing ' +
      '(verdicts: needs-context / needs-poc / triage / promoted). Treat ' +
      'them as HIGH-CONFIDENCE composition seeds in PHASE 1 — they are ' +
      'static-analysis-verified storage transitions the protocol exposes. ' +
      'Prefer chains that traverse these seeds over chains built from raw ' +
      'pattern-hunter candidates. -->',
  );
  for (const c of slotGraphSeeds) {
    const sev = escapeXml(c.severityGuess ?? 'unknown');
    const fn = escapeXml(c.function ?? '?');
    const file = escapeXml(c.file || '?');
    out.push(
      `<seed id="${escapeXml(c.id)}" status="${escapeXml(c.status)}" severity="${sev}">`,
    );
    out.push(`  location: ${file} ${fn}`);
    // Truncate hypothesis to 400 chars with explicit "..." marker so the
    // model sees the cut. Replace newlines so the single-line `key: value`
    // shape inside the XML body stays readable.
    const hypRaw = (c.hypothesis ?? '').replace(/\n/g, ' ');
    const hyp = truncateText(hypRaw, 400);
    if (hyp) out.push(`  hypothesis: ${escapeXml(hyp)}`);
    if (c.rootCause) {
      out.push(`  root_cause: ${escapeXml(truncateText(c.rootCause, 200))}`);
    }
    if (c.invariant) {
      out.push(`  invariant: ${escapeXml(truncateText(c.invariant, 200))}`);
    }
    if (c.actor) out.push(`  actor: ${escapeXml(c.actor)}`);
    out.push(`</seed>`);
  }
  out.push('</slot_graph_composition_seeds>');
  return out.join('\n');
}

/**
 * Build the chain/path-hunter's `<protocol_invariants>` segment. Pulls the
 * matched protocol's documented invariants and presents them as explicit
 * targets the meta-hunter must try to violate. Returns '' for non-meta
 * hunters and when the profile has no invariants.
 *
 * Rationale: the chain-hunter prompt previously asked the LLM to compose
 * chains "in any of the listed attack-pattern shapes" — leaving the choice
 * of WHAT to attack to LLM intuition. With invariants explicit, the LLM
 * iterates per-invariant ("for each one, does the graph contain a path
 * that violates it?") rather than free-form composing. This is the cheap
 * version of invariant-driven iteration (still one dispatch, but the prompt
 * carries enumerable targets) — a full per-invariant iteration would be a
 * future upgrade.
 */
function buildProtocolInvariantsSegment(
  hunterType: string,
  context: AuditContext,
): string {
  const isChainOrPath = hunterType === 'chain-hunter' || hunterType === 'path-hunter';
  if (!isChainOrPath) return '';

  const profileInvariants = context.protocolMatch?.entry.invariants ?? [];
  const reconInvariants = (context.invariants ?? [])
    .filter((inv) => inv && inv.property)
    .map((inv) => inv.property);

  // Union, dedup (case-insensitive prefix), cap so the slice doesn't blow
  // out the token budget. Protocol-profile invariants come first (they're
  // human-curated, denser than recon-extracted ones).
  const seen = new Set<string>();
  const merged: string[] = [];
  for (const inv of [...profileInvariants, ...reconInvariants]) {
    if (typeof inv !== 'string' || inv.length < 8) continue;
    const key = inv.slice(0, 80).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    merged.push(inv);
    if (merged.length >= 30) break;
  }
  if (merged.length === 0) return '';

  const lines: string[] = [];
  lines.push('<protocol_invariants>');
  lines.push(
    '<!-- Documented invariants this protocol MUST uphold. Sourced from the ' +
    'profile (specs + prior audit findings) and recon. For EACH invariant, ' +
    'consider whether the relational graph + source contain a code path that ' +
    'could VIOLATE it. A candidate violation path is one of the strongest ' +
    'chains you can report — it has a concrete target (this invariant) and ' +
    'concrete consequence (the protocol claim becomes false). Iterate the ' +
    'list; do not just free-compose. -->',
  );
  for (let i = 0; i < merged.length; i++) {
    const inv = merged[i];
    lines.push(`INV-${String(i + 1).padStart(3, '0')}: ${inv}`);
  }
  lines.push('</protocol_invariants>');
  return lines.join('\n');
}

/**
 * Emit chain-hunter citation telemetry: how many of the graph nodes we
 * injected into the chain-hunter's slice actually got cited back in its
 * findings. Log shape:
 *
 *   [CHAIN-HUNTER] cited X of Y graph nodes in N findings (Z findings cited none)
 *
 * Where X = unique cited node ids, Y = injected node ids, N = findings
 * total, Z = findings that cited zero nodes. Called from both the meta
 * dispatch and the single-call dispatch paths.
 */
function logChainHunterCitations(
  context: AuditContext,
  hunterType: string,
  findings: FindingV2[],
): void {
  if (hunterType !== 'chain-hunter' && hunterType !== 'path-hunter') return;
  const slice = context.relationalContextByHunter?.[hunterType];
  const includedNodes = slice?.includedNodes ?? [];
  const Y = includedNodes.length;
  const N = findings.length;
  // Citation telemetry only makes sense when findings exist. "0 of N cited
  // across 0 findings" is trivially correct and reads as a graph-injection
  // failure to humans skimming the log.
  if (N === 0) return;
  const includedSet = new Set<string>(includedNodes);
  const { uniqueCitedIds, perFindingCounts } = citedGraphNodes(findings, includedSet);
  const X = uniqueCitedIds.size;
  const Z = perFindingCounts.filter((c) => c === 0).length;
  console.error(`[CHAIN-HUNTER] cited ${X} of ${Y} graph nodes in ${N} findings (${Z} findings cited none)`);
}

// ─── Types ───────────────────────────────────────────────────────────────────

export interface CoordinatorResult {
  findings: FindingV2[];
  candidates: CandidateV2[];
  /** Pre-dedup count (sum across all rounds). */
  totalFindingsRaw: number;
  hunterResults: HunterRunResult[];
  hunterOutputIssues: HunterOutputIssue[];
  totalCostUsd: number;
}

export interface CoordinatorOptions {
  effortProfile?: 'fast' | 'balanced' | 'thorough';
}

export interface HunterRunResult {
  hunter: string;
  round: number;
  batch: number;
  model: string;
  findingsCount: number;
  candidatesCount: number;
  rejectionsCount: number;
  costUsd: number;
  durationMs: number;
  effort: string;
  outputStatus?: HunterOutputStatus;
  invalidCandidates?: number;
  normalizationWarnings?: string[];
  rawOutputChars?: number;
  error?: string;
}

type HunterOutputStatus = 'ok' | 'partial-invalid' | 'parse-failed' | 'truncated';

export interface CandidateV2 {
  id: string;
  type: string;
  status: RawCandidate['status'];
  severityGuess?: RawCandidate['severityGuess'];
  file: string;
  function?: string;
  lines?: [number, number];
  hypothesis: string;
  evidence: string;
  nextProbe: string;
  blocker?: string;
  rootCause?: string;
  invariant?: string;
  invariantTargetId?: string;
  invariantTarget?: string;
  invariantScore?: number;
  lifecycleStage?: string;
  nextAction?: string;
  promotionReason?: string;
  actor?: string;
  controlledVariables?: string[];
  impactAsset?: string;
  falsificationCondition?: string;
  probeType?: RawCandidate['probeType'];
  runtimeDependency?: string;
  severityRationale?: string;
  duplicateRisk?: string;
  hunter: string;
  round: number;
  batch: number;
  /**
   * Set when a deterministic match against the protocol profile's
   * `historicalExploitClasses` succeeds. Tagged candidates are NEVER
   * promoted to findings and are routed into the AUDIT-REDISCOVERY bucket
   * in the report. Caller-set in postprocessCandidates after hunter
   * output is parsed — independent of the hunter's own status verdict
   * (a hunter can mark a candidate `unproven` while still re-discovering
   * a published audit finding; we don't want to trust the hunter to
   * always self-falsify).
   */
  auditRediscoveryMatch?: {
    matchedClass: string;
    phraseHits: number;
    overlapCount: number;
    overlapRatio: number;
  };
  /**
   * Set when a typed `notABugRule` from the protocol profile matches the
   * candidate AND the rule cites authoritative documentation (protocol
   * docs, audit README, Immunefi exclusion, GHSA/CVE). Symmetric to the
   * falsifier's auto-reject path for findings at falsifier.ts:1018-1063.
   * Tagged candidates are blocked from promotion via isPromotableCandidate.
   */
  notABugRuleMatch?: {
    ruleId: string;
    killReason: string;
    score: number;
    confidence: string;
  };
}

export interface HunterOutputIssue {
  hunter: string;
  round: number;
  batch: number;
  model: string;
  outputStatus: HunterOutputStatus;
  invalidCandidates: number;
  normalizationWarnings: string[];
  rawOutputChars: number;
}

// Per-round parallel-call cap for the Anthropic provider. The default was 2,
// then 8 — but polymarket-run1 dispatched 14 hunters and the trace shows the
// cap throttling "14 requested → 8 actual", serializing the round and adding
// wall-clock. Raised 8 → 14 so a full hunter slate runs in one wave. The
// actual ceiling is the user's Anthropic-tier RPM/TPM limit, not this number;
// lower ARGUS_PARALLEL_LIMIT if you hit 429s on a smaller tier.
const ANTHROPIC_PARALLEL_LIMIT = Math.max(
  1,
  Number(process.env.ARGUS_PARALLEL_LIMIT ?? '') || 14,
);
// ─── Prompt Loading ─────────────────────────────────────────────────────────

/**
 * Load a hunter prompt file byte-for-byte. These are the tuned .md files
 * that took weeks of iteration — they're injected as system prompts unchanged.
 */
async function loadPrompt(name: string): Promise<string> {
  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/agents\b/, '/src');
  } else {
    baseDir = resolve(baseDir, '..');
  }
  const promptPath = resolve(baseDir, `prompts/${name}.md`);
  return readFile(promptPath, 'utf-8');
}

function buildDirectOutputSystemPrompt(prompt: string): string {
  return `${prompt}

<direct_output_mode>
When repository inspection tools are available, use them to verify exact code paths before your final answer. Keep tool use targeted: search for guards, callers, inherited modifiers, state writes, and tests/config that can confirm or falsify the candidate path.

If the prompt text tells you to call report_finding or any other tool, do NOT call a tool. Emit findings directly as compact JSON instead.

Your final response must be ONLY valid JSON. No markdown, no prose, no explanation, no XML.

Required output shape:
{
  "findings": [
    {
      "id": "string",
      "type": "string",
      "severity": "critical | high | medium | low | info",
      "location": {
        "file": "string",
        "function": "string or omitted",
        "line": 123,
        "endLine": 130
      },
      "evidence": {
        "description": "string",
        "codeSnippet": "string"
      },
      "recommendation": "string",
      "references": ["optional reference"]
    }
  ],
  "candidates": [
    {
      "id": "string",
      "type": "string",
      "status": "unproven | needs-poc | needs-context | likely-low | likely-qa | scope-risk | falsified",
      "severityGuess": "critical | high | medium | low | info",
      "location": {
        "file": "string",
        "function": "string or omitted",
        "line": 123,
        "endLine": 130
      },
      "hypothesis": "concrete attack hypothesis",
      "evidence": "specific code/state evidence seen so far",
      "nextProbe": "next concrete PoC, fuzz, fork, or manual verification step",
      "blocker": "why this is not a confirmed finding yet",
      "rootCause": "optional concise root-cause shape",
      "invariant": "optional invariant that may be broken",
      "invariantTargetId": "optional invariant target id from <invariant_targets>",
      "actor": "optional actor who can trigger or benefit",
      "controlledVariables": ["optional attacker-controlled inputs/state/timing"],
      "impactAsset": "optional affected asset or obligation",
      "falsificationCondition": "optional concrete observation that would disprove it",
      "probeType": "optional unit | fuzz | invariant | fork | live-runtime | manual | static",
      "runtimeDependency": "optional external runtime needed for validation",
      "severityRationale": "optional severity and downgrade reasoning",
      "duplicateRisk": "optional known-report/scope-overlap risk"
    }
  ]
}

Optional fields only when they materially improve exploitability:
- evidence.brokenAssumption
- evidence.exploitScenario
- evidence.prerequisites
- exploitPath
- candidate.rootCause / invariant / actor / controlledVariables / impactAsset
- candidate.falsificationCondition / probeType / runtimeDependency / severityRationale / duplicateRisk

If there are no valid findings, still preserve concrete near-misses in candidates.
If there are no findings and no candidates, return exactly:
{"findings":[],"candidates":[]}

Keep every string concise. Do not repeat code already present in codeSnippet.
</direct_output_mode>`;
}

export function hunterMaxTurns(): number {
  const configured = Number(process.env.ARGUS_HUNTER_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    return Math.max(1, Math.floor(configured));
  }
  // Default raised 5 → 40. The polymarket-run1 trace shows EVERY round-2/3
  // pattern hunter dying with `error_max_turns / Reached maximum number of
  // turns (10)` — the prior default of 5 was floored to 10 in the SDK client
  // and a real Read+Grep+trace analysis on a 30+ file multi-contract scope
  // cannot finish in 10 turns. 40 gives a hunter the headroom to inspect,
  // refine across several files, and emit structured findings without a
  // spurious turn-cap death. Lower-effort hunters still finish in 1-3 turns,
  // so this only raises the CEILING, not typical cost. Override:
  // ARGUS_HUNTER_MAX_TURNS.
  return 40;
}

export function metaHunterMaxTurns(): number {
  const configured = Number(process.env.ARGUS_META_HUNTER_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    const requested = Math.max(1, Math.floor(configured));
    // SDK-client floor caveat: engine/sdk-client.ts:276 enforces a minimum
    // of 10 for tool-using calls regardless of what we return here.
    // Setting the env var below 10 would silently produce 10 at dispatch time.
    if (requested < 10) {
      console.warn(
        `[WARN] ARGUS_META_HUNTER_MAX_TURNS=${requested} is below the SDK ` +
          `client floor of 10. Effective value will be 10. Set >=10 to override.`,
      );
    }
    return requested;
  }
  // Meta hunters (chain-hunter, slot-graph, adversarial) do MORE tool-call
  // work than pattern hunters: chain-hunter traces 4-hop paths across the
  // relational graph with citation discipline; slot-graph judges 15
  // pre-computed hypotheses with one Read per write/read site; adversarial
  // reasons backward from profit over the full prior-finding set.
  // polymarket-run1 saw slot-graph/chain meta hunters exit with `Reached
  // maximum number of turns (20)`. Raised 20 → 70 so the composition stages
  // can finish a deep cross-contract trace. Override:
  // ARGUS_META_HUNTER_MAX_TURNS.
  return 70;
}

const DIRECT_HUNTER_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  additionalProperties: false,
  required: ['findings'],
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'type', 'severity', 'location', 'evidence', 'recommendation'],
        properties: {
          id: { type: 'string' },
          type: { type: 'string' },
          severity: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low', 'info'],
          },
          location: {
            type: 'object',
            additionalProperties: false,
            required: ['file'],
            properties: {
              file: { type: 'string' },
              function: { type: ['string', 'null'] },
              line: { type: 'number' },
              endLine: { type: 'number' },
            },
          },
          evidence: {
            type: 'object',
            additionalProperties: false,
            required: ['description', 'codeSnippet'],
            properties: {
              description: { type: 'string' },
              codeSnippet: { type: 'string' },
              brokenAssumption: { type: ['string', 'null'] },
              exploitScenario: {
                type: 'array',
                items: { type: 'string' },
              },
              prerequisites: {
                type: 'array',
                items: { type: 'string' },
              },
            },
          },
          exploitPath: {
            type: 'object',
            additionalProperties: false,
            properties: {
              entryPoint: { type: 'string' },
              sinkOperation: { type: 'string' },
              attackerControlAtSink: { type: 'string' },
              economicModel: { type: 'string' },
            },
          },
          recommendation: { type: 'string' },
          references: {
            type: 'array',
            items: { type: 'string' },
          },
        },
      },
    },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'type', 'status', 'location', 'hypothesis', 'evidence', 'nextProbe'],
        properties: {
          id: { type: 'string' },
          type: { type: 'string' },
          status: {
            type: 'string',
            enum: ['unproven', 'needs-poc', 'needs-context', 'likely-low', 'likely-qa', 'scope-risk', 'falsified'],
          },
          severityGuess: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low', 'info'],
          },
          location: {
            type: 'object',
            additionalProperties: false,
            required: ['file'],
            properties: {
              file: { type: 'string' },
              function: { type: ['string', 'null'] },
              line: { type: 'number' },
              endLine: { type: 'number' },
            },
          },
          hypothesis: { type: 'string' },
          evidence: { type: 'string' },
          nextProbe: { type: 'string' },
          blocker: { type: ['string', 'null'] },
          rootCause: { type: ['string', 'null'] },
          invariant: { type: ['string', 'null'] },
          actor: { type: ['string', 'null'] },
          controlledVariables: {
            type: 'array',
            items: { type: 'string' },
          },
          impactAsset: { type: ['string', 'null'] },
          falsificationCondition: { type: ['string', 'null'] },
          probeType: {
            type: ['string', 'null'],
            enum: ['unit', 'fuzz', 'invariant', 'fork', 'live-runtime', 'manual', 'static', null],
          },
          runtimeDependency: { type: ['string', 'null'] },
          severityRationale: { type: ['string', 'null'] },
          duplicateRisk: { type: ['string', 'null'] },
        },
      },
    },
  },
};

function stripMarkdownFences(text: string): string {
  const trimmed = text.trim();
  if (!trimmed.startsWith('```')) return trimmed;

  const lines = trimmed.split('\n');
  lines.shift();
  while (lines.length > 0 && lines[lines.length - 1].trim().startsWith('```')) {
    lines.pop();
  }
  return lines.join('\n').trim();
}

interface ParsedHunterOutput {
  findings: RawFinding[];
  candidates: RawCandidate[];
  invalidCandidates: number;
  normalizationWarnings: string[];
  outputStatus: HunterOutputStatus;
}

function isImplementationFile(path: string): boolean {
  return /\.(sol|rs|vy)$/i.test(path);
}

function isOperationalArtifactFinding(raw: RawFinding, hunterType: string): boolean {
  if (isImplementationFile(raw.location.file)) return false;

  const text = [
    raw.type,
    raw.location.file,
    raw.evidence.description,
    raw.evidence.brokenAssumption ?? '',
    ...(raw.references ?? []),
  ].join(' ').toLowerCase();

  const operationalMarkers = [
    'subgraph',
    'indexer',
    'startblock',
    'start block',
    'implementation not proxy',
    'address inconsistency',
    'indexes implementation',
    'missed events',
    'monitoring',
    'observability',
  ];

  return hunterType === 'proxy-upgrade' && operationalMarkers.some((marker) => text.includes(marker));
}

const PRECISION_BOUNDARY_EVIDENCE =
  /\b(decimals?|scale|rescale|round(?:ing)?|truncate|precision|basis points?|bps|vunits?|packed|uint(?:8|16|32|64|96|128|160|192|224)|int(?:8|16|32|64|96|128|160|192|224)|safecast|touint|toint|abi\.encode|abi\.decode|encodepacked|bytes\d*|division|divide|muldiv|ceil|floor|fixed[- ]?point|accumulator|index)\b/i;

const TOKEN_BEHAVIOR_ONLY =
  /\b(fee[- ]?on[- ]?transfer|rebasing|no[- ]?return|non[- ]?standard erc20|usdt[- ]?style|return[- ]?value|transferfrom|safeerc20|erc20 return)\b/i;

function precisionBoundaryTextFromFinding(raw: RawFinding): string {
  return [
    raw.type,
    raw.location.file,
    raw.location.function ?? '',
    raw.evidence.description,
    raw.evidence.brokenAssumption ?? '',
    raw.evidence.codeSnippet,
    ...(raw.evidence.exploitScenario ?? []),
    ...(raw.evidence.prerequisites ?? []),
  ].join(' ');
}

function precisionBoundaryTextFromCandidate(candidate: RawCandidate): string {
  return [
    candidate.type,
    candidate.location.file,
    candidate.location.function ?? '',
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause ?? '',
    candidate.invariant ?? '',
    candidate.nextProbe,
    candidate.blocker ?? '',
  ].join(' ');
}

export function isPrecisionBoundaryMisfit(text: string): boolean {
  const hasBoundaryEvidence = PRECISION_BOUNDARY_EVIDENCE.test(text);
  if (!hasBoundaryEvidence) return true;

  // ERC20 behavioral compatibility is a token-behavior/integration class, not
  // a precision-boundary class unless it is tied to a concrete amount/scale/cast
  // boundary. This prevents precision rounds from re-labeling token assumptions.
  if (TOKEN_BEHAVIOR_ONLY.test(text) && !/\b(decimals?|scale|rescale|uint\d+|int\d+|round|truncate|packed|vunits?|bps|basis points?)\b/i.test(text)) {
    return true;
  }

  return false;
}

function normalizeStringArray(
  value: unknown,
  fieldName: string,
  warnings: string[],
): string[] | undefined {
  if (value == null) return undefined;

  if (Array.isArray(value)) {
    const normalized = value
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter(Boolean);
    if (normalized.length === 0) return undefined;
    if (normalized.length !== value.length) {
      warnings.push(`${fieldName}: dropped non-string entries`);
    }
    return normalized;
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    warnings.push(`${fieldName}: coerced string to single-item array`);
    return [trimmed];
  }

  warnings.push(`${fieldName}: dropped invalid non-array value`);
  return undefined;
}

function normalizeRawFindingCandidate(
  item: unknown,
  hunterType: string,
  warnings: string[],
): RawFinding | null {
  if (!item || typeof item !== 'object') return null;

  const candidate = item as Record<string, unknown>;
  const location = candidate.location && typeof candidate.location === 'object'
    ? candidate.location as Record<string, unknown>
    : {};
  const evidence = candidate.evidence && typeof candidate.evidence === 'object'
    ? candidate.evidence as Record<string, unknown>
    : {};
  const exploitPath = candidate.exploitPath && typeof candidate.exploitPath === 'object'
    ? candidate.exploitPath as Record<string, unknown>
    : undefined;

  const normalized = {
    id: candidate.id,
    type: candidate.type,
    severity: candidate.severity,
    location: {
      file: location.file,
      function: typeof location.function === 'string' ? location.function : undefined,
      line: typeof location.line === 'number' ? location.line : undefined,
      endLine: typeof location.endLine === 'number' ? location.endLine : undefined,
    },
    evidence: {
      description: evidence.description,
      codeSnippet: evidence.codeSnippet,
      brokenAssumption: evidence.brokenAssumption,
      exploitScenario: normalizeStringArray(evidence.exploitScenario, 'evidence.exploitScenario', warnings),
      prerequisites: normalizeStringArray(evidence.prerequisites, 'evidence.prerequisites', warnings),
    },
    exploitPath: exploitPath
      ? {
          entryPoint: exploitPath.entryPoint,
          sinkOperation: exploitPath.sinkOperation,
          attackerControlAtSink: exploitPath.attackerControlAtSink,
          economicModel: exploitPath.economicModel,
        }
      : undefined,
    recommendation: candidate.recommendation,
    references: normalizeStringArray(candidate.references, 'references', warnings),
  };

  const parsed = FindingSchema.safeParse(normalized);
  if (!parsed.success) return null;
  if (hunterType === 'precision-boundaries' && isPrecisionBoundaryMisfit(precisionBoundaryTextFromFinding(parsed.data))) {
    warnings.push(`finding:${parsed.data.id}: dropped precision-boundary misfit without concrete cast/scale/rounding/encoding boundary`);
    return null;
  }
  if (isOperationalArtifactFinding(parsed.data, hunterType)) {
    warnings.push(`finding:${parsed.data.id}: dropped operational artifact/config issue from ${hunterType}`);
    return null;
  }
  return parsed.data;
}

function normalizeRawAttackCandidate(
  item: unknown,
  hunterType: string,
  warnings: string[],
): RawCandidate | null {
  if (!item || typeof item !== 'object') return null;

  const candidate = item as Record<string, unknown>;
  const location = candidate.location && typeof candidate.location === 'object'
    ? candidate.location as Record<string, unknown>
    : {};

  const normalized = {
    id: candidate.id,
    type: candidate.type,
    status: candidate.status,
    severityGuess: typeof candidate.severityGuess === 'string' ? candidate.severityGuess : undefined,
    location: {
      file: location.file,
      function: typeof location.function === 'string' ? location.function : undefined,
      line: typeof location.line === 'number' ? location.line : undefined,
      endLine: typeof location.endLine === 'number' ? location.endLine : undefined,
    },
    hypothesis: candidate.hypothesis,
    evidence: candidate.evidence,
    nextProbe: candidate.nextProbe,
    blocker: typeof candidate.blocker === 'string' ? candidate.blocker : undefined,
    rootCause: typeof candidate.rootCause === 'string' ? candidate.rootCause : undefined,
    invariant: typeof candidate.invariant === 'string' ? candidate.invariant : undefined,
    invariantTargetId: typeof candidate.invariantTargetId === 'string' ? candidate.invariantTargetId : undefined,
    actor: typeof candidate.actor === 'string' ? candidate.actor : undefined,
    controlledVariables: normalizeStringArray(candidate.controlledVariables, 'candidate.controlledVariables', warnings),
    impactAsset: typeof candidate.impactAsset === 'string' ? candidate.impactAsset : undefined,
    falsificationCondition: typeof candidate.falsificationCondition === 'string' ? candidate.falsificationCondition : undefined,
    probeType: typeof candidate.probeType === 'string' ? candidate.probeType : undefined,
    runtimeDependency: typeof candidate.runtimeDependency === 'string' ? candidate.runtimeDependency : undefined,
    severityRationale: typeof candidate.severityRationale === 'string' ? candidate.severityRationale : undefined,
    duplicateRisk: typeof candidate.duplicateRisk === 'string' ? candidate.duplicateRisk : undefined,
  };

  const parsed = CandidateSchema.safeParse(normalized);
  if (!parsed.success) {
    warnings.push('candidate: dropped invalid candidate ledger entry');
    return null;
  }
  if (hunterType === 'precision-boundaries' && isPrecisionBoundaryMisfit(precisionBoundaryTextFromCandidate(parsed.data))) {
    warnings.push(`candidate:${parsed.data.id}: downgraded precision-boundary misfit without concrete cast/scale/rounding/encoding boundary`);
    return {
      ...parsed.data,
      status: 'falsified',
      severityGuess: 'low',
      blocker: [
        parsed.data.blocker,
        'Precision-boundaries gate failed: no concrete cast, scale, rounding, width, encoding, or accumulator boundary supports this candidate.',
      ].filter(Boolean).join(' '),
      duplicateRisk: [
        parsed.data.duplicateRisk,
        'Likely belongs to token-behavior/integration compatibility rather than precision-boundaries.',
      ].filter(Boolean).join(' '),
    };
  }
  validateCandidateQuality(parsed.data, warnings);
  return parsed.data;
}

function validateCandidateQuality(candidate: RawCandidate, warnings: string[]): void {
  const id = candidate.id || 'unknown';
  if (candidate.nextProbe.trim().length < 20 || !/(test|poc|fuzz|invariant|fork|live|call|simulate|assert|prove|verify|check)/i.test(candidate.nextProbe)) {
    warnings.push(`candidate:${id}: nextProbe is not concrete enough for durable memory`);
  }
  if (candidate.status === 'needs-poc' && !candidate.falsificationCondition) {
    warnings.push(`candidate:${id}: needs-poc candidate missing falsificationCondition`);
  }
  if (
    candidate.status === 'needs-context' &&
    /(runtime|live|testnet|mainnet|bridge|oracle|precompile|keeper|external)/i.test([candidate.hypothesis, candidate.evidence, candidate.nextProbe, candidate.blocker].join(' ')) &&
    !candidate.runtimeDependency
  ) {
    warnings.push(`candidate:${id}: external-context candidate missing runtimeDependency`);
  }
  if (
    (candidate.severityGuess === 'high' || candidate.severityGuess === 'medium') &&
    (!candidate.impactAsset || !candidate.severityRationale)
  ) {
    warnings.push(`candidate:${id}: ${candidate.severityGuess} severity guess missing impactAsset or severityRationale`);
  }
}

function parseDirectHunterFindings(
  text: string,
  hunterType: string,
  meta?: { stopReason?: string | null; outputTokens?: number },
): ParsedHunterOutput {
  const stripped = stripMarkdownFences(text);
  if (!stripped) {
    const likelyTruncated =
      meta?.stopReason === 'max_tokens' ||
      (meta?.outputTokens ?? 0) >= 4000;
    return {
      findings: [],
      candidates: [],
      invalidCandidates: 0,
      normalizationWarnings: likelyTruncated
        ? ['output: model exhausted output budget before emitting parseable JSON']
        : [],
      outputStatus: likelyTruncated ? 'truncated' : 'ok',
    };
  }

  const startIdx = Math.min(
    ...['[', '{']
      .map((token) => stripped.indexOf(token))
      .filter((idx) => idx >= 0),
  );
  const candidate = Number.isFinite(startIdx) ? stripped.slice(startIdx) : stripped;

  const normalizationWarnings: string[] = [];

  try {
    const repaired = jsonrepair(candidate);
    const parsed = JSON.parse(repaired) as unknown;
    const findingsArr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { findings?: unknown[] }).findings)
        ? (parsed as { findings: unknown[] }).findings
        : [];
    const candidatesArr =
      parsed && typeof parsed === 'object' && Array.isArray((parsed as { candidates?: unknown[] }).candidates)
        ? (parsed as { candidates: unknown[] }).candidates
        : [];

    const findings: RawFinding[] = [];
    const candidates: RawCandidate[] = [];
    let invalidCandidates = 0;
    for (const item of findingsArr) {
      const normalized = normalizeRawFindingCandidate(item, hunterType, normalizationWarnings);
      if (normalized) {
        findings.push(normalized);
      } else {
        invalidCandidates++;
      }
    }
    for (const item of candidatesArr) {
      const normalized = normalizeRawAttackCandidate(item, hunterType, normalizationWarnings);
      if (normalized) {
        candidates.push(normalized);
      } else {
        invalidCandidates++;
      }
    }

    return {
      findings,
      candidates,
      invalidCandidates,
      normalizationWarnings,
      outputStatus: invalidCandidates > 0 ? 'partial-invalid' : 'ok',
    };
  } catch {
    const likelyTruncated =
      meta?.stopReason === 'max_tokens' ||
      (meta?.outputTokens ?? 0) >= 4000;
    return {
      findings: [],
      candidates: [],
      invalidCandidates: 0,
      normalizationWarnings: [
        likelyTruncated
          ? 'output: model likely exhausted output budget before finishing direct JSON'
          : 'output: failed to parse direct hunter JSON',
      ],
      outputStatus: likelyTruncated ? 'truncated' : 'parse-failed',
    };
  }
}

export interface HunterPayload {
  /** Final prompt joined for callers that don't split cacheable prefix. */
  prompt: string;
  /**
   * Stable audit-wide + hunter-stable prefix — the portion that is
   * IDENTICAL across rounds for the same hunter AND across hunters with
   * the same code corpus (explicit-scope path). Marked cacheable in the
   * provider when supported (claude-direct). Logical layout:
   *   audit_context → surface_context → hunter_surface_intent →
   *   protocol_context → invariant_targets → test_gap_hints →
   *   evidenceCorpus → code_to_audit
   *
   * Putting `code_to_audit` at the END of this prefix is intentional:
   * it's the largest block and the most important to keep cached. The
   * variable tail at `variableTail` comes after.
   */
  cacheablePrefix: string;
  /**
   * Variable parts — prior round findings/candidates and memory bundles
   * — that change per round and per hunter. Append after the prefix.
   */
  variableTail: string;
}

/**
 * Render structural guard-asymmetry leads (from static-analysis/guard-asymmetry.ts) into a
 * compact, name-free block. These are NOT findings — they are "look here" leads: a sibling
 * guards the same sink, so the under-guarded path is suspicious. The hunter must confirm by
 * reading both paths. Empty string when there are no leads (no tokens wasted).
 */
export function formatGuardAsymmetry(context: AuditContext): string {
  const leads = context.guardAsymmetryLeads ?? [];
  if (leads.length === 0) return '';
  const x = (s: string): string =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const lines = leads.slice(0, 8).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" kind="${l.sinkKind}" sink="${x(l.sinkName)}">` +
    `${x(l.weak.name)} (${x(l.weak.visibility)}) ${l.sinkKind === 'slot' ? 'writes' : 'reaches'} the same sink as ` +
    `${x(l.strong.name)}, which enforces [${l.missingGuards.map(x).join(', ')}] that ${x(l.weak.name)} does not. ` +
    `Confirm whether the unguarded path is an intended exception or a missing guard.</lead>`);
  return `<guard_asymmetry note="Structural leads — NOT findings. A sibling guards the same sink, so the guard is likely required. Verify by reading both paths; an intended public/permissionless path is a valid explanation.">
${lines.join('\n')}
</guard_asymmetry>`;
}

/**
 * Render liability-omission leads (static-analysis/liability-omission.ts) — the NAV/share-price
 * misprice class. Leads, not findings: confirm the omitted slot is a real liability (not fee
 * dust) and that it is never netted into the valuation. Empty string when there are no leads.
 */
export function formatLiabilityOmission(context: AuditContext): string {
  const leads = context.liabilityOmissionLeads ?? [];
  if (leads.length === 0) return '';
  const x = (s: string): string =>
    s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  const lines = leads.slice(0, 6).map((l) =>
    `  <lead score="${l.score.toFixed(2)}" valuation="${x(l.valuationFn.name)}">` +
    `reads asset slot "${x(l.assetSlot)}" but OMITS sibling "${x(l.liabilitySlot)}" (co-written by ${x(l.mintFn.name)}, ` +
    `written by ${l.liabilityWriters} fns, read by no valuation). If "${x(l.liabilitySlot)}" is a redeemable liability, ` +
    `the price/NAV overstates equity → mint/redeem at a wrong ratio.</lead>`);
  return `<liability_omission note="Structural leads — NOT findings. A valuation sums assets but may drop a liability term. Confirm the omitted slot is a real liability (not fee dust) and is never netted.">
${lines.join('\n')}
</liability_omission>`;
}

export function buildHunterPayload(
  priorContext: string,
  context: AuditContext,
  hunterType: HunterType,
  codeContent: string,
): HunterPayload {
  const protocolHeuristics = context.protocolMatch
    ? [
        ...context.protocolMatch.entry.auditorHeuristics,
        ...(context.protocolMatch.genericEntry?.auditorHeuristics ?? []),
        ...(context.protocolMatch.runtimeHeuristics ?? []),
      ]
    : [];

  const hunterIntent = context.hunterSurfaceIntents?.[hunterType];
  const evidenceCorpus = formatEvidenceCorpus(context, hunterType, codeContent);
  const invariantTargets = formatInvariantTargets(context);
  const postMortemAttackMemory = formatPostMortemAttackMemory(context, hunterType);

  // STABLE PREFIX — audit-wide + per-hunter-but-cross-round.
  // Order chosen so the model reads context → code BEFORE seeing the
  // variable tail (prior findings + memory). The "Anthropic prompt
  // caching minimum" is 1024 tokens on Sonnet 4.6 / 4096 on Opus 4.7;
  // typical audit prefixes blow past both floors once the code is in.
  const cacheableParts: string[] = [
    `<audit_context>
  <chain>${context.recon.chain}</chain>
  <framework>${context.recon.framework}</framework>
  <language>${context.recon.language}</language>
  <programs>${context.recon.programs.map(p => p.name).join(', ')}</programs>
  <entry_points>${context.recon.programs.flatMap(p => p.entryPoints).join(', ')}</entry_points>
</audit_context>`,
    context.surfaceContext
      ? `<surface_context>
  <surface_families>${context.surfaceContext.surfaceFamilies.join(' | ')}</surface_families>
  <evidence_classes>${context.surfaceContext.evidenceClassesPresent.join(' | ')}</evidence_classes>
  <scope_sufficiency>${context.surfaceContext.scopeSufficiency}</scope_sufficiency>
  <notes>${context.surfaceContext.notes.join(' | ')}</notes>
</surface_context>`
      : '',
    hunterIntent
      ? `<hunter_surface_intent>
  <hunter>${hunterType}</hunter>
  <target_surfaces>${hunterIntent.targetSurfaces.join(' | ')}</target_surfaces>
  <evidence_focus>${hunterIntent.evidenceFocus.join(' | ')}</evidence_focus>
  <scope_policy>${hunterIntent.scopePolicy}</scope_policy>
  <rationale>${hunterIntent.rationale.join(' | ')}</rationale>
</hunter_surface_intent>`
      : '',
    context.protocolMatch
      ? `<protocol_context>
  <protocol>${context.protocolMatch.entry.displayName}</protocol>
  <type>${context.protocolMatch.entry.type}</type>
  <trust_model>${context.protocolMatch.entry.trustModel}</trust_model>
  <invariants>${context.protocolMatch.entry.invariants.join(' | ')}</invariants>
  <heuristics>${protocolHeuristics.join(' | ')}</heuristics>
  <runtime_signals>${(context.protocolRuntimeSignals ?? []).join(' | ')}</runtime_signals>
</protocol_context>`
      : '',
    invariantTargets || '',
    formatGuardAsymmetry(context),
    formatLiabilityOmission(context),
    context.testGapHints && context.testGapHints.length > 0
      ? `<test_gap_hints>
  ${context.testGapHints.join('\n  ')}
</test_gap_hints>`
      : '',
    evidenceCorpus,
    `<code_to_audit>
${codeContent}
</code_to_audit>`,
  ].filter((s) => s && s.length > 0);

  // VARIABLE TAIL — priorContext (round-N-specific) and memory bundles
  // (per-hunter-type but may evolve as memory store changes). Postmortem
  // attack memory is per-hunter so it COULD go in the prefix; placed in
  // tail because the postmortem store updates more often than the audit
  // corpus and we want to avoid cache invalidation churn.
  const tailParts: string[] = [];
  if (priorContext) tailParts.push(priorContext);
  if (context.huntMemoryContext) {
    tailParts.push(`<argus_memory>
${context.huntMemoryContext}
</argus_memory>`);
  }
  if (context.attackMemoryContext) tailParts.push(context.attackMemoryContext);
  if (postMortemAttackMemory) tailParts.push(postMortemAttackMemory);

  const cacheablePrefix = cacheableParts.join('\n\n');
  const variableTail = tailParts.join('\n\n');
  const prompt = variableTail.length > 0
    ? `${cacheablePrefix}\n\n${variableTail}`
    : cacheablePrefix;

  return { prompt, cacheablePrefix, variableTail };
}

function evidenceRetrievalQuery(context: AuditContext, hunterType: HunterType, codeContent: string): string {
  const hunterIntent = context.hunterSurfaceIntents?.[hunterType];
  return [
    hunterType,
    context.files.map((file) => file.path).join(' '),
    hunterIntent?.targetSurfaces.join(' ') ?? '',
    hunterIntent?.evidenceFocus.join(' ') ?? '',
    context.protocolMatch?.entry.displayName ?? '',
    context.protocolRuntimeSignals?.join(' ') ?? '',
    codeContent.slice(0, 12_000),
  ].join(' ');
}

function scoreEvidenceFile(
  file: NonNullable<AuditContext['evidenceFiles']>[number],
  queryTokens: Set<string>,
): number {
  let score = 0;
  if (file.evidenceClass === 'config') score += 80;
  if (file.evidenceClass === 'abi') score += 70;
  if (file.evidenceClass === 'tests') score += 55;
  if (file.evidenceClass === 'docs') score += 35;
  if (/(^|\/)(deploy|deployments|script|scripts)(\/|$)/i.test(file.path)) score += 95;
  if (/(address|oracle|keeper|multisig|proxy|upgrade|role|admin|owner|chain|fork|mainnet|config)/i.test(file.path)) score += 45;

  const pathTokens = new Set(tokenizeFingerprintText(file.path));
  for (const token of pathTokens) {
    if (queryTokens.has(token)) score += 12;
  }

  const sample = file.content.slice(0, 12_000).toLowerCase();
  for (const token of queryTokens) {
    if (token.length >= 5 && sample.includes(token)) score += 2;
  }
  return score;
}

export function selectRelevantEvidenceFiles(
  context: AuditContext,
  hunterType: HunterType,
  codeContent: string,
  maxFiles = 32,
): NonNullable<AuditContext['evidenceFiles']> {
  const evidenceFiles = context.evidenceFiles ?? [];
  if (evidenceFiles.length === 0 || maxFiles <= 0) return [];
  const queryTokens = new Set(tokenizeFingerprintText(evidenceRetrievalQuery(context, hunterType, codeContent)));
  return evidenceFiles
    .map((file, index) => ({ file, index, score: scoreEvidenceFile(file, queryTokens) }))
    .filter(({ file }) => file.chars <= 80_000)
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .slice(0, maxFiles)
    .map(({ file }) => file);
}

function formatEvidenceCorpus(context: AuditContext, hunterType: HunterType, codeContent: string): string {
  const evidenceFiles = context.evidenceFiles ?? [];
  if (evidenceFiles.length === 0) return '';

  const selected = selectRelevantEvidenceFiles(context, hunterType, codeContent, 32);
  if (selected.length === 0) {
    return `<evidence_corpus count="${evidenceFiles.length}">
  <note>Supporting evidence files were detected but omitted from hunter prompt due to size limits. Use repository tools for tests, configs, ABIs, deployments, docs, and scripts when needed.</note>
</evidence_corpus>`;
  }

  const lines = [
    `<evidence_corpus count="${evidenceFiles.length}" shown="${selected.length}">`,
    '  <instruction>These files are supporting evidence only. They can explain deployment/config/test assumptions, but they do not confirm runtime exploitability without proof against audited source.</instruction>',
  ];
  for (const file of selected) {
    lines.push(
      `  <evidence_file path="${escapeXml(file.path)}" class="${escapeXml(file.evidenceClass ?? 'config')}">`,
      escapeXml(truncateText(file.content, 4_000)),
      '  </evidence_file>',
    );
  }
  lines.push('</evidence_corpus>');
  return lines.join('\n');
}

function formatInvariantTargets(context: AuditContext): string {
  const targets = context.invariantTargets ?? [];
  if (targets.length === 0) return '';

  const lines = [
    `<invariant_targets count="${targets.length}">`,
    '  <!-- Treat these as work items. Strong findings and candidates should break one target or explain why no target applies. -->',
  ];
  for (const target of targets.slice(0, 16)) {
    lines.push(
      `  <target id="${escapeXml(target.id)}" type="${escapeXml(target.type)}" critical="${target.critical ? 'true' : 'false'}" source="${escapeXml(target.source)}">`,
      `    <property>${escapeXml(truncateText(target.property, 420))}</property>`,
      target.components.length > 0 ? `    <components>${escapeXml(target.components.join(' | '))}</components>` : '',
      target.assets.length > 0 ? `    <assets>${escapeXml(target.assets.join(' | '))}</assets>` : '',
      target.accountingVariables.length > 0 ? `    <accounting_variables>${escapeXml(target.accountingVariables.join(' | '))}</accounting_variables>` : '',
      target.entrypoints.length > 0 ? `    <entrypoints>${escapeXml(target.entrypoints.join(' | '))}</entrypoints>` : '',
      `    <probe>${escapeXml(target.expectedProbeType)}</probe>`,
      target.breakSignals.length > 0 ? `    <break_signals>${escapeXml(target.breakSignals.join(' | '))}</break_signals>` : '',
      target.predicate ? `    <invariant_shape>${escapeXml(truncateText(target.predicate.shape, 300))}</invariant_shape>` : '',
      target.predicate && target.predicate.expectedGuard.length > 0 ? `    <expected_guard>${escapeXml(target.predicate.expectedGuard.join(' | '))}</expected_guard>` : '',
      `  </target>`,
    );
  }
  lines.push(`</invariant_targets>`);
  return lines.filter(Boolean).join('\n');
}

function formatPostMortemAttackMemory(context: AuditContext, hunterType: HunterType): string {
  const entry = context.protocolMatch?.entry;
  if (!entry) return '';

  const playbook = entry.postMortemAttackPlaybook ?? [];
  const assignments = entry.hunterAssignments ?? [];
  const hints = entry.memoryInjectionHints ?? [];

  if (
    playbook.length === 0 &&
    assignments.length === 0 &&
    hints.length === 0
  ) {
    return '';
  }

  const normalizedHunter = hunterType.toLowerCase();
  const matchingAssignments = assignments.filter(assignment => {
    const hunter = assignment.hunter.toLowerCase();
    return hunter === normalizedHunter || hunter.includes(normalizedHunter);
  });
  const renderedAssignments = (matchingAssignments.length > 0 ? matchingAssignments : assignments)
    .map(assignment => {
      const lines = [
        `    <assignment hunter="${escapeXml(assignment.hunter)}">`,
        `      <goal>${escapeXml(assignment.goal)}</goal>`,
      ];
      // Profiles author these as string[] OR a single delimited string — coerce.
      const playbookInputs = coerceStringArray(assignment.playbookInputs);
      const passes = coerceStringArray(assignment.passes);
      if (playbookInputs.length > 0) {
        lines.push(`      <inputs>${playbookInputs.map(escapeXml).join(' | ')}</inputs>`);
      }
      if (passes.length > 0) {
        lines.push(`      <passes>${passes.map(escapeXml).join(' | ')}</passes>`);
      }
      lines.push('    </assignment>');
      return lines.join('\n');
    })
    .join('\n');

  const renderedPlaybook = playbook
    .map(item => {
      // Profiles author these as string[] OR a single delimited string — coerce.
      const waysToBreak = [...coerceStringArray(item.waysToBreak), ...coerceStringArray(item.waysToBreakSSV)];
      const entryPoints = [...coerceStringArray(item.entryPoints), ...coerceStringArray(item.ssvEntryPoints)];
      const lines = [
        `    <incident name="${escapeXml(item.incident)}">`,
        item.source ? `      <source>${escapeXml(item.source)}</source>` : '',
        `      <attack_lesson>${escapeXml(item.attackLesson)}</attack_lesson>`,
      ].filter(Boolean);
      if (waysToBreak.length > 0) {
        lines.push(`      <ways_to_break>${waysToBreak.map(escapeXml).join(' | ')}</ways_to_break>`);
      }
      if (entryPoints.length > 0) {
        lines.push(`      <entry_points>${entryPoints.map(escapeXml).join(' | ')}</entry_points>`);
      }
      if (item.validImpactShape) {
        lines.push(`      <valid_impact_shape>${escapeXml(item.validImpactShape)}</valid_impact_shape>`);
      }
      lines.push('    </incident>');
      return lines.join('\n');
    })
    .join('\n');

  return `<post_mortem_attack_memory priority="critical">
  <instruction>Use these post-mortem-derived lessons as attack-generation memory for this hunter pass. They are higher priority than generic audit heuristics and must not be treated as background audit history or false-positive filters unless current-code evidence falsifies the path.</instruction>
  <hunter>${escapeXml(hunterType)}</hunter>
  ${
    renderedAssignments
      ? `<hunter_assignments>
${renderedAssignments}
  </hunter_assignments>`
      : ''
  }
  ${
    renderedPlaybook
      ? `<attack_playbook>
${renderedPlaybook}
  </attack_playbook>`
      : ''
  }
  ${
    hints.length > 0
      ? `<memory_injection_hints>
    ${hints.map(escapeXml).join('\n    ')}
  </memory_injection_hints>`
      : ''
  }
</post_mortem_attack_memory>`;
}

function escapeXml(text: string | undefined | null): string {
  if (text == null) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function truncateText(text: string | undefined | null, maxLength: number): string {
  if (text == null) return '';
  const s = String(text);
  return s.length > maxLength ? `${s.slice(0, maxLength - 3)}...` : s;
}

function buildRootCauseContext(
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
): string {
  if (priorFindings.length === 0 && priorRejections.length === 0) return '';

  const rootCauses = new Map<string, {
    files: Set<string>;
    functions: Set<string>;
    types: Set<string>;
    descriptions: string[];
  }>();

  for (const finding of priorFindings) {
    const key = deriveRootCauseKey({
      type: finding.type,
      file: finding.file,
      function: finding.function,
      description: finding.description,
    });
    const entry = rootCauses.get(key) ?? {
      files: new Set<string>(),
      functions: new Set<string>(),
      types: new Set<string>(),
      descriptions: [],
    };
    entry.files.add(finding.file);
    if (finding.function) entry.functions.add(finding.function);
    entry.types.add(finding.type);
    if (entry.descriptions.length < 2) {
      entry.descriptions.push(truncateText(finding.description, 240));
    }
    rootCauses.set(key, entry);
  }

  const lines: string[] = ['<root_cause_context>'];
  for (const [key, value] of rootCauses) {
    lines.push(
      `  <root_cause key="${escapeXml(key)}">`,
      `    <files>${escapeXml([...value.files].join(' | '))}</files>`,
      `    <functions>${escapeXml([...value.functions].join(' | '))}</functions>`,
      `    <variant_types>${escapeXml([...value.types].join(' | '))}</variant_types>`,
      `    <descriptions>${escapeXml(value.descriptions.join(' || '))}</descriptions>`,
      '  </root_cause>',
    );
  }
  if (priorRejections.length > 0) {
    lines.push(`  <rejections count="${priorRejections.length}">`);
    for (const rejection of priorRejections.slice(0, 20)) {
      lines.push(
        `    <rejection type="${escapeXml(rejection.type)}" file="${escapeXml(rejection.file)}"${rejection.function ? ` function="${escapeXml(rejection.function)}"` : ''}>${escapeXml(truncateText(rejection.reason, 220))}</rejection>`,
      );
    }
    lines.push('  </rejections>');
  }
  lines.push('</root_cause_context>');
  return lines.join('\n');
}

function normalizeTypeToken(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

const ROOT_CAUSE_STOPWORDS = new Set([
  'the', 'and', 'with', 'from', 'into', 'that', 'this', 'when', 'where', 'while', 'under', 'over',
  'after', 'before', 'during', 'between', 'through', 'leads', 'lead', 'allows', 'allow', 'using',
  'used', 'user', 'users', 'attacker', 'attackers', 'token', 'tokens', 'contract', 'contracts',
  'protocol', 'system', 'state', 'value', 'values', 'normal', 'abnormal', 'specific', 'operations',
  'operation', 'logic', 'path', 'paths', 'flows', 'flow', 'finding', 'issue', 'issues', 'code',
  'check', 'checks', 'missing', 'invalid', 'possible', 'potential', 'generic', 'incorrect', 'their',
  'there', 'have', 'having', 'across', 'because', 'causes', 'caused',
]);

function normalizeIdentifier(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-');
}

function normalizePathScope(file: string): string {
  const segments = file
    .split('/')
    .filter(Boolean)
    .slice(-2)
    .map((segment, index, arr) => {
      if (index === arr.length - 1) {
        return segment.replace(/\.[a-z0-9]+$/i, '');
      }
      return segment;
    });
  return normalizeIdentifier(segments.join('-')) || 'unknown-file';
}

function tokenizeFingerprintText(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/g)
    .map((token) => token.trim())
    .filter((token) =>
      token.length >= 4 &&
      !/^\d+$/.test(token) &&
      !ROOT_CAUSE_STOPWORDS.has(token),
    );
}

function classifyImpactClass(text: string): string {
  if (/(denial|dos|freeze|frozen|stuck|block|blocked|unusable|revert|grief)/.test(text)) return 'availability';
  if (/(drain|steal|loss|theft|mint|burn|extract|profit)/.test(text)) return 'value-loss';
  if (/(overcount|undercount|desync|mismatch|imbalance|deficit|accounting)/.test(text)) return 'accounting';
  if (/(upgrade|admin|owner|governance|permission|access|auth)/.test(text)) return 'authorization';
  if (/(replay|duplicate|nonce|ordering|sequencing)/.test(text)) return 'ordering';
  if (/(oracle|price|slippage|quote|rate)/.test(text)) return 'pricing';
  return 'generic-impact';
}

function classifyMechanismFamily(type: string, text: string): string {
  const normalizedType = normalizeTypeToken(type);
  if (normalizedType.includes('reentrancy')) return 'reentrancy';
  if (normalizedType.includes('flash-loan')) return 'flash-loan';
  if (normalizedType.includes('access-control') || /(access|auth|permission|role|owner)/.test(text)) return 'access-control';
  if (normalizedType.includes('proxy') || /(upgrade|implementation|delegatecall|initializer)/.test(text)) return 'upgradeability';
  if (/(fee-on-transfer|rebasing|rebase|deflationary|inflationary|blacklist|blocklist|non-transferable)/.test(text)) return 'token-behavior';
  if (/(reward|staking|claim|emission)/.test(text)) return 'reward-settlement';
  if (/(accounting|balance|tvl|deficit|surplus|inflow|outflow)/.test(text)) return 'accounting';

  const tokens = normalizedType.split('-').filter(Boolean);
  return tokens.slice(0, 2).join('-') || 'generic-mechanism';
}

function normalizeSinkScope(
  f: {
    function?: string;
    hunterExploitPath?: FindingV2['hunterExploitPath'];
  },
): string {
  const rawSink = f.hunterExploitPath?.sinkOperation ?? f.function ?? '';
  if (!rawSink) return 'global';

  const compact = rawSink
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
  if (!compact) return 'global';

  const tokens = compact
    .split(/\s+/)
    .filter((token) => token.length >= 3)
    .slice(0, 3);
  return normalizeIdentifier(tokens.join('-')) || 'global';
}

function deriveRootCauseKey(f: {
  type: string;
  file: string;
  function?: string;
  description: string;
  brokenAssumption?: string;
  hunterExploitPath?: FindingV2['hunterExploitPath'];
}): string {
  const combinedText = [f.type, f.description, f.brokenAssumption ?? '']
    .join(' ')
    .toLowerCase();
  const component = normalizePathScope(f.file);
  const sink = normalizeSinkScope(f);
  const mechanism = classifyMechanismFamily(f.type, combinedText);
  const impact = classifyImpactClass(combinedText);
  const discriminators = tokenizeFingerprintText(combinedText)
    .filter((token) =>
      token !== component &&
      token !== sink &&
      token !== mechanism &&
      token !== impact,
    )
    .slice(0, 2);
  const discriminator = normalizeIdentifier(discriminators.join('-')) || 'generic-signal';
  return `${component}::${sink}::${mechanism}::${impact}::${discriminator}`;
}

function extractVariantToken(text: string, patterns: RegExp[]): string {
  for (const pattern of patterns) {
    const match = text.match(pattern);
    const value = match?.[2] ?? match?.[1];
    if (value) return normalizeIdentifier(value).slice(0, 48);
  }
  return 'unspecified';
}

export function variantAwareFindingKey(f: FindingV2): string {
  const root = f.rootCauseKey ?? deriveRootCauseKey(f);
  const text = [
    f.description,
    f.brokenAssumption ?? '',
    f.exploitScenario?.join(' ') ?? '',
    f.prerequisites?.join(' ') ?? '',
    f.hunterExploitPath?.sinkOperation ?? '',
  ].join(' ').toLowerCase();
  const actor = extractVariantToken(text, [
    /\b(actor|attacker|caller|user|owner|admin|keeper|liquidator|borrower|depositor|staker)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(anyone|owner|admin|keeper|liquidator|borrower|depositor|staker|attacker)\b/i,
  ]);
  const asset = extractVariantToken(text, [
    /\b(asset|token|collateral|debt|reward|share|underlying)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(usdc|usdt|dai|weth|eth|wbtc|share|reward|collateral|debt)\b/i,
  ]);
  const dependency = extractVariantToken(text, [
    /\b(oracle|dex|pool|bridge|route|external protocol|market)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(chainlink|pyth|uniswap|curve|aave|compound|bridge|oracle|pool|router)\b/i,
  ]);
  const sink = normalizeSinkScope(f);
  const variantParts = [
    actor !== 'unspecified' ? `actor=${actor}` : '',
    asset !== 'unspecified' ? `asset=${asset}` : '',
    dependency !== 'unspecified' ? `dep=${dependency}` : '',
    sink !== 'unknown-sink' ? `sink=${sink}` : '',
  ].filter(Boolean);
  return variantParts.length > 0 ? `${root}::${variantParts.join('::')}` : root;
}

async function runWithConcurrencyLimit<T>(
  tasks: Array<() => Promise<T>>,
  limit: number,
): Promise<PromiseSettledResult<T>[]> {
  if (tasks.length === 0) return [];

  const results: PromiseSettledResult<T>[] = new Array(tasks.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < tasks.length) {
      const current = nextIndex++;
      try {
        results[current] = {
          status: 'fulfilled',
          value: await tasks[current](),
        };
      } catch (error) {
        results[current] = {
          status: 'rejected',
          reason: error,
        };
      }
    }
  }

  const workerCount = Math.min(limit, tasks.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

// ─── Coordinator ─────────────────────────────────────────────────────────────

/**
 * Run all hunters using progressive rounds with context passing.
 *
 * Execution:
 *   1. Resolve hunters (recon-driven, chain-validated)
 *   2. Batch source files (400K char limit)
 *   3. For each round (1..HUNTER_ROUNDS):
 *      a. Inject prior rounds' findings + rejections into user prompt
 *      b. Escalate effort level
 *      c. Fire all hunters × all batches in parallel within this round
 *      d. Collect findings + rejections for next round
 *   4. Dedup all findings across all rounds
 */
export async function runCoordinator(
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
  options: CoordinatorOptions = {},
): Promise<CoordinatorResult> {
  const phaseSpanId = tracer.startSpan('phase', 'hunt', parentSpanId);
  const effortProfile = options.effortProfile ?? 'balanced';
  const roundsToRun = effortProfile === 'fast' ? 2 : HUNTER_ROUNDS;
  const runMetaHunters = effortProfile !== 'fast';
  const suppressedHunters = new Set(context.memoryPolicy?.suppressedHunters ?? []);
  const boostedHunters = new Set(context.memoryPolicy?.boostedHunters ?? []);
  const cappedHunters = new Set(context.memoryPolicy?.cappedHunters ?? []);
  const disabledMetaHunters = new Set(context.memoryPolicy?.disabledMetaHunters ?? []);

  // 1. Resolve hunters from recon
  const allConfigs = resolveHunters(
    context.recon.hunters,
    context.profile.chain,
    context.recon.hunterSelectionMode ?? 'default',
  )
    .filter((config) => !suppressedHunters.has(config.type))
    .map((config) => ({
      ...config,
      effort:
        boostedHunters.has(config.type)
          ? 'xhigh'
          : cappedHunters.has(config.type)
            ? 'medium'
            : config.effort,
    }));
  const { pattern, meta: _meta } = partitionHunters(allConfigs);
  const metaConfigs = _meta.filter((config) => !disabledMetaHunters.has(config.type));
  const reconSelectedHunters = new Set(context.recon.hunters);

  // 2. Batch source files per hunter using surface-aware narrowing
  const hunterBatches = new Map<string, FileContent[][]>();
  const hunterSurfaceIntents = new Map<string, ReturnType<typeof buildHunterSurfaceIntent>>();
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  for (const config of allConfigs) {
    const selectedFiles = selectFilesForHunter(
      context.files,
      context.surfaceContext,
      config.type as HunterType,
      callGraph,
      context.stateDependencies,
    );
    hunterBatches.set(
      config.type,
      selectedFiles.length > 0 ? batchFilesSemantically(selectedFiles, callGraph) : [],
    );
    hunterSurfaceIntents.set(
      config.type,
      buildHunterSurfaceIntent(config.type as HunterType, selectedFiles, context.surfaceContext),
    );
    // Log top-3 files by size so operators can see at a glance whether the
    // hunter is looking at the right targets (e.g., precision-boundaries on
    // Midnight previously got 1 file / 188 chars — the IOracle interface —
    // and never saw Midnight.sol). Verbosity controlled via
    // ARGUS_HUNTER_SCOPE_LOG_FILES (default 3, set to 0 to disable).
    const topFilesLogCount = Math.max(
      0,
      Number(process.env.ARGUS_HUNTER_SCOPE_LOG_FILES ?? '') || 3,
    );
    const totalChars = selectedFiles.reduce((sum, file) => sum + file.chars, 0);
    console.error(
      `[HUNT] Hunter scope ${config.type}: ${selectedFiles.length} file(s), ${totalChars.toLocaleString()} chars`,
    );
    if (topFilesLogCount > 0 && selectedFiles.length > 0) {
      const top = [...selectedFiles]
        .sort((a, b) => b.chars - a.chars)
        .slice(0, topFilesLogCount);
      const sample = top
        .map((f) => `${f.path.split('/').slice(-2).join('/')} (${f.chars.toLocaleString()}c)`)
        .join(', ');
      const overflow = selectedFiles.length > topFilesLogCount
        ? `, +${selectedFiles.length - topFilesLogCount} more`
        : '';
      console.error(`[HUNT] Hunter scope ${config.type} top: ${sample}${overflow}`);
    }
  }
  context.hunterSurfaceIntents = Object.fromEntries(hunterSurfaceIntents);

  const batchCount = Math.max(...[...hunterBatches.values()].map((batches) => batches.length), 0);
  const hunterProvider = getRouter().getProviderForRole('hunter').name;
  const requestedParallelism = pattern.reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0);
  const perRoundParallelism =
    hunterProvider === 'anthropic'
      ? Math.min(requestedParallelism, ANTHROPIC_PARALLEL_LIMIT)
      : requestedParallelism;

  const estimatedTotalCalls =
    pattern.reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0) +
    Math.max(0, roundsToRun - 1) *
      pattern
        .filter((config) => reconSelectedHunters.size === 0 || reconSelectedHunters.has(config.type))
        .reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0);
  console.error(
    `[HUNT] ${pattern.length} hunters × ${roundsToRun} rounds × ${batchCount} batch${batchCount > 1 ? 'es' : ''} = ~${estimatedTotalCalls} pattern calls (${perRoundParallelism} parallel per round)`,
  );
  if (perRoundParallelism < requestedParallelism) {
    console.error(
      `[HUNT] Provider '${hunterProvider}' concurrency cap active: ${requestedParallelism} requested → ${perRoundParallelism} actual`,
    );
  }

  // Pre-load all system prompts (one per hunter type, shared across rounds).
  // Includes both pattern AND meta hunters so meta calls don't block on loadPrompt().
  const systemPrompts = new Map<string, string>();
  await Promise.all(
    [...pattern, ...metaConfigs].map(async (config) => {
      if (!systemPrompts.has(config.type)) {
        systemPrompts.set(config.type, await loadPrompt(config.promptPath));
      }
    }),
  );

  // 3. Progressive rounds
  const allFindings: FindingV2[] = [];
  const allCandidates: CandidateV2[] = [];
  const allHunterResults: HunterRunResult[] = [];
  const hunterOutputIssues: HunterOutputIssue[] = [];
  let totalCost = 0;

  // Cumulative context passed between rounds
  let cumulativeFindings: PriorFinding[] = [];
  let cumulativeRejections: PriorRejection[] = [];
  let cumulativeCandidates: PriorCandidate[] = [];

  // Track which (hunter, batch) pairs were clean across rounds.
  // "Clean" = zero findings, candidates, and rejections (hunter had nothing to say).
  // Only skip in round 3+ — each pair gets at least a fresh sweep (round 1)
  // plus one pass with prior context (round 2) before being declared barren.
  const cleanBatches = new Set<string>();
  const promotedHunters = new Set<string>();
  let roundOneWasBarren = false;
  let endedEarlyAfterBarrenRoundOne = false;

  for (let roundNum = 1; roundNum <= roundsToRun; roundNum++) {
    const roundSpanId = tracer.startSpan('phase', `hunt_round_${roundNum}`, phaseSpanId);

    // Build prior-round context XML (empty for round 1)
    const priorContext = formatPriorRoundContext(
      cumulativeFindings,
      cumulativeRejections,
      cumulativeCandidates,
      roundNum - 1,
    );

    let skippedCount = 0;

    console.error(
      `\n[HUNT] Round ${roundNum}/${roundsToRun}` +
      (roundNum === 1
        ? ' (fresh sweep)'
        : cumulativeFindings.length > 0 || cumulativeCandidates.length > 0 || cumulativeRejections.length > 0
          ? ` (${cumulativeFindings.length} prior findings, ${cumulativeCandidates.length} candidates, ${cumulativeRejections.length} rejections)`
          : ' (no prior context)'),
    );

    // Fire all hunters × all batches in parallel within this round.
    // Track the batch key for each promise so we can identify clean batches.
    const roundTasks: Array<() => Promise<SingleRunResult>> = [];
    const promiseBatchKeys: string[] = []; // parallel array — same index as roundPromises

    for (const config of pattern) {
      if (
        roundNum > 1 &&
        reconSelectedHunters.size > 0 &&
        !reconSelectedHunters.has(config.type) &&
        !promotedHunters.has(config.type)
      ) {
        skippedCount += hunterBatches.get(config.type)?.length ?? 0;
        continue;
      }

      const roundConfigs = buildRoundConfigs(config);
      if (boostedHunters.has(config.type)) {
        roundConfigs[0].effortOverride = 'medium';
        roundConfigs[1].effortOverride = 'high';
      }
      if (cappedHunters.has(config.type)) {
        roundConfigs[1].effortOverride = 'medium';
        roundConfigs[2].effortOverride = 'high';
      }
      const rc = roundConfigs[roundNum - 1];
      const batches = hunterBatches.get(config.type) ?? [];

      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        // Skip batches that were clean in prior rounds for this hunter.
        // "Clean" = hunter had nothing to say (0 findings, candidates, or rejections).
        // Only kicks in for round 3+ — round 2 always runs because the prior
        // context from other hunters/batches might reveal new angles.
        const batchKey = `${config.type}::${batchIdx}`;
        const hunterIntent = context.hunterSurfaceIntents?.[config.type];
        const earlySkipForThinScope =
          roundNum > 1 &&
          cleanBatches.has(batchKey) &&
          hunterIntent?.scopePolicy === 'implementation-first' &&
          context.surfaceContext?.scopeSufficiency === 'artifact-heavy';
        if ((roundNum > 2 && cleanBatches.has(batchKey)) || earlySkipForThinScope) {
          skippedCount++;
          continue;
        }

        promiseBatchKeys.push(batchKey);
        roundTasks.push(() =>
          runSingleHunterCall(
            config,
            rc,
            batchIdx,
            batches[batchIdx],
            systemPrompts.get(config.type)!,
            priorContext,
            context,
            tracer,
            roundSpanId,
          ),
        );
      }
    }

    if (skippedCount > 0) {
      console.error(`[HUNT] Round ${roundNum}: skipped ${skippedCount} clean batch(es) from prior round`);
    }

    const roundResults = await runWithConcurrencyLimit(roundTasks, Math.max(1, perRoundParallelism));

    // Collect this round's results
    let roundFindingsCount = 0;
    let roundCandidatesCount = 0;
    let roundRejectionsCount = 0;

    for (let i = 0; i < roundResults.length; i++) {
      const settled = roundResults[i];
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: roundNum,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          candidatesCount: r.candidates.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
          outputStatus: r.outputStatus,
          invalidCandidates: r.invalidCandidates,
          normalizationWarnings: r.normalizationWarnings,
          rawOutputChars: r.rawOutputChars,
        });
        if (r.outputStatus !== 'ok') {
          hunterOutputIssues.push({
            hunter: r.hunterType,
            round: roundNum,
            batch: r.batch,
            model: r.model,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
          });
        }
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        allCandidates.push(...r.candidates);

        // Accumulate for next round's context
        for (const f of r.findings) {
          cumulativeFindings.push({
            id: f.id,
            type: f.type,
            severity: f.severity,
            file: f.file,
            function: f.function,
            description: f.description,
          });
        }
        for (const rej of r.rejections) {
          cumulativeRejections.push(rej);
        }
        for (const candidate of r.candidates) {
          cumulativeCandidates.push(candidateToPriorCandidate(candidate));
        }

        roundFindingsCount += r.findings.length;
        roundCandidatesCount += r.candidates.length;
        roundRejectionsCount += r.rejections.length;

        if (
          roundNum === 1 &&
          reconSelectedHunters.size > 0 &&
          !reconSelectedHunters.has(r.hunterType) &&
          (
            (
              context.hunterSurfaceIntents?.[r.hunterType]?.scopePolicy === 'implementation-first'
                ? (r.findings.length > 0 || r.candidates.length > 0)
                : (r.findings.length > 0 || r.candidates.length > 0 || r.rejections.length > 0)
            )
          )
        ) {
          promotedHunters.add(r.hunterType);
        }
      } else {
        // Recover the hunter identity from promiseBatchKeys[i] (parallel array
        // built during dispatch as "${config.type}::${batchIdx}") so the
        // record isn't attributed to 'unknown' — that makes failed pattern-
        // hunter batches invisible in per-hunter aggregation and hides which
        // hunter actually crashed. Include 3 lines of stack so the next
        // debug pass doesn't have to instrument from scratch.
        const batchKey = promiseBatchKeys[i] ?? 'unknown::0';
        const [hunterType, batchIdxStr] = batchKey.split('::');
        const err = settled.reason instanceof Error
          ? `${settled.reason.message}${settled.reason.stack ? '\n' + settled.reason.stack.split('\n').slice(1, 4).join('\n') : ''}`
          : String(settled.reason);
        allHunterResults.push({
          hunter: hunterType || 'unknown',
          round: roundNum,
          batch: Number(batchIdxStr) || 0,
          model: 'unknown',
          findingsCount: 0,
          candidatesCount: 0,
          rejectionsCount: 0,
          costUsd: 0,
          durationMs: 0,
          effort: 'unknown',
          error: err,
        });
      }
    }

    // Populate cleanBatches: if a (hunter, batch) pair produced nothing
    // (0 findings, candidates, or rejections), mark it clean so subsequent rounds skip it.
    for (let i = 0; i < roundResults.length; i++) {
      const settled = roundResults[i];
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        if (r.outputStatus === 'ok' && r.findings.length === 0 && r.candidates.length === 0 && r.rejections.length === 0) {
          cleanBatches.add(promiseBatchKeys[i]);
        }
      }
      // Failed calls are NOT marked clean — they should be retried next round.
    }

    // Dedup cumulative findings between rounds so subsequent rounds
    // don't get bloated context with duplicates
    cumulativeFindings = deduplicatePriorFindings(cumulativeFindings);
    cumulativeRejections = deduplicatePriorRejections(cumulativeRejections);
    cumulativeCandidates = deduplicatePriorCandidates(cumulativeCandidates);

    tracer.endSpan(roundSpanId, {
      round: roundNum,
      findings_this_round: roundFindingsCount,
      candidates_this_round: roundCandidatesCount,
      rejections_this_round: roundRejectionsCount,
      cumulative_findings: cumulativeFindings.length,
      cumulative_candidates: cumulativeCandidates.length,
      cumulative_rejections: cumulativeRejections.length,
    });

    console.error(
      `[HUNT] Round ${roundNum}: ${roundFindingsCount} findings, ${roundCandidatesCount} candidates, ${roundRejectionsCount} rejections`,
    );

    const roundHadOutputIssues = roundResults.some(
      (settled) => settled.status === 'fulfilled' && settled.value.outputStatus !== 'ok',
    );

    if (roundNum === 1 && roundFindingsCount === 0 && roundCandidatesCount === 0 && roundRejectionsCount === 0 && !roundHadOutputIssues) {
      roundOneWasBarren = true;
    }

    // BARREN-ROUND-1 HANDLING (2026-06-03 reversal).
    //
    // The legacy behavior was: if round 1 produced nothing, break out of
    // the round loop entirely. The reasoning ("no findings and no
    // rejections to build on") is wrong — round 2 + round 3 run at
    // ESCALATED effort and re-process the same code with a "refute or
    // build on prior candidates" directive. Even with no candidates
    // from round 1, a stronger effort pass can still surface novel
    // findings that the round-1 budget didn't allow. Skipping rounds
    // 2-3 on a barren round 1 is exactly the wrong move on a well-
    // defended protocol where round-1 low effort can't crack the surface.
    //
    // New behavior: always continue to rounds 2-3. The earlier "fresh
    // path-hunter pass" fallback was a workaround for the same root
    // cause; with the round loop continuing, the meta-hunter dispatch
    // at the END of the round loop handles synthesis correctly.
    //
    // Opt back into the legacy break via
    // ARGUS_BREAK_ON_BARREN_ROUND1=1 — defensive escape hatch for the
    // rare case where round 1 truly indicates a wrong scope and rounds
    // 2-3 will only waste tokens.
    if (
      roundOneWasBarren &&
      roundNum === 1 &&
      roundsToRun > 1 &&
      process.env.ARGUS_BREAK_ON_BARREN_ROUND1 === '1'
    ) {
      console.error(
        '[HUNT] Round 1 barren AND ARGUS_BREAK_ON_BARREN_ROUND1=1 set; stopping. Default behavior would continue to round 2-3 at escalated effort.',
      );
      endedEarlyAfterBarrenRoundOne = true;
      break;
    }
    if (roundOneWasBarren && roundNum === 1 && roundsToRun > 1) {
      console.error(
        '[HUNT] Round 1 barren — continuing to round 2 at escalated effort. ' +
        'Rounds 2-3 re-run with refute-or-build directive; LLMs sometimes ' +
        'surface novel findings from re-reading the same code at higher effort.',
      );
    }

    // ROUND-1-SUFFICIENT EARLY EXIT (2026-06-03 reversal).
    //
    // The legacy default was: if round 1 produced ≥ 6 findings+candidates,
    // skip rounds 2-3. The reasoning was "keep falsifier busy, dodge SDK
    // idle-timeouts on long round 2-3 thinking windows". Observed in the
    // polygon-run3 trace as `8 candidates ≥ 6; skipping follow-on pattern
    // rounds` — which directly contradicts the user's standing directive
    // "i don't care if resources are wasted, don't leave out any valuable
    // thing". A round-1 batch at LOW effort cannot exhaustively reason;
    // rounds 2-3 at escalated effort have a chance to surface findings
    // round 1 missed, especially with the audit-rediscovery tagger now
    // suppressing known-issue noise so rounds 2-3 don't grind on the
    // already-disclosed surface.
    //
    // New default: 0 = gate disabled, ALL rounds run. Opt back into the
    // legacy savings via ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES=6 (or
    // any positive integer) for cost-bounded scoped runs.
    const sufficientThreshold = Number(process.env.ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES ?? 0);
    if (
      roundNum === 1 &&
      sufficientThreshold > 0 &&
      roundsToRun > 1 &&
      (roundFindingsCount + roundCandidatesCount) >= sufficientThreshold
    ) {
      console.error(
        `[HUNT] Round 1 produced ${roundFindingsCount} findings + ${roundCandidatesCount} candidates (≥ ${sufficientThreshold}); skipping follow-on pattern rounds — opt-in via ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES=${sufficientThreshold}. Unset (or =0) to force all rounds.`,
      );
      break;
    }
  }

  // 4. Run meta-hunters (chain-hunter / path-hunter) with cumulative context.
  //
  // Plan #3 (chain-hunter gate inversion, 2026-05-31): meta dispatch USED to
  // require `cumulativeFindings>0 || cumulativeCandidates>0`. That gate
  // silently starved chain-hunter whenever pattern hunters produced clean
  // output — exactly what happens on heavily-gated audits (Optimism with
  // the source-read gate + typed rules killing the noise floor). Now we
  // accept THREE valid input sources:
  //   (a) prior pattern findings
  //   (b) prior pattern candidates
  //   (c) the relational graph alone (when available + non-empty)
  // The graph IS evidence; chain-hunter's prompt already treats it as
  // ground truth via the injected `<relational_context>` slice.
  const relationalHasContent =
    context.relationalAvailable !== false &&
    (context.relationalGraph?.nodes.size ?? 0) > 0;
  if (
    runMetaHunters &&
    metaConfigs.length > 0 &&
    (cumulativeFindings.length > 0 || cumulativeCandidates.length > 0 || relationalHasContent)
  ) {
    const metaSpanId = tracer.startSpan('phase', 'hunt_meta', phaseSpanId);
    console.error(`\n[HUNT] Running ${metaConfigs.length} meta-hunter(s) with ${cumulativeFindings.length} prior findings and ${cumulativeCandidates.length} candidates...`);

    // Track which (hunterType, batchIdx) each promise corresponds to so we
    // can attribute rejections correctly. Without this, the catch-side
    // hardcoded `hunter: 'path-hunter'`, mislabeling every chain-hunter /
    // adversarial crash as a path-hunter error.
    type PromiseMeta = { hunterType: string; batchIdx: number };
    let metaFindingsCount = 0;

    // Inline helper: dispatch a wave of meta configs in parallel, collect
    // their results into cumulative + global aggregates, and return the
    // candidates produced by this wave so the next wave can see them.
    // Used to split the meta phase into two sub-waves (slot-graph first,
    // then chain-hunter + adversarial) so slot-graph's REAL verdicts flow
    // into chain-hunter as `<slot_graph_composition_seeds>`. Without this
    // split, all meta hunters run in parallel and chain-hunter sees only
    // pattern-hunter candidates as priorCandidates.
    const dispatchMetaWave = async (
      configs: HunterConfig[],
      priorFindings: PriorFinding[],
      priorRejections: PriorRejection[],
      priorCandidates: PriorCandidate[],
    ): Promise<CandidateV2[]> => {
      const promises: Array<Promise<SingleRunResult>> = [];
      const owners: PromiseMeta[] = [];
      for (const metaConfig of configs) {
        const batches = hunterBatches.get(metaConfig.type) ?? [];
        for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
          promises.push(
            runMetaHunterCall(
              metaConfig,
              batchIdx,
              batches[batchIdx],
              systemPrompts.get(metaConfig.type)!,
              priorFindings,
              priorRejections,
              priorCandidates,
              context,
              tracer,
              metaSpanId,
            ),
          );
          owners.push({ hunterType: metaConfig.type, batchIdx });
        }
      }

      const settledList = await Promise.allSettled(promises);
      const waveCandidates: CandidateV2[] = [];

      for (let i = 0; i < settledList.length; i++) {
        const settled = settledList[i];
        const owner = owners[i] ?? { hunterType: 'unknown', batchIdx: 0 };
        if (settled.status === 'fulfilled') {
          const r = settled.value;
          allHunterResults.push({
            hunter: r.hunterType,
            round: 0, // meta-round
            batch: r.batch,
            model: r.model,
            findingsCount: r.findings.length,
            candidatesCount: r.candidates.length,
            rejectionsCount: r.rejections.length,
            costUsd: r.costUsd,
            durationMs: r.durationMs,
            effort: r.effort,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
          });
          if (r.outputStatus !== 'ok') {
            hunterOutputIssues.push({
              hunter: r.hunterType,
              round: 0,
              batch: r.batch,
              model: r.model,
              outputStatus: r.outputStatus,
              invalidCandidates: r.invalidCandidates,
              normalizationWarnings: r.normalizationWarnings,
              rawOutputChars: r.rawOutputChars,
            });
          }
          totalCost += r.costUsd;
          allFindings.push(...r.findings);
          allCandidates.push(...r.candidates);
          waveCandidates.push(...r.candidates);
          metaFindingsCount += r.findings.length;
        } else {
          const err = settled.reason instanceof Error
            ? settled.reason.message
            : String(settled.reason);
          allHunterResults.push({
            hunter: owner.hunterType,
            round: 0,
            batch: owner.batchIdx,
            model: 'unknown',
            findingsCount: 0,
            candidatesCount: 0,
            rejectionsCount: 0,
            costUsd: 0,
            durationMs: 0,
            effort: 'unknown',
            error: err,
          });
        }
      }

      return waveCandidates;
    };

    // Wave 1: slot-graph alone. Runs FIRST so its surviving candidates can
    // be injected as composition seeds for wave 2's chain-hunter.
    const wave1Configs = metaConfigs.filter((c) => c.type === 'slot-graph');
    const wave2Configs = metaConfigs.filter((c) => c.type !== 'slot-graph');

    let wave1Candidates: CandidateV2[] = [];
    if (wave1Configs.length > 0) {
      wave1Candidates = await dispatchMetaWave(
        wave1Configs,
        cumulativeFindings,
        cumulativeRejections,
        cumulativeCandidates,
      );
    }

    // Wave 2: everyone else (chain-hunter, adversarial, path-hunter alias).
    // Sees the wave-1 slot-graph candidates as part of priorCandidates so
    // `buildSlotGraphCompositionSeedsSegment` can render them in chain-
    // hunter's payload. Wave-1 returns `CandidateV2[]` (raw hunter output);
    // convert to `PriorCandidate[]` to match the dispatch signature.
    if (wave2Configs.length > 0) {
      const wave1AsPrior = wave1Candidates.map(candidateToPriorCandidate);
      await dispatchMetaWave(
        wave2Configs,
        cumulativeFindings,
        cumulativeRejections,
        [...cumulativeCandidates, ...wave1AsPrior],
      );
    }

    tracer.endSpan(metaSpanId, { meta_findings: metaFindingsCount });
    console.error(`[HUNT] Meta-hunters: ${metaFindingsCount} findings`);
  } else if (
    runMetaHunters &&
    endedEarlyAfterBarrenRoundOne &&
    metaConfigs.some((config) => config.type === 'path-hunter') &&
    context.surfaceContext?.scopeSufficiency === 'implementation-bearing' &&
    (context.recon.hunterSelectionMode ?? 'default') === 'guided'
  ) {
    const metaSpanId = tracer.startSpan('phase', 'hunt_meta_fallback', phaseSpanId);
    const fallbackConfigs = metaConfigs.filter((config) => config.type === 'path-hunter');
    console.error('\n[HUNT] Running fallback path-hunter pass after barren round 1...');

    type PromiseMeta = { hunterType: string; batchIdx: number };
    const metaPromises: Array<Promise<SingleRunResult>> = [];
    const metaPromiseOwners: PromiseMeta[] = [];
    for (const metaConfig of fallbackConfigs) {
      const batches = hunterBatches.get(metaConfig.type) ?? [];
      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        metaPromises.push(
          runMetaHunterCall(
            metaConfig,
            batchIdx,
            batches[batchIdx],
            systemPrompts.get(metaConfig.type)!,
            [],
            [],
            [],
            context,
            tracer,
            metaSpanId,
          ),
        );
        metaPromiseOwners.push({ hunterType: metaConfig.type, batchIdx });
      }
    }

    const metaResults = await Promise.allSettled(metaPromises);
    let metaFindingsCount = 0;

    for (let i = 0; i < metaResults.length; i++) {
      const settled = metaResults[i];
      const owner = metaPromiseOwners[i] ?? { hunterType: 'path-hunter', batchIdx: 0 };
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: 0,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          candidatesCount: r.candidates.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
          outputStatus: r.outputStatus,
          invalidCandidates: r.invalidCandidates,
          normalizationWarnings: r.normalizationWarnings,
          rawOutputChars: r.rawOutputChars,
        });
        if (r.outputStatus !== 'ok') {
          hunterOutputIssues.push({
            hunter: r.hunterType,
            round: 0,
            batch: r.batch,
            model: r.model,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
          });
        }
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        allCandidates.push(...r.candidates);
        metaFindingsCount += r.findings.length;
      } else {
        const err = settled.reason instanceof Error
          ? settled.reason.message
          : String(settled.reason);
        allHunterResults.push({
          hunter: owner.hunterType,
          round: 0,
          batch: owner.batchIdx,
          model: 'unknown',
          findingsCount: 0,
          candidatesCount: 0,
          rejectionsCount: 0,
          costUsd: 0,
          durationMs: 0,
          effort: 'unknown',
          error: err,
        });
      }
    }

    tracer.endSpan(metaSpanId, { meta_findings: metaFindingsCount });
    console.error(`[HUNT] Fallback path-hunter: ${metaFindingsCount} findings`);
  } else if (runMetaHunters && _meta.length > 0) {
    console.error(metaConfigs.length === 0
      ? '\n[HUNT] Skipping meta-hunters: disabled by memory policy'
      : '\n[HUNT] Skipping meta-hunters: no prior findings, no candidates, and no relational graph');
  }

  // 5. Deduplicate all findings across all rounds + meta
  const deduped = deduplicateFindings(allFindings);

  tracer.endSpan(phaseSpanId, {
    total_findings_raw: allFindings.length,
    total_findings_deduped: deduped.length,
    total_candidates: allCandidates.length,
    hunters_used: [...pattern, ...metaConfigs].map(c => c.type),
    rounds: roundsToRun,
    batches: batchCount,
    total_cost_usd: totalCost,
  });

  // AUDIT-REDISCOVERY CANDIDATE TAGGING (protocol-agnostic). Runs after
  // all hunter output is collected but BEFORE candidate-promotion sees the
  // candidate ledger. Every candidate is checked against the matched
  // protocol profile's `historicalExploitClasses` regardless of the
  // hunter-assigned status — we don't trust the hunter to always
  // self-falsify a re-discovery.
  //
  // Tagged candidates carry the matched class so candidate-promotion can
  // refuse to promote them to findings, and the report layer can bucket
  // them into an explicit AUDIT-REDISCOVERY section.
  //
  // FINDINGS are tagged elsewhere: the falsifier audit-rediscovery gate
  // (src/verify/falsifier.ts) handles already-elevated findings during
  // falsification, setting `falsification.status = 'triage' | 'needs-context'`
  // and `reportabilityBlocker = 'AUDIT-REDISCOVERY: ...'`. Doing it twice
  // here would double-prefix the blocker string. Single source of truth
  // per finding.
  const protocolEntry = context.protocolMatch?.entry;
  const historicalClasses = protocolEntry?.historicalExploitClasses ?? [];
  const typedRules = protocolEntry?.notABugRules ?? [];
  const protocolId = protocolEntry?.id ?? 'unknown';
  const dedupedCandidates = deduplicateCandidates(allCandidates);
  let auditRediscoveryTagged = 0;
  let notABugRuleTagged = 0;

  // Convert a candidate to the FindingV2 shape the matcher consumes.
  // Hoist out of the loop so we only build the shim object once per
  // candidate even when both matchers run.
  const candidateToFindingShape = (c: CandidateV2): FindingV2 => ({
    id: c.id,
    type: c.type as FindingV2['type'],
    severity: (c.severityGuess ?? 'medium') as FindingV2['severity'],
    confidence: 0,
    chain: 'evm' as FindingV2['chain'],
    file: c.file,
    lines: c.lines ?? [1, 1],
    function: c.function,
    codeSnippet: '',
    description: c.hypothesis,
    brokenAssumption: c.rootCause ?? c.invariant,
    exploitScenario: [c.evidence, c.nextProbe].filter(Boolean) as string[],
    prerequisites: [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: '',
    perspective: c.hunter,
  });

  if (historicalClasses.length > 0 || typedRules.length > 0) {
    for (const candidate of dedupedCandidates) {
      // (a) historicalExploitClasses match — already-public exploit class.
      if (historicalClasses.length > 0) {
        const match = matchesHistoricalExploitClass(
          {
            type: candidate.type,
            description: candidate.hypothesis,
            brokenAssumption: candidate.rootCause ?? candidate.invariant,
            exploitScenario: [candidate.evidence, candidate.nextProbe].filter(Boolean) as string[],
          },
          historicalClasses,
        );
        if (match) {
          candidate.auditRediscoveryMatch = {
            matchedClass: match.class,
            phraseHits: match.phraseHits,
            overlapCount: match.overlapCount,
            overlapRatio: match.overlapRatio,
          };
          auditRediscoveryTagged++;
        }
      }

      // (b) typed notABugRule match with authoritative-docs gating.
      // Mirrors falsifier.ts:1018-1063 auto-reject logic for findings,
      // applied symmetrically at candidate stage. Only rules that cite
      // authoritative documentation (Spearbit/Blackthorn/Immunefi/CVE/
      // protocol docs) trigger the block — softer "convention" rules are
      // left for the falsifier's severity-aware downgrade path.
      if (typedRules.length > 0 && !candidate.notABugRuleMatch) {
        const matches = matchNotABugRules(
          candidateToFindingShape(candidate),
          typedRules,
          { protocolId },
          { validateAtLoad: false },
        );
        // pickActiveMatch with score >= 0.6 + confidence >= medium mirrors
        // the active threshold used in falsifier.ts:999.
        const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'medium');
        if (active && citesAuthoritativeDocumentation(active.rule.killReason ?? '')) {
          candidate.notABugRuleMatch = {
            ruleId: active.rule.id,
            killReason: preserveForTrace(active.rule.killReason ?? ''),
            score: active.score,
            confidence: active.rule.confidence ?? 'medium',
          };
          notABugRuleTagged++;
        }
      }
    }

    if (auditRediscoveryTagged > 0 || notABugRuleTagged > 0) {
      console.error(
        `[HUNT] Candidate audit-rediscovery tagger: ` +
        `${auditRediscoveryTagged} historicalExploitClass match(es) ` +
        `(of ${historicalClasses.length} class entries), ` +
        `${notABugRuleTagged} authoritative-docs notABugRule match(es) ` +
        `(of ${typedRules.length} typed rules) ` +
        `against protocol '${protocolId}'. ` +
        `Tagged candidates will NOT be promoted to findings.`
      );
    }
  }

  return {
    findings: deduped,
    candidates: dedupedCandidates,
    totalFindingsRaw: allFindings.length,
    hunterResults: allHunterResults,
    hunterOutputIssues,
    totalCostUsd: totalCost,
  };
}

// ─── Meta-Hunter Call ────────────────────────────────────────────────────────

/**
 * Run a meta-hunter after all pattern rounds complete.
 * Path-hunter receives a call-graph-driven preamble; adversarial gets
 * profit-first framing grounded in the same prior audit context.
 */
async function runMetaHunterCall(
  config: HunterConfig,
  batchIdx: number,
  batch: FileContent[],
  systemPrompt: string,
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
  priorCandidates: PriorCandidate[],
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<SingleRunResult> {
  const spanId = tracer.startSpan(
    'phase',
    `meta_${config.type}_b${batchIdx}`,
    parentSpanId,
  );

  // Meta-hunter effort is split per type, NOT a single 'max' hardcode.
  // History: the original line was `const effort = 'max' as const` and the
  // Fix #3 from 2026-06-02 attempted to dial adversarial down via
  // DEFAULT_EFFORT.hunter_adversarial — that field is never consulted on
  // this path, so the change had ZERO runtime effect. Result observed in
  // the post-fix run: `[adversarial] 0 findings, 0 candidates ($4.0919)`
  // because at `max` on Opus 4.7 the extended-thinking budget swallows
  // the output budget and the model exits before emitting structured JSON.
  //
  //   - adversarial: 'high' — reasoning capacity is still substantial
  //     (Opus 4.7) but the output budget is preserved. The hunter's job
  //     is to compose adversarial attack chains, not exhaustive proof —
  //     a smaller thinking budget is appropriate.
  //   - chain-hunter / path-hunter: 'max' kept — these genuinely benefit
  //     from deep synthesis of the relational graph and prior candidates;
  //     they tend to emit terse single-line citations so the output budget
  //     isn't strained the same way.
  //
  // Override via ARGUS_META_HUNTER_EFFORT={low|medium|high|xhigh|max} as
  // an escape hatch — applies to all meta types uniformly.
  const envEffort = (process.env.ARGUS_META_HUNTER_EFFORT ?? '').toLowerCase();
  const isValidEffort = (
    e: string,
  ): e is 'low' | 'medium' | 'high' | 'xhigh' | 'max' =>
    e === 'low' || e === 'medium' || e === 'high' || e === 'xhigh' || e === 'max';
  const effort: 'low' | 'medium' | 'high' | 'xhigh' | 'max' = isValidEffort(envEffort)
    ? envEffort
    : config.type === 'adversarial'
      ? 'high'
      : 'max';
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[HUNTER ${config.type} meta b${batchIdx}][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  // Chain-hunter (and legacy path-hunter alias) get the same call-graph-driven
  // preamble. Both consume the relational graph injected below, but the
  // preamble adds the legacy `<call_graph>` view + value-locations + role
  // map + prior findings so the model has multiple complementary lenses.
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  const priorFindingSummary = priorFindings.map(f => ({
    id: f.id,
    type: f.type,
    location: { file: f.file, function: f.function },
  }));

  let preamble = '';
  const isChainOrPath = config.type === 'chain-hunter' || config.type === 'path-hunter';
  if (isChainOrPath && context.protocolMatch && callGraph) {
    preamble = buildPathHunterPreamble(
      context.protocolMatch,
      callGraph,
      context.valueLocations ?? [],
      priorFindingSummary,
      context.hypotheses,
      context.invariants,
      context.profile.chain,
      context.stateDependencies,
      context.unresolvedDependencies,
    );
    // D4: strip the legacy <call_graph>/<state_dependencies> blocks for
    // chain-hunter/path-hunter — they already get the same content (and
    // more) via the personalized <relational_context> slice. Other hunters
    // keep the legacy blocks intact.
    preamble = stripLegacyGraphBlocks(preamble);
  }

  // Splice the pre-computed relational-graph slice (personalized for this
  // hunter type) ABOVE the preamble. Chain-hunter relies on it, but pattern
  // hunters also benefit (cross-contract context the per-file batch wouldn't
  // otherwise see).
  //
  // D3: when the relational graph is unavailable (pre-flight failed OR
  // empty), DROP the empty `<relational_context>` slice for chain-hunter
  // and instead inject `<relational_context_unavailable>` so the prompt
  // doesn't keep claiming the graph is ground truth.
  const { directive: unavailableDirective, slice: relationalSlice } =
    buildChainHunterRelationalSegment(config.type, context);
  const invariantsSegment = buildProtocolInvariantsSegment(config.type, context);
  const slotGraphSegment = buildSlotGraphSegment(config.type, context);
  // Slot-graph composition seeds — chain-hunter only, only meaningful when
  // slot-graph ran first and produced surviving candidates in the same meta
  // phase. Empty for any other hunter or when no slot-graph candidates
  // exist in priorCandidates yet.
  const slotGraphSeedsSegment = buildSlotGraphCompositionSeedsSegment(
    config.type,
    priorCandidates,
  );

  const priorContext = [
    buildRootCauseContext(priorFindings, priorRejections),
    formatPriorRoundContext(priorFindings, priorRejections, priorCandidates, HUNTER_ROUNDS),
  ].filter(Boolean).join('\n\n');

  const codeContent = formatBatchCode(batch, context.profile.language);
  // Per-hunter meta-task directive. Slot-graph and chain-hunter both need
  // different framing than the original "compose stronger chains from prior
  // findings or return empty" directive — verified broken in run9:
  //   - slot-graph received the directive AND its own "judge each
  //     hypothesis" prompt. The LLM tried to obey both, blew the output
  //     budget on H-001, then emitted a fallback empty JSON.
  //   - chain-hunter literally followed the directive and returned
  //     `{"findings":[],"candidates":[]}` (31 chars) because prior
  //     candidates were dominated by acknowledged-class re-discoveries —
  //     no "stronger chain" existed by the directive's bar.
  const synthesisDirective = (() => {
    if (config.type === 'slot-graph') {
      // Slot-graph's task is structured judgment of pre-computed
      // (W, R, gates) hypotheses — NOT synthesis from prior findings.
      // The <slot_graph_hypotheses> block is its input; the slot-graph.md
      // prompt is its task. No meta directive needed.
      return '';
    }
    if (config.type === 'chain-hunter' || config.type === 'path-hunter') {
      // Chain-hunter composes multi-step chains. Allow it to emit
      // candidates with `status: needs-context` for the most plausible
      // chains even when they're not strictly STRONGER than prior
      // findings — corroborating composition has value when prior
      // candidates are mostly known classes.
      //
      // The "SHOULD NOT return empty" rule was added to fix run9's
      // chain-hunter returning exactly `{}` on dominated-by-known-class
      // priors. With slot-graph seeds now also injected, the input space
      // is richer — but if seeds + invariants + prior all yield no
      // plausible composition, forcing a low-quality emission just
      // pollutes the falsifier. The directive now permits empty output
      // when every source is genuinely weak.
      return [
        '<meta_hunter_task>',
        'You compose multi-step attack chains across the relational graph using prior findings, slot-graph composition seeds, and protocol invariants as seed material.',
        'Emit:',
        '  1. A FINDING when a composed chain demonstrates a NEW exploit not visible in any single prior root cause.',
        '  2. A CANDIDATE (status: needs-context) for the most plausible composed chain you can build from the prior material, even if you cannot prove novelty.',
        '  3. A FINDING when a code path violates one of the explicit `<protocol_invariants>` listed below.',
        'You MAY return an empty result ONLY if ALL of the following hold:',
        '  (a) `<slot_graph_composition_seeds>` is absent or contains no seed with non-trivial graph fan-out reachable from an attacker-controlled entry, AND',
        '  (b) `<prior_audit_context>` contains only acknowledged-class re-discoveries with no composable extension, AND',
        '  (c) No protocol invariant has a defensible violation path through the relational graph.',
        'Otherwise, emit the strongest candidate-grade composition you can defend and let the falsifier disprove it. Forcing weak compositions when all three inputs are genuinely empty just pollutes the ledger.',
        '</meta_hunter_task>',
      ].join('\n');
    }
    // Default meta-hunter directive (adversarial + future meta types).
    return [
      '<meta_hunter_task>',
      'You are operating on deduplicated root causes from earlier rounds, not fresh raw findings.',
      'Only emit a finding if you either:',
      '1. compose multiple prior root causes into a new exploit chain, or',
      '2. discover a materially broader root cause that collapses weaker variants into one stronger attack-centric report.',
      '3. find a code path that violates one of the explicit `<protocol_invariants>` listed below.',
      'If you cannot produce a stronger synthesized attack than the prior root causes/candidates already imply, AND no invariant-violation path exists, return {"findings":[],"candidates":[]}.',
      '</meta_hunter_task>',
    ].join('\n');
  })();
  const payload = buildHunterPayload(
    priorContext,
    context,
    config.type as HunterType,
    [
      synthesisDirective,
      unavailableDirective,
      invariantsSegment,
      slotGraphSegment,
      slotGraphSeedsSegment,
      relationalSlice,
      preamble,
      codeContent,
    ].filter(Boolean).join('\n\n'),
  );

  try {
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: payload.variableTail.length > 0 ? payload.variableTail : payload.prompt,
        cacheableUserPrefix: payload.variableTail.length > 0 ? payload.cacheablePrefix : undefined,
        model: config.model,
        systemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
        callName: `hunter_${config.type}_meta_b${batchIdx}`,
        maxTurns: metaHunterMaxTurns(),
        effort,
        cwd: context.repoPath,
        outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
        onProgress,
      },
      tracer,
      spanId,
    );

    const parsedOutput = parseDirectHunterFindings(result.text, config.type, {
      stopReason: result.stopReason,
      outputTokens: result.usage.output_tokens,
    });
    const findings = parsedOutput.findings.map(raw =>
      rawFindingToV2(raw, context, config.type, 0),
    );
    const candidates = parsedOutput.candidates.map(raw =>
      rawCandidateToV2(raw, config.type, 0, batchIdx),
    );
    const rejections: PriorRejection[] = [];

    for (const f of findings) {
      const findingSpanId = tracer.startSpan('finding', f.id, spanId);
      tracer.endSpan(findingSpanId, {
        finding_id: f.id,
        type: f.type,
        severity: f.severity,
        file: f.file,
        function: f.function,
        hunter: config.type,
        round: 0,
        batch: batchIdx,
      });
      f.trace_id = findingSpanId;
    }

    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      batch: batchIdx,
      effort,
      findings_count: findings.length,
      candidates_count: candidates.length,
      invalid_candidates: parsedOutput.invalidCandidates,
      normalization_warnings: parsedOutput.normalizationWarnings,
      output_status: parsedOutput.outputStatus,
      raw_output_chars: result.text.length,
      // Preserve the FULL raw model output in the trace. When a hunter
      // emits 0 findings + 0 candidates (e.g., the polygon-run3
      // adversarial $2.65 zero-output case), the only forensic signal
      // left is the raw text — without it we can't tell whether the
      // model produced no output, malformed JSON, an error message, or
      // ran out of budget mid-emit. Disk space is cheaper than re-running.
      // Cap via ARGUS_TRACE_TRUNCATE_CHARS (default unlimited).
      raw_output: preserveForTrace(result.text),
      cost_usd: result.costUsd,
    });

    // C4: emit graph-citation telemetry for chain-hunter (and path-hunter
    // alias). Reveals how many of the nodes we injected actually got cited
    // back, so we can tell whether the slice is doing useful work.
    logChainHunterCitations(context, config.type, findings);

    return {
      hunterType: config.type,
      round: 0,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      candidates,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
      outputStatus: parsedOutput.outputStatus,
      invalidCandidates: parsedOutput.invalidCandidates,
      normalizationWarnings: parsedOutput.normalizationWarnings,
      rawOutputChars: result.text.length,
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, { error: errorMsg });
    throw err;
  }
}

// ─── Single Hunter Call ─────────────────────────────────────────────────────

interface SingleRunResult {
  hunterType: string;
  round: number;
  batch: number;
  model: string;
  effort: string;
  findings: FindingV2[];
  candidates: CandidateV2[];
  rejections: PriorRejection[];
  costUsd: number;
  durationMs: number;
  outputStatus: HunterOutputStatus;
  invalidCandidates: number;
  normalizationWarnings: string[];
  rawOutputChars: number;
}

/**
 * Execute one hunter call: one type, one round, one batch.
 *
 * Prompt assembly:
 *   - System prompt: tuned .md file, byte-for-byte, with a minimal
 *     transport shim that asks for direct JSON output
 *   - User prompt: structured context + source code only
 */
async function runSingleHunterCall(
  config: HunterConfig,
  roundConfig: RoundConfig,
  batchIdx: number,
  batch: FileContent[],
  systemPrompt: string,
  priorContext: string,
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<SingleRunResult> {
  const { round } = roundConfig;
  const effort = roundConfig.effortOverride ?? config.effort;
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[HUNTER ${config.type} r${round} b${batchIdx}][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  const spanId = tracer.startSpan(
    'phase',
    `hunter_${config.type}_round${round}_b${batchIdx}`,
    parentSpanId,
  );

  const codeContent = formatBatchCode(batch, context.profile.language);
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  const isChainOrPathSingle = config.type === 'chain-hunter' || config.type === 'path-hunter';
  let preamble =
    isChainOrPathSingle && context.protocolMatch && callGraph
      ? buildPathHunterPreamble(
          context.protocolMatch,
          callGraph,
          context.valueLocations ?? [],
          [],
          context.hypotheses,
          context.invariants,
          context.profile.chain,
          context.stateDependencies,
          context.unresolvedDependencies,
        )
      : '';
  // D4: strip the legacy <call_graph>/<state_dependencies> blocks for
  // chain-hunter/path-hunter — they get the same content via the
  // personalized <relational_context> slice.
  if (isChainOrPathSingle && preamble) {
    preamble = stripLegacyGraphBlocks(preamble);
  }
  // Pull pre-computed relational-graph slice (per-hunter personalized).
  //
  // D3: when the graph is unavailable for chain-hunter/path-hunter, drop
  // the empty slice and inject the unavailable directive instead so the
  // prompt knows it must fall back to source-reading.
  const { directive: unavailableDirectiveSingle, slice: relationalSliceSingle } =
    buildChainHunterRelationalSegment(config.type, context);
  const invariantsSegmentSingle = buildProtocolInvariantsSegment(config.type, context);
  const slotGraphSegmentSingle = buildSlotGraphSegment(config.type, context);
  const payload = buildHunterPayload(
    priorContext,
    context,
    config.type as HunterType,
    [
      unavailableDirectiveSingle,
      invariantsSegmentSingle,
      slotGraphSegmentSingle,
      relationalSliceSingle,
      preamble,
      codeContent,
    ].filter(Boolean).join('\n\n'),
  );

  try {
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: payload.variableTail.length > 0 ? payload.variableTail : payload.prompt,
        cacheableUserPrefix: payload.variableTail.length > 0 ? payload.cacheablePrefix : undefined,
        model: config.model,
        systemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
        callName: `hunter_${config.type}_round${round}_b${batchIdx}`,
        maxTurns: hunterMaxTurns(),
        effort,
        cwd: context.repoPath,
        outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
        onProgress,
      },
      tracer,
      spanId,
    );

    const parsedOutput = parseDirectHunterFindings(result.text, config.type, {
      stopReason: result.stopReason,
      outputTokens: result.usage.output_tokens,
    });
    const findings = parsedOutput.findings.map(raw =>
      rawFindingToV2(raw, context, config.type, round),
    );
    const candidates = parsedOutput.candidates.map(raw =>
      rawCandidateToV2(raw, config.type, round, batchIdx),
    );
    const rejections: PriorRejection[] = [];

    // Log each finding as a span
    for (const f of findings) {
      const findingSpanId = tracer.startSpan('finding', f.id, spanId);
      tracer.endSpan(findingSpanId, {
        finding_id: f.id,
        type: f.type,
        severity: f.severity,
        file: f.file,
        function: f.function,
        hunter: config.type,
        round,
        batch: batchIdx,
      });
      f.trace_id = findingSpanId;
    }

    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      round,
      batch: batchIdx,
      effort,
      findings_count: findings.length,
      candidates_count: candidates.length,
      rejections_count: rejections.length,
      invalid_candidates: parsedOutput.invalidCandidates,
      normalization_warnings: parsedOutput.normalizationWarnings,
      output_status: parsedOutput.outputStatus,
      raw_output_chars: result.text.length,
      // Full raw model output — see the meta-hunter span for rationale.
      raw_output: preserveForTrace(result.text),
      cost_usd: result.costUsd,
      token_usage: result.usage,
    });

    // C4: emit chain-hunter graph-citation telemetry from the single-call
    // path too (covers fallback path-hunter pass + any future direct
    // chain-hunter dispatch outside the meta path).
    logChainHunterCitations(context, config.type, findings);

    return {
      hunterType: config.type,
      round,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      candidates,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
      outputStatus: parsedOutput.outputStatus,
      invalidCandidates: parsedOutput.invalidCandidates,
      normalizationWarnings: parsedOutput.normalizationWarnings,
      rawOutputChars: result.text.length,
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      round,
      batch: batchIdx,
      effort,
      error: errorMsg,
    });
    throw err;
  }
}

// ─── Finding Conversion ─────────────────────────────────────────────────────

function rawFindingToV2(
  raw: RawFinding,
  context: AuditContext,
  hunterType: string,
  round: number,
): FindingV2 {
  const finding: FindingV2 = {
    // Base Finding fields
    id: raw.id,
    type: raw.type as FindingV2['type'],
    severity: capSeverity(
      raw.severity as FindingV2['severity'],
      context.memoryPolicy?.hunterSeverityCaps?.[hunterType],
    ) as FindingV2['severity'],
    confidence: 0, // deprecated in v2 — use reasoning chain instead
    chain: context.profile.chain,
    file: raw.location.file,
    lines: [raw.location.line ?? 0, raw.location.endLine ?? raw.location.line ?? 0],
    function: raw.location.function,
    codeSnippet: raw.evidence.codeSnippet,
    description: raw.evidence.description,
    brokenAssumption: raw.evidence.brokenAssumption,
    exploitScenario: raw.evidence.exploitScenario,
    prerequisites: raw.evidence.prerequisites,
    recommendation: raw.recommendation,
    references: raw.references ?? [],
    validated: false,
    excluded: false,

    // V2 extensions
    trace_id: '', // set after span creation
    audit_id: context.auditId,
    perspective: `${hunterType}_r${round}`,
    reasoning: inferReasoningFromRawFinding(raw.evidence, hunterType),

    // Carry exploit path through for falsifier path tracing
    hunterExploitPath: raw.exploitPath
      ? {
          entryPoint: raw.exploitPath.entryPoint,
          sinkOperation: raw.exploitPath.sinkOperation,
          attackerControlAtSink: raw.exploitPath.attackerControlAtSink as 'full' | 'partial',
          economicModel: raw.exploitPath.economicModel,
        }
      : undefined,
  };
  finding.rootCauseKey = deriveRootCauseKey({
    type: finding.type,
    file: finding.file,
    function: finding.function,
    description: finding.description,
    brokenAssumption: finding.brokenAssumption,
    hunterExploitPath: finding.hunterExploitPath,
  });
  return finding;
}

function rawCandidateToV2(
  raw: RawCandidate,
  hunterType: string,
  round: number,
  batch: number,
): CandidateV2 {
  return {
    id: raw.id,
    type: raw.type,
    status: raw.status,
    severityGuess: raw.severityGuess,
    file: raw.location.file,
    function: raw.location.function,
    lines: raw.location.line
      ? [raw.location.line, raw.location.endLine ?? raw.location.line]
      : undefined,
    hypothesis: raw.hypothesis,
    evidence: raw.evidence,
    nextProbe: raw.nextProbe,
    blocker: raw.blocker,
    rootCause: raw.rootCause,
    invariant: raw.invariant,
    invariantTargetId: raw.invariantTargetId,
    actor: raw.actor,
    controlledVariables: raw.controlledVariables,
    impactAsset: raw.impactAsset,
    falsificationCondition: raw.falsificationCondition,
    probeType: raw.probeType,
    runtimeDependency: raw.runtimeDependency,
    severityRationale: raw.severityRationale,
    duplicateRisk: raw.duplicateRisk,
    hunter: hunterType,
    round,
    batch,
  };
}

function candidateToPriorCandidate(candidate: CandidateV2): PriorCandidate {
  return {
    id: candidate.id,
    type: candidate.type,
    status: candidate.status,
    severityGuess: candidate.severityGuess,
    file: candidate.file,
    function: candidate.function,
    hypothesis: candidate.hypothesis,
    evidence: candidate.evidence,
    nextProbe: candidate.nextProbe,
    blocker: candidate.blocker,
    rootCause: candidate.rootCause,
    invariant: candidate.invariant,
    invariantTargetId: candidate.invariantTargetId,
    actor: candidate.actor,
    controlledVariables: candidate.controlledVariables,
    impactAsset: candidate.impactAsset,
    falsificationCondition: candidate.falsificationCondition,
    probeType: candidate.probeType,
    runtimeDependency: candidate.runtimeDependency,
    severityRationale: candidate.severityRationale,
    duplicateRisk: candidate.duplicateRisk,
    hunter: candidate.hunter,
  };
}

function ensureUniqueFindingIds(findings: FindingV2[]): FindingV2[] {
  const seen = new Map<string, number>();
  return findings.map((finding) => {
    const count = seen.get(finding.id) ?? 0;
    seen.set(finding.id, count + 1);
    if (count === 0) return finding;
    return {
      ...finding,
      originalFindingId: finding.originalFindingId ?? finding.id,
      id: `${finding.id}-${count + 1}`,
    };
  });
}

// ─── Prior-Round Dedup Helpers ──────────────────────────────────────────────

/**
 * Dedup prior findings so the context injected into subsequent rounds
 * isn't bloated with duplicates from parallel hunter calls in the same round.
 */
function deduplicatePriorFindings(findings: PriorFinding[]): PriorFinding[] {
  const seen = new Map<string, { finding: PriorFinding; count: number }>();
  for (const f of findings) {
    const key = `${f.file}::${f.function ?? ''}::${f.type}`;
    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, { finding: f, count: f.corroborationCount ?? 1 });
    } else {
      existing.count += (f.corroborationCount ?? 1);
      // Keep the longer description (more detail)
      if (f.description.length > existing.finding.description.length) {
        existing.finding = f;
      }
    }
  }
  return Array.from(seen.values()).map(({ finding, count }) => ({
    ...finding,
    corroborationCount: count,
  }));
}

function deduplicatePriorRejections(rejections: PriorRejection[]): PriorRejection[] {
  const seen = new Map<string, PriorRejection>();
  for (const r of rejections) {
    const key = `${r.type.toLowerCase()}::${r.file}::${r.function}`;
    if (!seen.has(key)) {
      seen.set(key, r);
    }
  }
  return Array.from(seen.values());
}

function deduplicatePriorCandidates(candidates: PriorCandidate[]): PriorCandidate[] {
  const seen = new Map<string, PriorCandidate>();
  for (const c of candidates) {
    const key = `${c.type.toLowerCase()}::${c.file}::${c.function ?? ''}::${normalizeIdentifier(c.hypothesis).slice(0, 80)}`;
    const existing = seen.get(key);
    if (!existing || c.evidence.length + c.nextProbe.length > existing.evidence.length + existing.nextProbe.length) {
      seen.set(key, c);
    }
  }
  return Array.from(seen.values());
}

function deduplicateCandidates(candidates: CandidateV2[]): CandidateV2[] {
  const seen = new Map<string, CandidateV2>();
  for (const c of candidates) {
    const key = `${c.type.toLowerCase()}::${c.file}::${c.function ?? ''}::${normalizeIdentifier(c.hypothesis).slice(0, 80)}`;
    const existing = seen.get(key);
    if (!existing || c.evidence.length + c.nextProbe.length > existing.evidence.length + existing.nextProbe.length) {
      seen.set(key, c);
    }
  }
  return ensureUniqueCandidateIds(Array.from(seen.values()));
}

function ensureUniqueCandidateIds(candidates: CandidateV2[]): CandidateV2[] {
  const seen = new Map<string, number>();
  return candidates.map((candidate) => {
    const count = seen.get(candidate.id) ?? 0;
    seen.set(candidate.id, count + 1);
    if (count === 0) return candidate;
    return {
      ...candidate,
      id: `${candidate.id}-${count + 1}`,
    };
  });
}

// ─── Final Deduplication ────────────────────────────────────────────────────

/**
 * Deduplicate findings by a protocol-agnostic root-cause fingerprint.
 * When duplicates exist, keep the one with better evidence.
 *
 * Evidence quality heuristic: score = concrete fields present + exploit step count.
 * Severity is a tiebreaker, not the primary selector — a detailed medium
 * beats a vague critical because the falsifier needs evidence to work with.
 * Corroboration count and merged provenance are recorded.
 */
export function deduplicateFindings(findings: FindingV2[]): FindingV2[] {
  const severityOrder: Record<string, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
  };

  const seen = new Map<string, {
    finding: FindingV2;
    sources: Set<string>;
    ids: Set<string>;
    types: Set<string>;
    variants: Set<string>;
  }>();

  for (const f of findings) {
    const key = variantAwareFindingKey(f);
    const existing = seen.get(key);
    const variant = [
      f.hunterExploitPath?.sinkOperation ?? f.function ?? 'unknown-sink',
      f.exploitScenario?.join(' -> ') ?? f.description.slice(0, 160),
    ].join(' | ');

    if (!existing) {
      seen.set(key, {
        finding: f,
        sources: new Set([f.perspective]),
        ids: new Set([f.id]),
        types: new Set([f.type]),
        variants: new Set([variant]),
      });
    } else {
      existing.sources.add(f.perspective);
      existing.ids.add(f.id);
      existing.types.add(f.type);
      existing.variants.add(variant);
      // Keep the better-evidenced version; severity is tiebreaker
      const newScore = evidenceScore(f);
      const oldScore = evidenceScore(existing.finding);
      if (
        newScore > oldScore ||
        (newScore === oldScore &&
          severityOrder[f.severity] > severityOrder[existing.finding.severity])
      ) {
        existing.finding = f;
      }
    }
  }

  // Annotate findings with corroboration count (structured field + reasoning prose)
  const primaryDeduped = ensureUniqueFindingIds(Array.from(seen.entries()).map(([rootCauseKey, { finding, sources, ids, types, variants }]) => ({
    ...finding,
    rootCauseKey,
    corroborationCount: sources.size,
    mergedFindingIds: [...ids].sort(),
    variantTypes: [...types].sort(),
    mergedVariants: [...variants].sort(),
    sourcePerspectives: [...sources].sort(),
    reasoning: finding.reasoning
      ? {
          ...finding.reasoning,
          evidence_for: [
            ...finding.reasoning.evidence_for,
            ...(sources.size > 1
              ? [`Corroborated by ${sources.size} independent sources: ${[...sources].join(', ')}`]
              : []),
            ...(types.size > 1
              ? [`Merged duplicate variants into root cause ${rootCauseKey}: ${[...types].join(', ')}`]
              : []),
          ],
        }
      : undefined,
  })));

  // Location-based fallback merge: two findings that share (file, function) and
  // have overlapping line ranges describe the same bug even when
  // `classifyMechanismFamily` puts them in different families (e.g., F1 was
  // emitted twice as `accounting-invariant-break` AND
  // `logic-error-reward-inflation` — same file, same function, overlapping
  // lines, different mechanism token → different rootCauseKey → primary dedup
  // missed them). This second pass closes that hole without weakening the
  // primary key.
  return mergeFindingsByLocation(primaryDeduped, severityOrder);
}

/**
 * Merge findings that the primary rootCauseKey dedup missed because the
 * mechanism family classifier produced different keys for the same bug.
 * Groups by (file, function); within a group, merges findings whose line
 * ranges overlap or are adjacent (within 4 lines) AND whose asset/actor
 * variant tokens agree (so we don't accidentally collapse same-location
 * findings about distinct assets — e.g., USDC and WETH withdraw paths).
 * The merged finding keeps the higher-evidence version (same tiebreaker
 * as primary dedup) and accumulates all source ids + perspectives.
 */
function findingAssetActorSignature(f: FindingV2): string {
  const text = [
    f.description,
    f.brokenAssumption ?? '',
    f.exploitScenario?.join(' ') ?? '',
    f.prerequisites?.join(' ') ?? '',
    f.hunterExploitPath?.sinkOperation ?? '',
  ].join(' ').toLowerCase();
  const actor = extractVariantToken(text, [
    /\b(actor|attacker|caller|user|owner|admin|keeper|liquidator|borrower|depositor|staker)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(anyone|owner|admin|keeper|liquidator|borrower|depositor|staker|attacker)\b/i,
  ]);
  const asset = extractVariantToken(text, [
    /\b(asset|token|collateral|debt|reward|share|underlying)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(usdc|usdt|dai|weth|eth|wbtc|share|reward|collateral|debt)\b/i,
  ]);
  return `${actor}|${asset}`;
}

function mergeFindingsByLocation(
  findings: FindingV2[],
  severityOrder: Record<string, number>,
): FindingV2[] {
  if (findings.length <= 1) return findings;

  const byLocation = new Map<string, FindingV2[]>();
  for (const f of findings) {
    if (!f.file || !f.function) {
      byLocation.set(`__nolocation::${f.id}`, [f]);
      continue;
    }
    const key = `${f.file}::${f.function}`;
    const list = byLocation.get(key) ?? [];
    list.push(f);
    byLocation.set(key, list);
  }

  const overlaps = (a: [number, number] | undefined, b: [number, number] | undefined): boolean => {
    if (!a || !b) return false;
    const aStart = Math.min(a[0], a[1]);
    const aEnd = Math.max(a[0], a[1]);
    const bStart = Math.min(b[0], b[1]);
    const bEnd = Math.max(b[0], b[1]);
    return aStart <= bEnd + 4 && bStart <= aEnd + 4; // overlap or within 4 lines
  };

  const out: FindingV2[] = [];
  for (const [, group] of byLocation) {
    if (group.length === 1) {
      out.push(group[0]);
      continue;
    }
    // Cluster within the group by line-range overlap.
    const used = new Set<number>();
    for (let i = 0; i < group.length; i++) {
      if (used.has(i)) continue;
      const cluster: FindingV2[] = [group[i]];
      used.add(i);
      const sigI = findingAssetActorSignature(group[i]);
      for (let j = i + 1; j < group.length; j++) {
        if (used.has(j)) continue;
        // Same location AND overlapping lines AND matching asset/actor signature
        // (so we don't fold a USDC-withdraw finding into a WETH-withdraw one
        // just because they share file+function).
        if (
          overlaps(group[i].lines, group[j].lines) &&
          findingAssetActorSignature(group[j]) === sigI
        ) {
          cluster.push(group[j]);
          used.add(j);
        }
      }
      if (cluster.length === 1) {
        out.push(cluster[0]);
        continue;
      }
      // Pick best-evidenced as primary, merge corroboration metadata from rest.
      cluster.sort((a, b) => {
        const ea = evidenceScore(a);
        const eb = evidenceScore(b);
        if (ea !== eb) return eb - ea;
        return (severityOrder[b.severity] ?? 0) - (severityOrder[a.severity] ?? 0);
      });
      const primary = cluster[0];
      const allIds = new Set<string>([primary.id, ...(primary.mergedFindingIds ?? [])]);
      const allPerspectives = new Set<string>([primary.perspective, ...(primary.sourcePerspectives ?? [])]);
      const allTypes = new Set<string>([primary.type, ...(primary.variantTypes ?? [])]);
      for (let k = 1; k < cluster.length; k++) {
        const sec = cluster[k];
        allIds.add(sec.id);
        (sec.mergedFindingIds ?? []).forEach((id) => allIds.add(id));
        allPerspectives.add(sec.perspective);
        (sec.sourcePerspectives ?? []).forEach((p) => allPerspectives.add(p));
        allTypes.add(sec.type);
        (sec.variantTypes ?? []).forEach((t) => allTypes.add(t));
      }
      out.push({
        ...primary,
        corroborationCount: allPerspectives.size,
        mergedFindingIds: [...allIds].sort(),
        sourcePerspectives: [...allPerspectives].sort(),
        variantTypes: [...allTypes].sort(),
      });
    }
  }
  return out;
}

/**
 * Score how much concrete evidence a finding carries.
 * Each present field = +1, exploit scenario steps add fractional credit.
 * This is a heuristic — the point is "detailed medium > vague critical".
 */
function evidenceScore(f: FindingV2): number {
  let score = 0;
  if (f.codeSnippet) score += 1;
  if (f.brokenAssumption) score += 1;
  if (f.prerequisites?.length) score += 1;
  if (f.exploitScenario?.length) score += Math.min(f.exploitScenario.length, 3) * 0.5;
  if (f.description && f.description.length > 100) score += 0.5;
  return score;
}
