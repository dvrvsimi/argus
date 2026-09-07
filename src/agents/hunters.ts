/**
 * V2 Hunter Definitions — restores V1's hunter-type model on SDK infrastructure.
 *
 * Each hunter type maps to:
 *   1. A tuned prompt file (15-19KB, weeks of iteration) loaded byte-for-byte as system prompt
 *   2. A chain folder for prompt resolution (evm/solana/soroban + chain-agnostic)
 *   3. A model assignment (sonnet for pattern hunters, opus for adversarial)
 *   4. An effort level
 *
 * Hunter selection is recon-driven: recon returns the list of applicable hunter
 * types based on chain detection. This module validates/resolves those selections.
 *
 * Progressive Rounds (replaces V1 brute-force repetition):
 *   Round 1: Fresh sweep at base effort — catches the obvious.
 *   Round 2: Receives Round 1 findings+candidates+rejections, higher effort — digs into gaps.
 *   Round 3: Receives all prior context, max effort — creative multi-step chains.
 *   Runs are sequential BY ROUND, parallel WITHIN a round.
 */

import { DEFAULT_EFFORT, resolveModelForRole, type EffortLevel } from '../engine/sdk-client.js';
import { createHash } from 'node:crypto';
import type { ChainType, FileContent } from '../types/index.js';

// ─── Constants ──────────────────────────────────────────────────────────────

/** Number of progressive rounds per hunter per batch. */
export const HUNTER_ROUNDS = 3;

/** Max tokens per legacy source batch (same as V1). */
export const MAX_TOKENS_PER_BATCH = 100_000;

/** Chars per token estimate (same as V1). */
export const CHARS_PER_TOKEN = 4;

/** Max characters per source code batch. */
export const MAX_CHARS_PER_BATCH = MAX_TOKENS_PER_BATCH * CHARS_PER_TOKEN;

// ─── Round Configuration ───────────────────────────────────────────────────

/**
 * Progressive round strategy. Each round has:
 *   - effort escalation (increasing compute budget)
 *   - a user-prompt directive scoping what this round should focus on
 *   - the previous rounds' findings + candidates + rejections injected as XML context
 *
 * The system prompt (tuned .md file) is IDENTICAL across rounds — the diversity
 * comes from the user-prompt directive and the prior-round context, not from
 * mutating the carefully tuned attack procedures.
 */
export interface RoundConfig {
  /** 1-indexed round number. */
  round: number;
  /** Effort override for this round. null = use hunter's default. */
  effortOverride: EffortLevel | null;
  /**
   * Directive appended to the user prompt AFTER the code block.
   * Round 1 has no directive (fresh, unbiased sweep).
   * Rounds 2-3 reference prior findings and candidates injected via <prior_audit_context> XML.
   */
  directive: string;
}

/**
 * Effort escalation per round for standard hunters (sonnet).
 * Adversarial hunter (opus) starts at xhigh, escalates to max.
 */
function roundEffort(baseEffort: EffortLevel, round: number): EffortLevel {
  const escalation: Record<EffortLevel, EffortLevel[]> = {
    'low':    ['low', 'medium', 'high'],
    'medium': ['medium', 'high', 'xhigh'],
    'high':   ['high', 'xhigh', 'max'],
    'xhigh':  ['xhigh', 'max', 'max'],
    'max':    ['max', 'max', 'max'],
  };
  return escalation[baseEffort][Math.min(round - 1, 2)];
}

/**
 * Build the round configs for a given hunter.
 * Effort escalates per round. Directives are scoped per round.
 *
 * Escalation policy (post-2026-05-30 fix): later rounds anchor on the actual
 * `roundOneEffort` floor, NOT `config.effort`. Previously `config.effort`
 * defaulted to `'high'` (see DEFAULT_EFFORT.hunter), so pattern hunters that
 * started at `'low'` in round 1 jumped to `'xhigh'`/`'max'` in rounds 2-3 —
 * compute escalates while skepticism doesn't, manufacturing false positives.
 *
 * The round-2 directive now narrows scope to "refute or build on prior
 * candidates" so the extra budget pays for falsification, not a fresh sweep.
 */
export function buildRoundConfigs(config: HunterConfig): RoundConfig[] {
  const roundOneEffort: EffortLevel =
    config.type === 'adversarial'
      ? 'high'
      : config.type === 'chain-hunter' || config.type === 'path-hunter' || config.type === 'accounting-invariants' || config.type === 'precision-boundaries' || config.type === 'access-control'
        ? 'medium'
        : 'low';
  // access-control: bumped from 'low' to 'medium' on 2026-06-02 after the
  // Morpho-Midnight run idle-timed-out 3 rounds at 180s/360s/540s on a
  // 121K-char prompt. The baseline 'low' idle window (180s) is too tight
  // for large explicit-scope corpora where first-token can lag while the
  // model loads the context. 'medium' gives a 6-min idle ceiling, large
  // enough to absorb realistic stream-start delays without inflating
  // total spend (the underlying maxTurns still bounds the call).
  // adversarial: dropped from 'xhigh' to 'high' on the same date per
  // the orchestrator-v2 zero-output cost detector ($4.20 burned on 0
  // candidates from the Polygon run).

  return [
    {
      round: 1,
      effortOverride: roundOneEffort,
      directive: '', // fresh sweep — no bias
    },
    {
      round: 2,
      effortOverride: roundEffort(roundOneEffort, 2),
      directive: [
        '',
        '**ROUND 2 — FALSIFY OR DEEPEN PRIOR CANDIDATES**',
        '(This directive supplements your system prompt. Round 2 is NOT a fresh sweep — it is a refinement pass on round-1 output.)',
        '',
        'Round 1 produced the findings, candidates, and rejections in <prior_audit_context>. Your job this round is precision, not breadth.',
        '',
        'For EACH candidate in the prior ledger, decide one of:',
        '  1. KEEP — strengthen the exploit chain with a concrete bypass, missing precondition, or attacker-controlled trigger you can point at by line.',
        '  2. KILL — disprove it by citing the protocol-side mitigation, scope rule, or design constraint that makes the claim non-exploitable. Emit it as a rejection in your output.',
        '  3. SPLIT — break it into more-precise sub-candidates ONLY when the original conflated two distinct root causes; otherwise merge.',
        '',
        'New candidates in round 2 are only welcome when they DIRECTLY compose a prior item — a new call path, second-order effect, or cross-contract chain that the per-file round-1 scope could not see. Pattern matches that don\'t depend on prior context belong to round 1 and should be dropped.',
        '',
        'Prefer killing a weak candidate over generating a new one. Adding noise costs more than missing a marginal pattern — the falsifier later cannot tell them apart.',
      ].join('\n'),
    },
    {
      round: 3,
      effortOverride: roundEffort(roundOneEffort, 3),
      directive: [
        '',
        '**ROUND 3 — EXHAUSTIVE CREATIVE SEARCH**',
        '(This directive supplements your system prompt — your system prompt\'s attack methodology and procedures remain your primary framework. This directive narrows your search scope for this round.)',
        '',
        'Two prior audit passes completed. Their cumulative findings, candidate ledger, and rejected hypotheses are in <prior_audit_context>.',
        'DO NOT re-report anything already found.',
        'This is the final pass: only report attacks that combine multiple state transitions, contradict a prior safety assumption, or require stitching together earlier-round context.',
        'Every new finding must explicitly cite the prior finding, candidate, or rejection it extends, composes with, or bypasses.',
        'Prefer exploit chains with setup -> trigger -> extract structure. If the chain is not meaningfully multi-step, it probably belongs to an earlier round and should be dropped.',
        'Go where others wouldn\'t:',
        '- Multi-step attack chains requiring 3+ transactions (setup -> trigger -> extract)',
        '- Protocol composition attacks: what happens when this code interacts with external protocols?',
        '- Business logic flaws that don\'t fit standard vulnerability categories',
        '- Protocol-specific invariant violations: can an attacker reach a state the designers assumed impossible?',
        '- Economic attacks where profit comes from market impact, not direct theft (sandwich, oracle manipulation via external pool)',
        '- Privilege escalation chains: low-privilege action that enables high-impact exploit through intermediate state',
      ].join('\n'),
    },
  ];
}

// ─── Prior Round Context Formatting ────────────────────────────────────────

/**
 * A compact representation of a prior finding for injection into subsequent rounds.
 * Only the fields the model needs to avoid re-reporting and build on.
 */
export interface PriorFinding {
  id: string;
  type: string;
  severity: string;
  file: string;
  function?: string;
  description: string;
  /** Root-cause/variant-aware identity retained across hunt rounds. */
  identityKey?: string;
  /** How many independent hunters reported this same issue. */
  corroborationCount?: number;
}

export interface PriorRejection {
  id: string;
  type: string;
  file: string;
  function: string;
  reason: string;
}

export interface PriorCandidate {
  id: string;
  type: string;
  status: string;
  severityGuess?: string;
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
  actor?: string;
  controlledVariables?: string[];
  impactAsset?: string;
  falsificationCondition?: string;
  probeType?: string;
  runtimeDependency?: string;
  severityRationale?: string;
  duplicateRisk?: string;
  // Source hunter (e.g. 'slot-graph', 'access-control'). Used by
  // `buildSlotGraphCompositionSeedsSegment` to identify slot-graph
  // verdicts for injection as composition seeds into chain-hunter's
  // payload. Optional for backward-compat with prior-stored candidates.
  hunter?: string;
  sourcePremises?: Array<{
    kind: string;
    file: string;
    line: number;
    endLine: number;
    subject: string;
    expectation: string;
    expectedValue?: string;
  }>;
}

/**
 * Format prior findings and rejections as XML context for injection into
 * subsequent round prompts. Uses XML to match the hunter preamble convention.
 *
 * Deliberately compact — the model doesn't need full exploit paths from prior
 * rounds, just enough to know what was found/rejected and why.
 */
export function formatPriorRoundContext(
  findings: PriorFinding[],
  rejections: PriorRejection[],
  candidates: PriorCandidate[],
  completedRounds: number,
): string {
  if (findings.length === 0 && rejections.length === 0 && candidates.length === 0) {
    return '';
  }

  // Resolve conflicts: if a finding was confirmed, drop any rejection covering
  // the same type+location. Confirmed finding wins — the rejection was wrong.
  // Type is lowercased for normalization ("reentrancy" == "Reentrancy").
  const confirmedKeys = new Set<string>();
  for (const f of findings) {
    confirmedKeys.add(`${f.type.toLowerCase()}::${f.file}::${f.function ?? ''}`);
  }
  const filteredRejections = rejections.filter(r => {
    const key = `${r.type.toLowerCase()}::${r.file}::${r.function}`;
    return !confirmedKeys.has(key);
  });

  const lines: string[] = [
    `<prior_audit_context rounds_completed="${completedRounds}">`,
  ];

  if (findings.length > 0) {
    lines.push(`  <confirmed_findings count="${findings.length}">`,
      `    <!-- DO NOT re-report these. Build on them or find NEW issues. -->`);
    for (const f of findings) {
      const corrobStr = f.corroborationCount && f.corroborationCount > 1
        ? ` corroborated="${f.corroborationCount}"`
        : '';
      lines.push(
        `    <finding id="${esc(f.id)}" type="${esc(f.type)}" severity="${f.severity}" file="${esc(f.file)}"${f.function ? ` function="${esc(f.function)}"` : ''}${corrobStr}>`,
        `      ${esc(truncate(f.description, 240))}`,
        `    </finding>`,
      );
    }
    lines.push(`  </confirmed_findings>`);
  }

  if (filteredRejections.length > 0) {
    lines.push(`  <rejected_hypotheses count="${filteredRejections.length}">`,
      `    <!-- These were investigated and ruled out. Challenge the reasoning or find related vectors. -->`);
    for (const r of filteredRejections) {
      const locAttr = r.function
        ? `file="${esc(r.file)}" function="${esc(r.function)}"`
        : `file="${esc(r.file)}"`;
      lines.push(
        `    <rejection id="${esc(r.id)}" type="${esc(r.type)}" ${locAttr}>`,
        `      ${esc(truncate(r.reason, 240))}`,
        `    </rejection>`,
      );
    }
    lines.push(`  </rejected_hypotheses>`);
  }

  if (candidates.length > 0) {
    lines.push(`  <candidate_ledger count="${candidates.length}">`,
      `    <!-- Concrete smells and near-misses. Deepen, mutate, or falsify them; do not silently discard them. -->`);
    for (const c of candidates) {
      const attrs = [
        `id="${esc(c.id)}"`,
        `type="${esc(c.type)}"`,
        `status="${esc(c.status)}"`,
        c.severityGuess ? `severity_guess="${esc(c.severityGuess)}"` : '',
        `file="${esc(c.file)}"`,
        c.function ? `function="${esc(c.function)}"` : '',
        c.lines ? `lines="${c.lines[0]}-${c.lines[1]}"` : '',
      ].filter(Boolean).join(' ');
      lines.push(
        `    <candidate ${attrs}>`,
        `      <hypothesis>${esc(truncate(c.hypothesis, 240))}</hypothesis>`,
        c.rootCause ? `      <root_cause>${esc(truncate(c.rootCause, 160))}</root_cause>` : '',
        c.invariant ? `      <invariant>${esc(truncate(c.invariant, 160))}</invariant>` : '',
        `      <evidence>${esc(truncate(c.evidence, 240))}</evidence>`,
        `      <next_probe>${esc(truncate(c.nextProbe, 180))}</next_probe>`,
        c.falsificationCondition ? `      <falsification_condition>${esc(truncate(c.falsificationCondition, 160))}</falsification_condition>` : '',
        c.runtimeDependency ? `      <runtime_dependency>${esc(truncate(c.runtimeDependency, 160))}</runtime_dependency>` : '',
        c.blocker ? `      <blocker>${esc(truncate(c.blocker, 160))}</blocker>` : '',
        ...(c.sourcePremises ?? []).slice(0, 4).map((premise) =>
          `      <source_premise kind="${esc(premise.kind)}" file="${esc(premise.file)}" lines="${premise.line}-${premise.endLine}" subject="${esc(premise.subject)}" expectation="${esc(premise.expectation)}"${premise.expectedValue ? ` expected_value="${esc(premise.expectedValue)}"` : ''} />`,
        ),
        `    </candidate>`,
      );
    }
    lines.push(`  </candidate_ledger>`);
  }

  lines.push(`</prior_audit_context>`);
  return lines.join('\n');
}

function esc(s: string | undefined | null): string {
  // Null-safe: malformed candidates (parser dropped a required field) used to
  // crash the entire meta dispatch with `Cannot read properties of undefined
  // (reading 'replace')`. Treat missing values as empty so a bad candidate
  // pollutes only its own line, not the whole hunter run.
  if (s == null) return '';
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function truncate(s: string | undefined | null, maxLen: number): string {
  if (s == null) return '';
  const str = String(s);
  if (str.length <= maxLen) return str;
  return str.slice(0, maxLen - 3) + '...';
}

// ─── Hunter Type ────────────────────────────────────────────────────────────

/**
 * All known hunter types. Matches V1 exactly.
 * Each type has a corresponding .md prompt file under src/prompts/hunters/.
 */
export type HunterType =
  // Solana
  | 'account-validation'
  | 'account-validation-advanced'
  | 'access-control'
  | 'oracle-manipulation'
  | 'cpi-security'
  // EVM
  | 'reentrancy'
  | 'flash-loan'
  | 'proxy-upgrade'
  | 'token-behavior'
  | 'accounting-invariants'
  | 'precision-boundaries'
  | 'slot-graph'
  // Stellar/Soroban
  | 'stellar-auth'
  | 'stellar-storage'
  | 'stellar-unsafe-ops'
  // Chain-agnostic
  | 'adversarial'
  | 'chain-hunter'
  // Alias for back-compat with memory blackboards / verdict ledgers / older
  // CLI configs that emit 'path-hunter'. The prompt file was deleted; the
  // dispatcher rewrites this type to the chain-hunter prompt at run time.
  // Chain-hunter is the canonical implementation — it consumes the
  // pre-computed relational graph instead of re-discovering relations.
  | 'path-hunter';

// ─── Hunter Config ──────────────────────────────────────────────────────────

export interface HunterConfig {
  type: HunterType;
  /** Relative prompt path under src/prompts/ (no .md extension). */
  promptPath: string;
  model: string;
  effort: EffortLevel;
  /** Whether this hunter runs after pattern hunters (needs prior findings). */
  isMeta: boolean;
}

// ─── Chain → Prompt Folder Mapping ──────────────────────────────────────────

const CHAIN_FOLDER: Record<ChainType, string> = {
  evm: 'evm',
  solana: 'solana',
  stellar: 'soroban',
};

// ─── Hunter Registry ────────────────────────────────────────────────────────

/**
 * Chain-specific hunters: prompt lives under hunters/{chainFolder}/{type}.md
 * Chain-agnostic hunters: prompt lives under hunters/{type}.md
 */
const CHAIN_AGNOSTIC_HUNTERS: Set<HunterType> = new Set([
  'adversarial',
  'chain-hunter',
  'path-hunter',
]);

/**
 * Build the prompt path for a hunter type given the chain.
 *
 * The legacy `path-hunter` type now resolves to the new `chain-hunter`
 * prompt — the discovery-driven path-hunter is retired in favor of the
 * graph-consuming chain-hunter. Callers that still pass `path-hunter`
 * (memory blackboards, legacy CLI configs) silently get the new behavior.
 */
function resolvePromptPath(hunterType: HunterType, chain: ChainType): string {
  if (CHAIN_AGNOSTIC_HUNTERS.has(hunterType)) {
    const promptName = hunterType === 'path-hunter' ? 'chain-hunter' : hunterType;
    return `hunters/${promptName}`;
  }
  return `hunters/${CHAIN_FOLDER[chain]}/${hunterType}`;
}

/**
 * Build HunterConfig for a given type and chain.
 */
export function buildConfig(hunterType: HunterType, chain: ChainType): HunterConfig {
  const isAdversarial = hunterType === 'adversarial';
  const isSlotGraph = hunterType === 'slot-graph';
  // Meta hunters run AFTER pattern hunters complete all rounds and receive
  // cumulative findings as context.
  //   - adversarial: reasons backward from profit, needs to know what patterns found
  //   - chain-hunter (and legacy path-hunter alias): composes prior findings
  //     into multi-step attack chains using the pre-computed relational graph
  //   - slot-graph: judges (W, R, gates) hypotheses pre-computed by the
  //     static slither extractor; runs as a meta hunter so the ranked
  //     hypotheses are available before dispatch
  const isMeta =
    hunterType === 'chain-hunter' ||
    hunterType === 'path-hunter' ||
    hunterType === 'adversarial' ||
    isSlotGraph;

  // Slot-graph runs at `high` (was `xhigh`, reduced after run9 verified
  // the model exhausted output budget on a single hypothesis at xhigh
  // before completing the 15-hypothesis batch). The new tight prompt
  // does not need the deeper-thinking budget xhigh affords; the LLM's
  // job is fast per-hypothesis verdicts (≤400 chars each), not
  // multi-paragraph traces.
  const effort: EffortLevel = isAdversarial
    ? DEFAULT_EFFORT.hunter_adversarial
    : isSlotGraph
      ? 'high'
      : DEFAULT_EFFORT.hunter;

  return {
    type: hunterType,
    promptPath: resolvePromptPath(hunterType, chain),
    model: isAdversarial
      ? resolveModelForRole('hunter_adversarial')
      : isMeta
        ? resolveModelForRole('meta_hunter')
        : resolveModelForRole('hunter'),
    effort,
    isMeta,
  };
}

// ─── Valid Hunters Per Chain ────────────────────────────────────────────────

export const VALID_HUNTERS_BY_CHAIN: Record<ChainType, Set<HunterType>> = {
  evm: new Set([
    'reentrancy', 'flash-loan', 'access-control', 'proxy-upgrade', 'token-behavior',
    'accounting-invariants', 'precision-boundaries', 'slot-graph',
    'adversarial', 'chain-hunter', 'path-hunter',
  ]),
  solana: new Set([
    'account-validation', 'account-validation-advanced', 'access-control',
    'oracle-manipulation', 'cpi-security',
    'adversarial', 'chain-hunter', 'path-hunter',
  ]),
  stellar: new Set([
    'stellar-auth', 'stellar-storage', 'stellar-unsafe-ops',
    'adversarial', 'chain-hunter', 'path-hunter',
  ]),
};

// ─── Public API ─────────────────────────────────────────────────────────────

/**
 * Resolve and validate hunter selections from recon.
 * Recon returns a list of hunter type strings; this validates them against
 * the chain and builds HunterConfig objects.
 *
 * Invalid/unknown types are logged and skipped (not fatal).
 *
 * For EVM: Always runs ALL hunters because recon only sees directory structure,
 * not source code. The conditional triggers (swap(), liquidate, etc.) are in
 * .sol files that recon doesn't receive, making detection unreliable.
 *
 * For Solana/Stellar: Uses recon's selection since it can detect oracle deps
 * and other patterns from Cargo.toml/structural files.
 */
export function resolveHunters(
  reconHunters: string[],
  chain: ChainType,
  selectionMode: 'default' | 'guided' | 'strict' = 'default',
): HunterConfig[] {
  // Defensive: recon can return chain=undefined/null when the model's output
  // misses the chain field (especially on test-only repositories like
  // `solidity-merkle-trees` which is a generic library, not a chain target).
  // Default to evm — it's the broadest hunter set and most callers are EVM.
  const resolvedChain: ChainType = VALID_HUNTERS_BY_CHAIN[chain] ? chain : 'evm';
  if (resolvedChain !== chain) {
    console.error(`[HUNTERS] Unknown chain "${chain}" from recon, defaulting to evm`);
  }
  const valid = VALID_HUNTERS_BY_CHAIN[resolvedChain];
  const slotGraphOff = process.env.ARGUS_SLOT_GRAPH_OFF === '1' || process.env.ARGUS_SLOT_GRAPH_OFF === 'true';
  const defaultRequested = resolvedChain === 'evm'
    ? [...valid].filter((hunter) =>
        hunter !== 'accounting-invariants' &&
        hunter !== 'precision-boundaries' &&
        !(slotGraphOff && hunter === 'slot-graph'))
    : [...valid];
  // slot-graph is on by default. The hunter dispatches with the pre-
  // computed static-analysis hypotheses when slither is reachable, and
  // returns an empty result via <slot_graph_unavailable> when not — so
  // including it by default never errors a run. Disable explicitly with
  // ARGUS_SLOT_GRAPH_OFF=1 at the orchestrator layer.

  // EVM default mode still prefers maximum coverage because recon alone cannot
  // see deep in-source triggers. Guided/strict modes are used once scope,
  // surface context, and protocol-specific evidence have already narrowed the
  // hunt to a better-fitting subset.
  const requested = resolvedChain === 'evm' && selectionMode === 'default'
    ? [...new Set([...defaultRequested, ...reconHunters])]
    : reconHunters.length === 0
      ? defaultRequested
    : reconHunters;

  const configs: HunterConfig[] = [];
  const seen = new Set<string>();

  for (const h of requested) {
    if (slotGraphOff && h === 'slot-graph') continue;
    if (seen.has(h)) continue;
    seen.add(h);

    if (!valid.has(h as HunterType)) {
      console.error(`[HUNTERS] Skipping unknown/invalid hunter '${h}' for chain '${resolvedChain}'`);
      continue;
    }
    configs.push(buildConfig(h as HunterType, resolvedChain));
  }

  // In default mode, always ensure adversarial is included as the creative
  // backstop. In guided/strict modes we respect the routed subset.
  if (selectionMode === 'default' && !seen.has('adversarial') && valid.has('adversarial')) {
    configs.push(buildConfig('adversarial', resolvedChain));
  }
  // Ensure the graph-driven meta hunter (chain-hunter) is included whenever
  // the legacy path-hunter would have been. Memory blackboards / older CLIs
  // still emit 'path-hunter' — chain-hunter is the canonical implementation.
  const hasPath = seen.has('path-hunter');
  const hasChain = seen.has('chain-hunter');
  if (hasPath && !hasChain && valid.has('chain-hunter')) {
    configs.push(buildConfig('chain-hunter', resolvedChain));
    seen.add('chain-hunter');
  }
  // Drop the duplicate path-hunter entry — they share the prompt, so running
  // both would double-spend the meta budget.
  if (seen.has('path-hunter') && seen.has('chain-hunter')) {
    const idx = configs.findIndex((c) => c.type === 'path-hunter');
    if (idx >= 0) configs.splice(idx, 1);
  }

  return configs;
}

/**
 * Split hunters into pattern hunters (run first) and meta hunters (run after).
 * Pattern hunters are parallelized. Meta hunters (path-hunter) need prior findings.
 */
export function partitionHunters(
  configs: HunterConfig[],
): { pattern: HunterConfig[]; meta: HunterConfig[] } {
  return {
    pattern: configs.filter(c => !c.isMeta),
    meta: configs.filter(c => c.isMeta),
  };
}

// ─── Source Code Batching ───────────────────────────────────────────────────

// FileContent imported from types/index.ts and re-exported for downstream consumers
export type { FileContent };

export interface PromptSourceRange {
  sourceSha256: string;
  startOffset: number;
  endOffset: number;
  totalSourceChars: number;
  startLine: number;
  endLine: number;
  startColumn: number;
  endColumn: number;
}

export type PromptSourceFile = FileContent & { promptSourceRange?: PromptSourceRange };

/** Original source identity; offsets/columns use UTF-16 and ends are exclusive. */
export function promptSourceRange(file: FileContent): PromptSourceRange {
  const existing = (file as PromptSourceFile).promptSourceRange;
  if (existing) return existing;
  const lines = file.content.split('\n');
  return {
    sourceSha256: createHash('sha256').update(file.content).digest('hex'),
    startOffset: 0, endOffset: file.content.length, totalSourceChars: file.content.length,
    startLine: 1, endLine: lines.length, startColumn: 1, endColumn: lines.at(-1)!.length + 1,
  };
}

/** Lossless bisection: semantic boundaries, then lines, then a safe code point. */
export function splitPromptSourceFile(
  file: FileContent,
  functions: readonly { startLine: number; endLine: number }[] = [],
): [PromptSourceFile, PromptSourceFile] | undefined {
  if (file.content.length < 2) return undefined;
  const identity = promptSourceRange(file);
  const lineOffsets = new Map<number, number>();
  let line = identity.startLine;
  for (let index = 0; index < file.content.length; index++) {
    if (file.content[index] === '\n') lineOffsets.set(++line, index + 1);
  }
  const middle = file.content.length / 2;
  const interior = (offset: number) => offset > 0 && offset < file.content.length;
  const nearest = (offsets: number[]) => offsets.filter(interior)
    .sort((a, b) => Math.abs(a - middle) - Math.abs(b - middle) || a - b)[0];
  const semantic = functions.flatMap((fn) => [lineOffsets.get(fn.startLine), lineOffsets.get(fn.endLine + 1)])
    .filter((offset): offset is number => offset !== undefined && offset >= middle / 2 && offset <= middle * 1.5);
  let split = nearest(semantic) ?? nearest([...lineOffsets.values()]) ?? Math.floor(middle);
  // A surrogate pair is one code point; never corrupt UTF-8 on either side.
  if (/[\uDC00-\uDFFF]/u.test(file.content[split]) && /[\uD800-\uDBFF]/u.test(file.content[split - 1])) {
    split--;
    if (split === 0) split = 2;
  }
  if (!interior(split)) return undefined;
  const leftContent = file.content.slice(0, split);
  const rightContent = file.content.slice(split);
  const leftLines = leftContent.split('\n');
  const middleLine = identity.startLine + leftLines.length - 1;
  const middleColumn = leftLines.length > 1 ? leftLines.at(-1)!.length + 1 : identity.startColumn + split;
  return [
    { ...file, content: leftContent, chars: leftContent.length, promptSourceRange: {
      ...identity, endOffset: identity.startOffset + split, endLine: middleLine, endColumn: middleColumn,
    } },
    { ...file, content: rightContent, chars: rightContent.length, promptSourceRange: {
      ...identity, startOffset: identity.startOffset + split, startLine: middleLine, startColumn: middleColumn,
    } },
  ];
}

/**
 * Batch source files into groups that fit within MAX_CHARS_PER_BATCH.
 * Files are never split mid-content. Matches V1 batching logic exactly.
 */
export function batchFiles(
  files: FileContent[],
  maxChars = MAX_CHARS_PER_BATCH,
): FileContent[][] {
  const totalChars = files.reduce((sum, f) => sum + f.chars, 0);

  // Single batch if it fits
  if (totalChars <= maxChars) {
    return [files];
  }

  // Multi-batch: greedy bin-packing
  const batches: FileContent[][] = [];
  let currentBatch: FileContent[] = [];
  let currentChars = 0;

  for (const file of files) {
    if (currentChars + file.chars > maxChars && currentBatch.length > 0) {
      batches.push(currentBatch);
      currentBatch = [];
      currentChars = 0;
    }
    currentBatch.push(file);
    currentChars += file.chars;
  }

  if (currentBatch.length > 0) {
    batches.push(currentBatch);
  }

  return batches;
}

interface SemanticBatchCallGraph {
  edges?: Array<{
    caller?: { file?: string; function?: string };
    callee?: string;
  }>;
  stateAccesses?: Array<{
    file?: string;
    state?: string;
  }>;
  functions?: Array<{
    file?: string;
    name?: string;
  }>;
}

function connectedComponents(files: FileContent[], callGraph: SemanticBatchCallGraph): FileContent[][] {
  const byPath = new Map(files.map((file) => [file.path, file]));
  const adjacency = new Map(files.map((file) => [file.path, new Set<string>()]));
  const functionToFiles = new Map<string, Set<string>>();
  const stateToFiles = new Map<string, Set<string>>();

  for (const fn of callGraph.functions ?? []) {
    if (!fn.file || !fn.name || !byPath.has(fn.file)) continue;
    const key = fn.name.toLowerCase();
    const set = functionToFiles.get(key) ?? new Set<string>();
    set.add(fn.file);
    functionToFiles.set(key, set);
  }

  for (const access of callGraph.stateAccesses ?? []) {
    if (!access.file || !access.state || !byPath.has(access.file)) continue;
    const key = access.state.toLowerCase();
    const set = stateToFiles.get(key) ?? new Set<string>();
    set.add(access.file);
    stateToFiles.set(key, set);
  }

  const connect = (left?: string, right?: string): void => {
    if (!left || !right || left === right || !adjacency.has(left) || !adjacency.has(right)) return;
    adjacency.get(left)!.add(right);
    adjacency.get(right)!.add(left);
  };

  for (const edge of callGraph.edges ?? []) {
    const callerFile = edge.caller?.file;
    if (!callerFile || !byPath.has(callerFile)) continue;
    const calleeFiles = functionToFiles.get(String(edge.callee ?? '').toLowerCase());
    for (const calleeFile of calleeFiles ?? []) {
      connect(callerFile, calleeFile);
    }
  }

  for (const filesForState of stateToFiles.values()) {
    const paths = [...filesForState];
    for (let i = 0; i < paths.length; i++) {
      for (let j = i + 1; j < paths.length; j++) {
        connect(paths[i], paths[j]);
      }
    }
  }

  const seen = new Set<string>();
  const components: FileContent[][] = [];
  for (const file of files) {
    if (seen.has(file.path)) continue;
    const queue = [file.path];
    const component: FileContent[] = [];
    seen.add(file.path);
    while (queue.length > 0) {
      const current = queue.shift()!;
      const currentFile = byPath.get(current);
      if (currentFile) component.push(currentFile);
      for (const next of adjacency.get(current) ?? []) {
        if (seen.has(next)) continue;
        seen.add(next);
        queue.push(next);
      }
    }
    components.push(component);
  }

  return components.sort((a, b) => {
    const aChars = a.reduce((sum, file) => sum + file.chars, 0);
    const bChars = b.reduce((sum, file) => sum + file.chars, 0);
    return bChars - aChars;
  });
}

/**
 * Batch files after clustering them by deterministic call/state-access evidence.
 * This is intentionally conservative: if graph extraction is sparse, it falls
 * back to the existing greedy batching behavior.
 */
export function batchFilesSemantically(
  files: FileContent[],
  callGraph?: SemanticBatchCallGraph,
  maxChars = MAX_CHARS_PER_BATCH,
): FileContent[][] {
  if (!callGraph || files.length <= 1) return batchFiles(files, maxChars);

  const components = connectedComponents(files, callGraph);
  if (components.length === files.length) return batchFiles(files, maxChars);

  const ordered = components.flat();
  return batchFiles(ordered, maxChars);
}

/**
 * Format a batch of files into a single code string for the user prompt.
 */
export function formatBatchCode(batch: FileContent[], language: string): string {
  return batch
    .map(f => {
      const range = (f as PromptSourceFile).promptSourceRange;
      if (!range) return `\n### ${f.path}\n\`\`\`${language}\n${f.content}\n\`\`\`\n`;
      const numbered = f.content.split('\n').map((line, index) =>
        `L${range.startLine + index}${index === 0 && range.startColumn !== 1 ? `:C${range.startColumn}` : ''} | ${line}`).join('\n');
      return `\n### ${f.path}\nSource slice identity: ${JSON.stringify(range)}\n` +
        'Cite original absolute L numbers, not excerpt-relative lines. Columns/offsets are UTF-16, end-exclusive. ' +
        'This is partial source context, not a complete file or proof; never infer absence outside this range.\n' +
        `\`\`\`${language}\n${numbered}\n\`\`\`\n`;
    })
    .join('');
}
