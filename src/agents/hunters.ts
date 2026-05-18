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
import type { ChainType, FileContent } from '../types/index.js';

// ─── Constants ──────────────────────────────────────────────────────────────

/** Number of progressive rounds per hunter per batch. */
export const HUNTER_ROUNDS = 3;

/** Max tokens per batch (same as V1). */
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
 */
export function buildRoundConfigs(config: HunterConfig): RoundConfig[] {
  const roundOneEffort: EffortLevel =
    config.type === 'adversarial'
      ? 'xhigh'
      : config.type === 'path-hunter' || config.type === 'accounting-invariants' || config.type === 'precision-boundaries'
        ? 'medium'
        : 'low';

  return [
    {
      round: 1,
      effortOverride: roundOneEffort,
      directive: '', // fresh sweep — no bias
    },
    {
      round: 2,
      effortOverride: roundEffort(config.effort, 2),
      directive: [
        '',
        '**ROUND 2 — DEEPER ANALYSIS**',
        '(This directive supplements your system prompt — your system prompt\'s attack methodology and procedures remain your primary framework. This directive narrows your search scope for this round.)',
        '',
        'A prior auditor already scanned this code. Their findings, candidate ledger, and rejected hypotheses are shown in the <prior_audit_context> block above.',
        'DO NOT re-report anything already found.',
        'Every new finding in this round must explicitly build on at least ONE prior item from <prior_audit_context>.',
        'For each candidate, first choose a prior finding, candidate, or rejection as your pivot, then explain which assumption you are extending, bypassing, or breaking.',
        'If your candidate does not depend on a new state interaction, new call path, or a concrete bypass of prior reasoning, drop it.',
        'Focus on:',
        '- Cross-function and cross-contract interactions the first pass likely treated in isolation',
        '- Second-order effects: state changes from found vulnerabilities that enable NEW attack vectors',
        '- Assumptions marked "safe" in rejected hypotheses — challenge them with concrete counterexamples',
        '- Timing and ordering dependencies between transactions',
        '- Edge cases at boundaries (zero amounts, empty pools, first/last user, max values)',
      ].join('\n'),
    },
    {
      round: 3,
      effortOverride: roundEffort(config.effort, 3),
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
        `      ${esc(truncate(f.description, 500))}`,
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
        `      ${esc(truncate(r.reason, 500))}`,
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
      ].filter(Boolean).join(' ');
      lines.push(
        `    <candidate ${attrs}>`,
        `      <hypothesis>${esc(truncate(c.hypothesis, 500))}</hypothesis>`,
        c.rootCause ? `      <root_cause>${esc(truncate(c.rootCause, 300))}</root_cause>` : '',
        c.invariant ? `      <invariant>${esc(truncate(c.invariant, 300))}</invariant>` : '',
        `      <evidence>${esc(truncate(c.evidence, 500))}</evidence>`,
        `      <next_probe>${esc(truncate(c.nextProbe, 400))}</next_probe>`,
        c.falsificationCondition ? `      <falsification_condition>${esc(truncate(c.falsificationCondition, 300))}</falsification_condition>` : '',
        c.runtimeDependency ? `      <runtime_dependency>${esc(truncate(c.runtimeDependency, 300))}</runtime_dependency>` : '',
        c.severityRationale ? `      <severity_rationale>${esc(truncate(c.severityRationale, 300))}</severity_rationale>` : '',
        c.duplicateRisk ? `      <duplicate_risk>${esc(truncate(c.duplicateRisk, 300))}</duplicate_risk>` : '',
        c.blocker ? `      <blocker>${esc(truncate(c.blocker, 300))}</blocker>` : '',
        `    </candidate>`,
      );
    }
    lines.push(`  </candidate_ledger>`);
  }

  lines.push(`</prior_audit_context>`);
  return lines.join('\n');
}

function esc(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function truncate(s: string, maxLen: number): string {
  if (s.length <= maxLen) return s;
  return s.slice(0, maxLen - 3) + '...';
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
  // Stellar/Soroban
  | 'stellar-auth'
  | 'stellar-storage'
  | 'stellar-unsafe-ops'
  // Chain-agnostic
  | 'adversarial'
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
  'path-hunter',
]);

/**
 * Build the prompt path for a hunter type given the chain.
 */
function resolvePromptPath(hunterType: HunterType, chain: ChainType): string {
  if (CHAIN_AGNOSTIC_HUNTERS.has(hunterType)) {
    return `hunters/${hunterType}`;
  }
  return `hunters/${CHAIN_FOLDER[chain]}/${hunterType}`;
}

/**
 * Build HunterConfig for a given type and chain.
 */
function buildConfig(hunterType: HunterType, chain: ChainType): HunterConfig {
  const isAdversarial = hunterType === 'adversarial';
  // Both adversarial and path-hunter are meta hunters — they run AFTER pattern
  // hunters complete all rounds and receive cumulative findings as context.
  // adversarial: reasons backward from profit, needs to know what patterns found
  // path-hunter: traces cross-function chains, builds on individual findings
  const isMeta = hunterType === 'path-hunter' || hunterType === 'adversarial';

  return {
    type: hunterType,
    promptPath: resolvePromptPath(hunterType, chain),
    model: isAdversarial ? resolveModelForRole('hunter_adversarial') : resolveModelForRole('hunter'),
    effort: isAdversarial ? DEFAULT_EFFORT.hunter_adversarial : DEFAULT_EFFORT.hunter,
    isMeta,
  };
}

// ─── Valid Hunters Per Chain ────────────────────────────────────────────────

const VALID_HUNTERS_BY_CHAIN: Record<ChainType, Set<HunterType>> = {
  evm: new Set([
    'reentrancy', 'flash-loan', 'access-control', 'proxy-upgrade', 'token-behavior',
    'accounting-invariants', 'precision-boundaries',
    'adversarial', 'path-hunter',
  ]),
  solana: new Set([
    'account-validation', 'account-validation-advanced', 'access-control',
    'oracle-manipulation', 'cpi-security',
    'adversarial', 'path-hunter',
  ]),
  stellar: new Set([
    'stellar-auth', 'stellar-storage', 'stellar-unsafe-ops',
    'adversarial', 'path-hunter',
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
  const valid = VALID_HUNTERS_BY_CHAIN[chain];
  const defaultRequested = chain === 'evm'
    ? [...valid].filter((hunter) => hunter !== 'accounting-invariants' && hunter !== 'precision-boundaries')
    : [...valid];

  // EVM default mode still prefers maximum coverage because recon alone cannot
  // see deep in-source triggers. Guided/strict modes are used once scope,
  // surface context, and protocol-specific evidence have already narrowed the
  // hunt to a better-fitting subset.
  const requested = (chain === 'evm' && selectionMode === 'default') || reconHunters.length === 0
    ? defaultRequested
    : reconHunters;

  const configs: HunterConfig[] = [];
  const seen = new Set<string>();

  for (const h of requested) {
    if (seen.has(h)) continue;
    seen.add(h);

    if (!valid.has(h as HunterType)) {
      console.error(`[HUNTERS] Skipping unknown/invalid hunter '${h}' for chain '${chain}'`);
      continue;
    }
    configs.push(buildConfig(h as HunterType, chain));
  }

  // In default mode, always ensure adversarial is included as the creative
  // backstop. In guided/strict modes we respect the routed subset.
  if (selectionMode === 'default' && !seen.has('adversarial') && valid.has('adversarial')) {
    configs.push(buildConfig('adversarial', chain));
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

/**
 * Batch source files into groups that fit within MAX_CHARS_PER_BATCH.
 * Files are never split mid-content. Matches V1 batching logic exactly.
 */
export function batchFiles(files: FileContent[]): FileContent[][] {
  const totalChars = files.reduce((sum, f) => sum + f.chars, 0);

  // Single batch if it fits
  if (totalChars <= MAX_CHARS_PER_BATCH) {
    return [files];
  }

  // Multi-batch: greedy bin-packing
  const batches: FileContent[][] = [];
  let currentBatch: FileContent[] = [];
  let currentChars = 0;

  for (const file of files) {
    if (currentChars + file.chars > MAX_CHARS_PER_BATCH && currentBatch.length > 0) {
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
): FileContent[][] {
  if (!callGraph || files.length <= 1) return batchFiles(files);

  const components = connectedComponents(files, callGraph);
  if (components.length === files.length) return batchFiles(files);

  const ordered = components.flat();
  return batchFiles(ordered);
}

/**
 * Format a batch of files into a single code string for the user prompt.
 */
export function formatBatchCode(batch: FileContent[], language: string): string {
  return batch
    .map(f => `\n### ${f.path}\n\`\`\`${language}\n${f.content}\n\`\`\`\n`)
    .join('');
}
