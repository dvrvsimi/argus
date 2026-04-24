/**
 * Phase 5: Hunter coordination — V1 prompt model on V2 SDK infrastructure.
 *
 * Architecture:
 *   - System prompt: loaded byte-for-byte from tuned .md files (15-19KB each)
 *   - User prompt: buildHunterPreamble() XML context + batched source code
 *   - Batching: 400K char max per batch, files never split
 *
 * Progressive Rounds (replaces V1 brute-force repetition):
 *   Round 1: Fresh sweep, base effort. Catches obvious issues.
 *   Round 2: Prior findings+rejections injected, effort escalated. Digs into gaps.
 *   Round 3: Full cumulative context, max effort. Creative multi-step chains.
 *
 *   Sequential BY ROUND, parallel WITHIN a round.
 *   Each round informs the next — 3 distinct search strategies, not 3 lottery tickets.
 *
 * V2 additions kept:
 *   - Evidence-based dedup (detailed medium > vague critical)
 *   - MCP tools (report_finding + reject_hypothesis via Zod schemas)
 *   - Tracing spans for every call
 *   - Falsification pipeline downstream
 */

import { readFile } from 'fs/promises';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

import {
  resolveHunters,
  partitionHunters,
  batchFiles,
  formatBatchCode,
  buildRoundConfigs,
  formatPriorRoundContext,
  HUNTER_ROUNDS,
  type HunterConfig,
  type FileContent,
  type RoundConfig,
  type PriorFinding,
  type PriorRejection,
} from './hunters.js';
import { buildPathHunterPreamble } from '../context/hunter-preamble.js';
import type { CallGraph } from '../context/deterministic.js';
import { agentCallAuto, type AgentCallResult } from '../engine/sdk-client.js';
import { getRouter } from '../providers/index.js';
import { type RawFinding } from '../engine/tools.js';
import type { Tracer } from '../trace/tracer.js';
import type { AuditContext, FindingV2 } from '../types/index.js';
import { inferReasoningFromRawFinding } from '../reasoning/chains.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface CoordinatorResult {
  findings: FindingV2[];
  /** Pre-dedup count (sum across all rounds). */
  totalFindingsRaw: number;
  hunterResults: HunterRunResult[];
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
  rejectionsCount: number;
  costUsd: number;
  durationMs: number;
  effort: string;
  error?: string;
}

const ANTHROPIC_PARALLEL_LIMIT = 2;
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
The runtime does NOT provide any tools in this mode.

If the prompt text tells you to call report_finding or any other tool, do NOT call a tool. Emit findings directly as compact JSON instead.

Return ONLY valid JSON. No markdown, no prose, no explanation, no XML.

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
  ]
}

Optional fields only when they materially improve exploitability:
- evidence.brokenAssumption
- evidence.exploitScenario
- evidence.prerequisites
- exploitPath

If there are no valid findings, return exactly:
{"findings":[]}

Keep every string concise. Do not repeat code already present in codeSnippet.
</direct_output_mode>`;
}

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

function parseDirectHunterFindings(text: string): RawFinding[] {
  const stripped = stripMarkdownFences(text);
  if (!stripped) return [];

  const startIdx = Math.min(
    ...['[', '{']
      .map((token) => stripped.indexOf(token))
      .filter((idx) => idx >= 0),
  );
  const candidate = Number.isFinite(startIdx) ? stripped.slice(startIdx) : stripped;

  try {
    const repaired = jsonrepair(candidate);
    const parsed = JSON.parse(repaired) as unknown;
    const arr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { findings?: unknown[] }).findings)
        ? (parsed as { findings: unknown[] }).findings
        : [];

    return arr.filter((item): item is RawFinding => {
      if (!item || typeof item !== 'object') return false;
      const finding = item as Partial<RawFinding>;
      return Boolean(
        finding.id &&
        finding.type &&
        finding.severity &&
        finding.location?.file &&
        finding.evidence?.description &&
        finding.evidence?.codeSnippet &&
        finding.recommendation,
      );
    });
  } catch {
    return [];
  }
}

function buildHunterPayload(
  priorContext: string,
  context: AuditContext,
  codeContent: string,
): string {
  const parts: string[] = [];

  if (priorContext) {
    parts.push(priorContext);
  }

  parts.push(
    `<audit_context>
  <chain>${context.recon.chain}</chain>
  <framework>${context.recon.framework}</framework>
  <language>${context.recon.language}</language>
  <programs>${context.recon.programs.map(p => p.name).join(', ')}</programs>
  <entry_points>${context.recon.programs.flatMap(p => p.entryPoints).join(', ')}</entry_points>
</audit_context>`,
    context.protocolMatch
      ? `<protocol_context>
  <protocol>${context.protocolMatch.entry.displayName}</protocol>
  <type>${context.protocolMatch.entry.type}</type>
  <trust_model>${context.protocolMatch.entry.trustModel}</trust_model>
  <invariants>${context.protocolMatch.entry.invariants.join(' | ')}</invariants>
  <heuristics>${[...context.protocolMatch.entry.auditorHeuristics, ...(context.protocolMatch.runtimeHeuristics ?? [])].join(' | ')}</heuristics>
  <runtime_signals>${(context.protocolRuntimeSignals ?? []).join(' | ')}</runtime_signals>
</protocol_context>`
      : '',
    `<code_to_audit>
${codeContent}
</code_to_audit>`,
  );

  return parts.join('\n\n');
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

  // 1. Resolve hunters from recon
  const allConfigs = resolveHunters(context.recon.hunters, context.profile.chain);
  const { pattern, meta: _meta } = partitionHunters(allConfigs);
  const reconSelectedHunters = new Set(context.recon.hunters);
  const prioritizedPatternCount =
    reconSelectedHunters.size > 0
      ? pattern.filter((config) => reconSelectedHunters.has(config.type)).length
      : pattern.length;

  // 2. Batch source files
  const batches = batchFiles(context.files);
  const batchCount = batches.length;
  const hunterProvider = getRouter().getProviderForRole('hunter').name;
  const requestedParallelism = pattern.length * batchCount;
  const perRoundParallelism =
    hunterProvider === 'anthropic'
      ? Math.min(requestedParallelism, ANTHROPIC_PARALLEL_LIMIT)
      : requestedParallelism;

  const estimatedTotalCalls =
    pattern.length * batchCount +
    Math.max(0, roundsToRun - 1) * prioritizedPatternCount * batchCount;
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
    [...pattern, ..._meta].map(async (config) => {
      if (!systemPrompts.has(config.type)) {
        systemPrompts.set(config.type, await loadPrompt(config.promptPath));
      }
    }),
  );

  // 3. Progressive rounds
  const allFindings: FindingV2[] = [];
  const allHunterResults: HunterRunResult[] = [];
  let totalCost = 0;

  // Cumulative context passed between rounds
  let cumulativeFindings: PriorFinding[] = [];
  let cumulativeRejections: PriorRejection[] = [];

  // Track which (hunter, batch) pairs were clean across rounds.
  // "Clean" = zero findings AND zero rejections (hunter had nothing to say).
  // Only skip in round 3+ — each pair gets at least a fresh sweep (round 1)
  // plus one pass with prior context (round 2) before being declared barren.
  const cleanBatches = new Set<string>();
  const promotedHunters = new Set<string>();
  let roundOneWasBarren = false;

  for (let roundNum = 1; roundNum <= roundsToRun; roundNum++) {
    const roundSpanId = tracer.startSpan('phase', `hunt_round_${roundNum}`, phaseSpanId);

    // Build prior-round context XML (empty for round 1)
    const priorContext = formatPriorRoundContext(
      cumulativeFindings,
      cumulativeRejections,
      roundNum - 1,
    );

    let skippedCount = 0;

    console.error(
      `\n[HUNT] Round ${roundNum}/${roundsToRun}` +
      (roundNum === 1
        ? ' (fresh sweep)'
        : cumulativeFindings.length > 0 || cumulativeRejections.length > 0
          ? ` (${cumulativeFindings.length} prior findings, ${cumulativeRejections.length} rejections)`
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
        skippedCount += batches.length;
        continue;
      }

      const roundConfigs = buildRoundConfigs(config);
      const rc = roundConfigs[roundNum - 1];

      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        // Skip batches that were clean in prior rounds for this hunter.
        // "Clean" = hunter had nothing to say (0 findings, 0 rejections).
        // Only kicks in for round 3+ — round 2 always runs because the prior
        // context from other hunters/batches might reveal new angles.
        const batchKey = `${config.type}::${batchIdx}`;
        if (roundNum > 2 && cleanBatches.has(batchKey)) {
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
    let roundRejectionsCount = 0;

    for (const settled of roundResults) {
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: roundNum,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
        });
        totalCost += r.costUsd;
        allFindings.push(...r.findings);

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

        roundFindingsCount += r.findings.length;
        roundRejectionsCount += r.rejections.length;

        if (
          roundNum === 1 &&
          reconSelectedHunters.size > 0 &&
          !reconSelectedHunters.has(r.hunterType) &&
          (r.findings.length > 0 || r.rejections.length > 0)
        ) {
          promotedHunters.add(r.hunterType);
        }
      } else {
        const err = settled.reason instanceof Error
          ? settled.reason.message
          : String(settled.reason);
        allHunterResults.push({
          hunter: 'unknown',
          round: roundNum,
          batch: 0,
          model: 'unknown',
          findingsCount: 0,
          rejectionsCount: 0,
          costUsd: 0,
          durationMs: 0,
          effort: 'unknown',
          error: err,
        });
      }
    }

    // Populate cleanBatches: if a (hunter, batch) pair produced nothing
    // (0 findings AND 0 rejections), mark it clean so subsequent rounds skip it.
    for (let i = 0; i < roundResults.length; i++) {
      const settled = roundResults[i];
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        if (r.findings.length === 0 && r.rejections.length === 0) {
          cleanBatches.add(promiseBatchKeys[i]);
        }
      }
      // Failed calls are NOT marked clean — they should be retried next round.
    }

    // Dedup cumulative findings between rounds so subsequent rounds
    // don't get bloated context with duplicates
    cumulativeFindings = deduplicatePriorFindings(cumulativeFindings);
    cumulativeRejections = deduplicatePriorRejections(cumulativeRejections);

    tracer.endSpan(roundSpanId, {
      round: roundNum,
      findings_this_round: roundFindingsCount,
      rejections_this_round: roundRejectionsCount,
      cumulative_findings: cumulativeFindings.length,
      cumulative_rejections: cumulativeRejections.length,
    });

    console.error(
      `[HUNT] Round ${roundNum}: ${roundFindingsCount} findings, ${roundRejectionsCount} rejections`,
    );

    if (roundNum === 1 && roundFindingsCount === 0 && roundRejectionsCount === 0) {
      roundOneWasBarren = true;
    }

    if (roundOneWasBarren && roundNum === 1 && roundsToRun > 1) {
      console.error('[HUNT] Stopping after round 1: no findings and no rejections to build on');
      break;
    }
  }

  // 4. Run meta-hunters (path-hunter) with cumulative context from all rounds
  if (runMetaHunters && _meta.length > 0) {
    const metaSpanId = tracer.startSpan('phase', 'hunt_meta', phaseSpanId);
    console.error(`\n[HUNT] Running ${_meta.length} meta-hunter(s) with ${cumulativeFindings.length} prior findings...`);

    const metaPromises: Array<Promise<SingleRunResult>> = [];

    for (const metaConfig of _meta) {
      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        metaPromises.push(
          runMetaHunterCall(
            metaConfig,
            batchIdx,
            batches[batchIdx],
            systemPrompts.get(metaConfig.type)!,
            roundsToRun,
            cumulativeFindings,
            cumulativeRejections,
            context,
            tracer,
            metaSpanId,
          ),
        );
      }
    }

    const metaResults = await Promise.allSettled(metaPromises);
    let metaFindingsCount = 0;

    for (const settled of metaResults) {
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: 0, // meta-round
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
        });
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        metaFindingsCount += r.findings.length;
      } else {
        const err = settled.reason instanceof Error
          ? settled.reason.message
          : String(settled.reason);
        allHunterResults.push({
          hunter: 'path-hunter',
          round: 0,
          batch: 0,
          model: 'unknown',
          findingsCount: 0,
          rejectionsCount: 0,
          costUsd: 0,
          durationMs: 0,
          effort: 'unknown',
          error: err,
        });
      }
    }

    tracer.endSpan(metaSpanId, { meta_findings: metaFindingsCount });
    console.error(`[HUNT] Meta-hunters: ${metaFindingsCount} findings`);
  }

  // 5. Deduplicate all findings across all rounds + meta
  const deduped = deduplicateFindings(allFindings);

  tracer.endSpan(phaseSpanId, {
    total_findings_raw: allFindings.length,
    total_findings_deduped: deduped.length,
    hunters_used: [...pattern, ..._meta].map(c => c.type),
    rounds: roundsToRun,
    batches: batchCount,
    total_cost_usd: totalCost,
  });

  return {
    findings: deduped,
    totalFindingsRaw: allFindings.length,
    hunterResults: allHunterResults,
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
  completedRounds: number,
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<SingleRunResult> {
  const spanId = tracer.startSpan(
    'agent_call',
    `hunter_${config.type}_meta_b${batchIdx}`,
    parentSpanId,
  );

  const effort = 'max' as const; // meta-hunters get max effort — they synthesize

  // Path-hunter uses its own preamble builder that includes call graph + prior findings.
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  const priorFindingSummary = priorFindings.map(f => ({
    id: f.id,
    type: f.type,
    location: { file: f.file, function: f.function },
  }));

  let preamble = '';
  if (config.type === 'path-hunter' && context.protocolMatch && callGraph) {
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
  }

  const priorContext = formatPriorRoundContext(priorFindings, priorRejections, completedRounds);

  const codeContent = formatBatchCode(batch, context.profile.language);
  const userPrompt = buildHunterPayload(
    priorContext,
    context,
    [preamble, codeContent].filter(Boolean).join('\n\n'),
  );

  try {
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: userPrompt,
        model: config.model,
        systemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
        callName: `hunter_${config.type}_meta_b${batchIdx}`,
        maxTurns: 1,
        effort,
      },
      tracer,
      spanId,
    );

    const rawFindings = parseDirectHunterFindings(result.text);
    const findings = rawFindings.map(raw =>
      rawFindingToV2(raw, context, config.type, 0),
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
      cost_usd: result.costUsd,
    });

    return {
      hunterType: config.type,
      round: 0,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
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
  rejections: PriorRejection[];
  costUsd: number;
  durationMs: number;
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

  const spanId = tracer.startSpan(
    'agent_call',
    `hunter_${config.type}_round${round}_b${batchIdx}`,
    parentSpanId,
  );

  const codeContent = formatBatchCode(batch, context.profile.language);
  const userPrompt = buildHunterPayload(priorContext, context, codeContent);

  try {
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: userPrompt,
        model: config.model,
        systemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
        callName: `hunter_${config.type}_round${round}_b${batchIdx}`,
        maxTurns: 1,
        effort,
      },
      tracer,
      spanId,
    );

    const rawFindings = parseDirectHunterFindings(result.text);
    const findings = rawFindings.map(raw =>
      rawFindingToV2(raw, context, config.type, round),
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
      rejections_count: rejections.length,
      cost_usd: result.costUsd,
      token_usage: result.usage,
    });

    return {
      hunterType: config.type,
      round,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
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
  return {
    // Base Finding fields
    id: raw.id,
    type: raw.type as FindingV2['type'],
    severity: raw.severity as FindingV2['severity'],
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

// ─── Final Deduplication ────────────────────────────────────────────────────

/**
 * Deduplicate findings by file + function + vulnerability type.
 * When duplicates exist, keep the one with better evidence.
 *
 * Evidence quality heuristic: score = concrete fields present + exploit step count.
 * Severity is a tiebreaker, not the primary selector — a detailed medium
 * beats a vague critical because the falsifier needs evidence to work with.
 * Corroboration count (how many hunters/rounds found it) is recorded.
 */
function deduplicateFindings(findings: FindingV2[]): FindingV2[] {
  const severityOrder: Record<string, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
  };

  const seen = new Map<string, { finding: FindingV2; sources: Set<string> }>();

  for (const f of findings) {
    const key = `${f.file}::${f.function ?? ''}::${f.type}`;
    const existing = seen.get(key);

    if (!existing) {
      seen.set(key, { finding: f, sources: new Set([f.perspective]) });
    } else {
      existing.sources.add(f.perspective);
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
  return Array.from(seen.values()).map(({ finding, sources }) => ({
    ...finding,
    corroborationCount: sources.size,
    reasoning: finding.reasoning
      ? {
          ...finding.reasoning,
          evidence_for: [
            ...finding.reasoning.evidence_for,
            ...(sources.size > 1
              ? [`Corroborated by ${sources.size} independent sources: ${[...sources].join(', ')}`]
              : []),
          ],
        }
      : undefined,
  }));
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
