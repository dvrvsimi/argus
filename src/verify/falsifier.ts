/**
 * Phase 3: Execution-based falsification.
 *
 * GPTScan (ICSE 2024): asking "can I prove this is NOT exploitable?"
 * instead of "is this valid?" reduces false positives by ~66%.
 *
 * Claude Code verification agent pattern:
 * "reading is not verification. Run it."
 *
 * V1 validator: "Is this finding valid?" (confirmation bias)
 * V2 falsifier: "Can I prove this is NOT exploitable?" (falsification)
 *
 * V2.1 improvements:
 *   - Parallel execution (Promise.allSettled)
 *   - Protocol context injection (notABug auto-disproval, trustModel, invariants)
 *   - Corroboration signal (multi-hunter findings need stronger disproval)
 *   - exploitPath tracing (structured attack path falsification)
 *   - Per-file targeting (only the relevant file(s), not 200KB of source)
 *   - notABug pre-filter (zero-cost disproval before calling model)
 */

import { readFile } from 'fs/promises';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

import { agentCallAuto, DEFAULT_EFFORT, resolveModelForRole } from '../engine/sdk-client.js';
import type { Tracer } from '../trace/tracer.js';
import type { FindingV2, FalsificationResult, FalsificationAttempt } from '../types/index.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import { buildValidatorContextBlock } from '../context/hunter-preamble.js';

// ─── Types ──────────────────────────────────────────────────────────────────

/** Protocol context relevant to falsification decisions. */
export interface FalsificationContext {
  /** File content map — keyed by file path, for targeted injection. */
  fileContentMap: Map<string, string>;
  /** Preserved for compatibility with callers; not used in validator-style mode. */
  repoPath?: string;
  /** Protocol match from knowledge base. */
  protocolMatch?: ProtocolMatch | null;
  /** Recon-extracted invariants. */
  invariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  /** Runtime EVM protocol signals derived from the loaded code/config. */
  protocolRuntimeSignals?: string[];
  /** Retrieved memory hints relevant to validation of this audit or finding class. */
  memoryContext?: string;
  /** Per-finding memory context keyed by finding id for sharper retrieval. */
  memoryContextByFindingId?: Map<string, string>;
}

let validatorPromptPromise: Promise<string> | null = null;

async function loadValidatorPrompt(): Promise<string> {
  if (!validatorPromptPromise) {
    let baseDir = import.meta.dirname;
    if (baseDir.includes('/dist/')) {
      baseDir = baseDir.replace(/\/dist\/src\/verify\b/, '/src');
    } else {
      baseDir = resolve(baseDir, '..');
    }
    const promptPath = resolve(baseDir, 'prompts/validator.md');
    validatorPromptPromise = readFile(promptPath, 'utf-8');
  }
  return validatorPromptPromise;
}

function textForDeploymentChecks(finding: FindingV2): string {
  const exploitScenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';
  const prerequisites = Array.isArray(finding.prerequisites)
    ? finding.prerequisites.join(' ')
    : typeof finding.prerequisites === 'string'
      ? finding.prerequisites
      : '';
  return [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    finding.codeSnippet ?? '',
    exploitScenario,
    prerequisites,
  ].join(' ').toLowerCase();
}

function isImplementationFile(path: string): boolean {
  return /\.(sol|rs|vy)$/i.test(path);
}

function isArtifactOrConfigFinding(finding: FindingV2): boolean {
  return !isImplementationFile(finding.file);
}

function isImplementationDependentClaim(finding: FindingV2): boolean {
  const text = textForDeploymentChecks(finding);
  return [
    'fee-on-transfer',
    'rebasing',
    'deflationary',
    'taxed token',
    'burn-on-transfer',
    'storage collision',
    'directly initializable',
    'uninitialized',
    'missing replay protection',
    'retry',
    'guard missing',
    'missing guard',
    'unsafe target',
    'lockbox',
    'custom gas token',
    'implementation',
    'proxy',
    'teleportasset',
    'disburseasset',
  ].some((marker) => text.includes(marker));
}

function maybeCapArtifactConfirmation(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
): ValidatorLikeResult {
  if (
    parsed.status !== 'confirmed' ||
    !isArtifactOrConfigFinding(finding) ||
    !isImplementationDependentClaim(finding)
  ) {
    return parsed;
  }

  return {
    ...parsed,
    survived: true,
    status: 'needs-context',
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Artifact-only confirmation cap',
        result: 'inconclusive',
        evidence: 'The scoped repo provides ABI/config/docs evidence but not implementation source for this code-path claim, so confirmation is capped at needs-context.',
      },
    ],
  };
}

function buildDeploymentContextDisproval(
  finding: FindingV2,
  ctx: FalsificationContext,
): FalsificationResult | null {
  const text = textForDeploymentChecks(finding);
  const runtimeSignals = ctx.protocolRuntimeSignals ?? [];
  const isTransferBehaviorFinding =
    /fee-on-transfer|rebasing|deflationary|taxed token|burn-on-transfer/.test(text) ||
    /token-fee-on-transfer|token-rebasing/.test(finding.type);

  if (!isTransferBehaviorFinding) return null;

  const conditionalDeploymentPhrases = [
    'must wait for a pool to be configured',
    'if the pool accepts user-supplied tokens',
    'or any such pool',
    'if the token charges a transfer fee',
    'if configured with a fee-on-transfer token',
    'if configured with a rebasing token',
  ];

  const admitsConditionalDeployment = conditionalDeploymentPhrases.some((phrase) => text.includes(phrase));
  const hasAmountBasedRuntimeSignal = runtimeSignals.some((signal) =>
    signal.startsWith('amount_based_inflow_files='),
  );

  if (!admitsConditionalDeployment || !hasAmountBasedRuntimeSignal) {
    return null;
  }

  return {
    finding_id: finding.id,
    trace_id: '',
    survived: false,
    status: 'disproved',
    attempts: [{
      method: 'invariant_check',
      description: 'Deployment-context check',
      result: 'disproved',
      evidence: 'The claimed exploit depends on an unconfirmed token behavior or alternate deployment configuration rather than the scoped live asset path.',
    }],
  };
}

function buildValidationIssueResult(
  finding: FindingV2,
  traceId: string,
  status: 'validator-error' | 'validator-parse-error' | 'validator-inconclusive' | 'failed-validation',
  description: string,
  evidence: string,
): FalsificationResult {
  return {
    finding_id: finding.id,
    trace_id: traceId,
    survived: false,
    status,
    attempts: [{
      method: 'invariant_check',
      description,
      result: 'inconclusive',
      evidence,
    }],
  };
}

// ─── notABug Pre-Filter ─────────────────────────────────────────────────────

/**
 * Check if a finding matches a notABug rule from the protocol library.
 * Returns the matching rule text, or null if no match.
 *
 * This is a zero-cost pre-filter — skip the API call entirely for
 * findings that match curated "by design" patterns.
 */
function matchesNotABug(
  finding: FindingV2,
  notABugRules: string[],
): string | null {
  if (notABugRules.length === 0) return null;
  const exploitScenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';

  const findingText = [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    exploitScenario,
  ].join(' ').toLowerCase();

  for (const rule of notABugRules) {
    const ruleLower = rule.toLowerCase();
    // Extract key phrases from the rule (split on common delimiters)
    const keywords = ruleLower
      .split(/[,;.:\-—]/)
      .map(s => s.trim())
      .filter(s => s.length > 10); // only meaningful phrases

    // A rule matches if ALL its key phrases appear in the finding text
    if (keywords.length > 0 && keywords.every(kw => findingText.includes(kw))) {
      return rule;
    }
  }

  return null;
}

// ─── Falsification Runner ────────────────────────────────────────────────────

/**
 * Run falsification on a single finding.
 * Returns the finding with falsification result attached.
 */
export async function falsifyFinding(
  finding: FindingV2,
  ctx: FalsificationContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<FindingV2> {
  const spanId = tracer.startSpan('falsification', `falsify_${finding.id}`, parentSpanId);

  // Pre-filter: check notABug rules before burning API tokens
  const notABugRules = ctx.protocolMatch?.entry.notABug ?? [];
  const matchedRule = matchesNotABug(finding, notABugRules);
  if (matchedRule) {
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      method: 'not_a_bug_pre_filter',
      matched_rule: matchedRule.slice(0, 200),
    });
    return {
      ...finding,
      falsification: {
        finding_id: finding.id,
        trace_id: spanId,
        survived: false,
        status: 'disproved',
        attempts: [{
          method: 'invariant_check',
          description: `Matches protocol not_a_bug rule: ${matchedRule.slice(0, 300)}`,
          result: 'disproved',
          evidence: `Protocol library not_a_bug rule match. This pattern is by design.`,
        }],
      },
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              `Matches curated not_a_bug rule: "${matchedRule.slice(0, 200)}"`,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: `Matches protocol library not_a_bug rule`,
          }
        : undefined,
    };
  }

  const deploymentDisproval = buildDeploymentContextDisproval(finding, ctx);
  if (deploymentDisproval) {
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      method: 'deployment_context_pre_filter',
    });
    return {
      ...finding,
      falsification: deploymentDisproval,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              deploymentDisproval.attempts[0].evidence,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: deploymentDisproval.attempts[0].description,
          }
        : undefined,
    };
  }

  const prompt = buildFalsificationPrompt(finding, ctx);
  const validatorPrompt = await loadValidatorPrompt();
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[FALSIFIER ${finding.id}][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  try {
    const result = await agentCallAuto(
      {
        prompt,
        model: resolveModelForRole('validator'),
        systemPrompt: validatorPrompt,
        callName: `falsify_${finding.id}`,
        maxTurns: 1,
        effort: DEFAULT_EFFORT.validator,
        cwd: ctx.repoPath,
        outputSchema: VALIDATOR_OUTPUT_SCHEMA,
        onProgress,
      },
      tracer,
      spanId,
    );

    const parsed = maybeCapArtifactConfirmation(
      finding,
      parseValidatorAsFalsification(result.text, finding),
    );
    const validatedSeverity = mapValidatedSeverity(parsed.validatedSeverity);

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: parsed.survived,
      status: parsed.status,
      attempts_count: parsed.attempts.length,
      attempts: parsed.attempts.map((a) => ({
        method: a.method,
        result: a.result,
        evidence_summary: a.evidence.slice(0, 240),
      })),
      methods_used: parsed.attempts.map((a) => a.method),
      cost_usd: result.costUsd,
    });

    return {
      ...finding,
      ...(validatedSeverity ? { severity: validatedSeverity } : {}),
      falsification: parsed,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              ...parsed.attempts
                .filter((a) => a.result === 'disproved')
                .map((a) => a.evidence),
            ],
            resolution: parsed.survived
              ? finding.reasoning.resolution
              : 'rejected_by_falsifier',
            resolution_reason: parsed.survived
              ? finding.reasoning.resolution_reason
              : parsed.attempts
                  .filter((a) => a.result === 'disproved')
                  .map((a) => a.description)
                  .join('; '),
          }
        : undefined,
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: 'validator-error',
      attempts_count: 1,
      error: errorMsg,
    });

    return {
      ...finding,
      falsification: buildValidationIssueResult(
        finding,
        spanId,
        'validator-error',
        'Validator execution failed due to provider/runtime error',
        `Error: ${errorMsg}`,
      ),
    };
  }
}

/**
 * Run falsification on all findings — PARALLEL via Promise.allSettled.
 * Returns ALL findings with falsification results attached.
 * Caller should inspect f.falsification.status rather than treating every
 * non-disproved item as confirmed.
 */
export async function falsifyAll(
  findings: FindingV2[],
  ctx: FalsificationContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<FindingV2[]> {
  const phaseSpanId = tracer.startSpan('phase', 'falsify', parentSpanId);

  // Fire all falsifications in parallel
  const settled = await Promise.allSettled(
    findings.map(finding =>
      falsifyFinding(finding, ctx, tracer, phaseSpanId),
    ),
  );

  // Collect results — on rejection (shouldn't happen since falsifyFinding
  // catches internally), record a failed validation rather than letting it survive.
  const results: FindingV2[] = settled.map((s, i) => {
    if (s.status === 'fulfilled') return s.value;
    // Defensive: should never reach here, but if it does, finding is not confirmed.
    return {
      ...findings[i],
      falsification: buildValidationIssueResult(
        findings[i],
        '',
        'validator-error',
        'Falsification promise rejected unexpectedly',
        s.reason instanceof Error ? s.reason.message : String(s.reason),
      ),
    };
  });

  const survived = results.filter((f) => {
    const status = f.falsification?.status;
    return status === 'confirmed' || status === 'needs-context';
  });
  const preFiltered = results.filter(
    f => f.falsification?.attempts.some(a => a.description.startsWith('Matches protocol not_a_bug'))
  ).length;

  tracer.endSpan(phaseSpanId, {
    total_findings: findings.length,
    survived: survived.length,
    disproved: findings.length - survived.length,
    pre_filtered_not_a_bug: preFiltered,
    falsification_rate: findings.length > 0
      ? ((findings.length - survived.length) / findings.length * 100).toFixed(1) + '%'
      : '0%',
  });

  return results;
}

// ─── Prompt Building ─────────────────────────────────────────────────────────

function buildFalsificationPrompt(finding: FindingV2, ctx: FalsificationContext): string {
  const parts: string[] = [];
  const prerequisites = Array.isArray(finding.prerequisites) ? finding.prerequisites : [];
  const exploitScenario = Array.isArray(finding.exploitScenario) ? finding.exploitScenario : [];

  if (ctx.protocolMatch) {
    parts.push(buildValidatorContextBlock(ctx.protocolMatch));
  }

  const findingMemoryContext = ctx.memoryContextByFindingId?.get(finding.id) ?? ctx.memoryContext;
  if (findingMemoryContext) {
    parts.push('# Argus Memory\n');
    parts.push(findingMemoryContext);
  }

  parts.push('# Finding to Validate\n');
  parts.push('```json');
  parts.push(JSON.stringify({
    id: finding.id,
    type: finding.type,
    severity: finding.severity,
    location: {
      file: finding.file,
      line: finding.lines[0],
      endLine: finding.lines[1],
      function: finding.function,
    },
    evidence: {
      description: finding.description,
      codeSnippet: finding.codeSnippet,
      brokenAssumption: finding.brokenAssumption,
      exploitScenario,
      prerequisites,
      exploitPath: finding.hunterExploitPath,
    },
    recommendation: finding.recommendation,
    references: finding.references,
  }, null, 2));
  parts.push('```');

  // Corroboration signal — high-corroboration findings need stronger evidence to disprove
  const corroboration = extractCorroborationCount(finding);
  if (corroboration > 1) {
    parts.push('');
    parts.push(`**Corroboration:** This finding was independently reported by ${corroboration} different hunters/rounds.`);
    parts.push(`A finding with this level of corroboration requires STRONG concrete evidence to disprove — multiple independent auditors identified this pattern.`);
  }

  parts.push('');

  if (finding.brokenAssumption) {
    parts.push(`**Broken Assumption:** ${finding.brokenAssumption}`);
  }

  if (prerequisites.length) {
    parts.push('\n**Claimed Prerequisites:**');
    parts.push('The hunter claims this exploit requires ALL of the following conditions:');
    for (const pre of prerequisites) {
      parts.push(`- ${pre}`);
    }
    parts.push('If ANY prerequisite is impossible or already mitigated, the finding is disproved.');
  }

  if (exploitScenario.length) {
    parts.push('\n**Claimed Exploit Scenario:**');
    for (const step of exploitScenario) {
      parts.push(`- ${step}`);
    }
  }

  if (finding.codeSnippet) {
    parts.push(`\n**Vulnerable Code:**\n\`\`\`\n${finding.codeSnippet}\n\`\`\``);
  }

  // Structured exploit path — if the hunter provided one, trace it specifically
  const exploitPath = finding.hunterExploitPath;

  if (exploitPath) {
    parts.push('\n**Structured Exploit Path (trace this specifically):**');
    if (exploitPath.entryPoint) {
      parts.push(`- Entry point: \`${exploitPath.entryPoint}\``);
    }
    if (exploitPath.sinkOperation) {
      parts.push(`- Sink operation: \`${exploitPath.sinkOperation}\``);
    }
    if (exploitPath.attackerControlAtSink) {
      parts.push(`- Attacker control at sink: ${exploitPath.attackerControlAtSink}`);
    }
    if (exploitPath.economicModel) {
      const em = exploitPath.economicModel;
      parts.push(`- Economic model: capital=${em.capitalRequired ?? '?'}, extracted=${em.extractedValue ?? '?'}, cost=${em.cost ?? '?'}, net=${em.netProfit ?? '?'}`);
    }
    parts.push('');
    parts.push('IMPORTANT: Trace this exploit path end-to-end. Verify the entry point reaches the sink operation with the claimed attacker control. Check every guard, modifier, and require statement along the path.');
  }

  // Targeted source code — only the finding's file + directly related files
  parts.push('\n# Relevant Source Code\n');

  const findingFile = finding.file;
  const primaryContent = ctx.fileContentMap.get(findingFile);

  if (primaryContent) {
    parts.push(`### ${findingFile} (primary — finding is here)\n\`\`\`\n${primaryContent}\n\`\`\``);
  }

  // If the finding references other files in its exploit scenario or code snippet,
  // try to include those too (up to 2 additional files to keep prompt reasonable)
  const referencedFiles = extractReferencedFiles(finding, ctx.fileContentMap);
  let additionalCount = 0;
  for (const [path, content] of referencedFiles) {
    if (path === findingFile) continue;
    if (additionalCount >= 2) break;
    parts.push(`\n### ${path} (referenced)\n\`\`\`\n${content}\n\`\`\``);
    additionalCount++;
  }

  parts.push('\nValidate this finding against the provided code bundle and return only the validator JSON schema.');

  return parts.join('\n');
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/**
 * Get corroboration count from the structured field set during dedup.
 */
function extractCorroborationCount(finding: FindingV2): number {
  return finding.corroborationCount ?? 1;
}

/**
 * Extract file paths referenced in a finding's evidence and try to match
 * them against the file content map. Returns matched (path, content) pairs.
 */
function extractReferencedFiles(
  finding: FindingV2,
  fileContentMap: Map<string, string>,
): Map<string, string> {
  const referenced = new Map<string, string>();

  // Collect all text that might reference file paths
  const searchText = [
    finding.description,
    finding.codeSnippet ?? '',
    finding.exploitScenario?.join(' ') ?? '',
    finding.recommendation ?? '',
  ].join(' ');

  // Match common source file patterns
  const filePatterns = searchText.match(
    /[\w/.-]+\.(sol|rs|vy|ts|js|move|cairo)/gi
  ) ?? [];

  for (const pattern of filePatterns) {
    // Try exact match first
    if (fileContentMap.has(pattern)) {
      referenced.set(pattern, fileContentMap.get(pattern)!);
      continue;
    }
    // Try exact filename match after the last / (finding might say "Vault.sol"
    // but map has "src/contracts/Vault.sol"). Must match the full filename segment
    // to avoid "Token.sol" matching "MockToken.sol".
    for (const [path, content] of fileContentMap) {
      const pathFilename = path.split('/').pop() ?? path;
      const patternFilename = pattern.split('/').pop() ?? pattern;
      if (pathFilename === patternFilename) {
        referenced.set(path, content);
        break;
      }
    }
  }

  return referenced;
}

// ─── Response Parsing ────────────────────────────────────────────────────────

type ValidatorLikeResult = FalsificationResult & {
  validatedSeverity?: string | null;
};

const VALIDATOR_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict'],
  properties: {
    verdict: {
      type: 'string',
      enum: ['confirmed', 'false-positive', 'design-decision', 'needs-context'],
    },
    validatedSeverity: {
      type: ['string', 'null'],
    },
    mitigationsChecked: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          check: {
            type: ['string', 'null'],
          },
          result: {
            type: ['string', 'null'],
          },
          location: {
            type: ['string', 'null'],
          },
        },
      },
    },
    notes: {
      type: ['string', 'null'],
    },
    impactAssessment: {
      type: ['string', 'null'],
    },
    checklistResults: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
};

function mapValidatedSeverity(
  severity: string | null | undefined,
): FindingV2['severity'] | null {
  if (!severity) return null;
  if (severity === 'informational') return 'info';
  if (severity === 'critical' || severity === 'high' || severity === 'medium' || severity === 'low' || severity === 'info') {
    return severity;
  }
  return null;
}

function parseValidatorAsFalsification(
  text: string,
  finding: FindingV2,
): ValidatorLikeResult {
  try {
    const repaired = jsonrepair(text.trim());
    const parsed = JSON.parse(repaired) as {
      verdict?: 'confirmed' | 'false-positive' | 'design-decision' | 'needs-context';
      validatedSeverity?: string | null;
      mitigationsChecked?: Array<{ check?: string; result?: string; location?: string | null }>;
      notes?: string | null;
      impactAssessment?: string | null;
      checklistResults?: Record<string, string>;
    };

    const verdict = parsed.verdict;
    const survived = verdict === 'confirmed' || verdict === 'needs-context';
    const status =
      verdict === 'confirmed'
        ? 'confirmed'
        : verdict === 'needs-context'
          ? 'needs-context'
          : verdict === 'false-positive' || verdict === 'design-decision'
            ? 'disproved'
            : 'validator-inconclusive';
    const attempts: FalsificationAttempt[] = [];

    for (const mitigation of parsed.mitigationsChecked ?? []) {
      attempts.push({
        method: 'invariant_check',
        description: mitigation.check ?? 'validator mitigation check',
        result:
          verdict === 'confirmed'
            ? 'confirmed'
            : verdict === 'needs-context'
              ? 'inconclusive'
              : verdict === 'false-positive' || verdict === 'design-decision'
                ? 'disproved'
                : 'inconclusive',
        evidence: [mitigation.result, mitigation.location].filter(Boolean).join(' @ '),
      });
    }

    if (attempts.length === 0) {
      attempts.push({
        method: 'invariant_check',
        description: verdict ?? 'validator verdict',
        result:
          verdict === 'confirmed'
            ? 'confirmed'
            : verdict === 'needs-context'
              ? 'inconclusive'
              : verdict === 'false-positive' || verdict === 'design-decision'
                ? 'disproved'
                : 'inconclusive',
        evidence: parsed.notes ?? parsed.impactAssessment ?? JSON.stringify(parsed.checklistResults ?? {}).slice(0, 2000),
      });
    }

    return {
      finding_id: finding.id,
      trace_id: '',
      survived,
      status,
      attempts,
      validatedSeverity: parsed.validatedSeverity ?? null,
    };
  } catch {
    return {
      ...buildValidationIssueResult(
        finding,
        '',
        'validator-parse-error',
        'Validator response parse failed',
        text.slice(0, 2000),
      ),
      validatedSeverity: null,
    };
  }
}
