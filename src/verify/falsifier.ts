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

import { agentCallAuto, DEFAULT_EFFORT, resolveModelForRole } from '../engine/sdk-client.js';
import type { Tracer } from '../trace/tracer.js';
import type { FindingV2, FalsificationResult, FalsificationAttempt } from '../types/index.js';
import type { ProtocolMatch } from '../context/protocol-context.js';

// ─── Types ──────────────────────────────────────────────────────────────────

/** Protocol context relevant to falsification decisions. */
export interface FalsificationContext {
  /** File content map — keyed by file path, for targeted injection. */
  fileContentMap: Map<string, string>;
  /** Repo path for built-in tool access (Read/Grep/Glob). */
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
}

// ─── Falsification System Prompt ─────────────────────────────────────────────

/**
 * System prompt for falsification. Built dynamically based on whether
 * built-in tools (Read/Grep/Glob) are available and what protocol context exists.
 */
function buildFalsifierSystemPrompt(
  hasToolAccess: boolean,
  protocolMatch?: ProtocolMatch | null,
  invariants?: FalsificationContext['invariants'],
): string {
  const toolInstructions = hasToolAccess
    ? `\nYou have access to Read, Grep, and Glob tools. USE THEM to investigate:
- Grep for the function names, modifiers, and guards mentioned in the finding
- Read the actual source files to trace execution paths
- Glob to find related files (tests, interfaces, base contracts)
Do NOT rely solely on the code snippets provided — search the actual codebase.\n`
    : '';

  // Protocol context block — gives falsifier knowledge about the protocol's design
  let protocolBlock = '';
  if (protocolMatch) {
    const entry = protocolMatch.entry;
    const parts: string[] = [];

    if (entry.trustModel && entry.trustModel !== 'Unknown.') {
      parts.push(
        `<trust_model>`,
        entry.trustModel,
        `</trust_model>`,
      );
    }

    if (entry.notABug.length > 0) {
      parts.push(
        `<not_a_bug>`,
        `<!-- If the finding's broken assumption or exploit matches one of these patterns, it is BY DESIGN and should be DISPROVED. -->`,
        ...entry.notABug.map(rule => `  <rule>${rule}</rule>`),
        `</not_a_bug>`,
      );
    }

    if (invariants?.length) {
      const criticalInvariants = invariants.filter(i => i.critical);
      if (criticalInvariants.length > 0) {
        parts.push(
          `<protocol_invariants>`,
          ...criticalInvariants.map(i =>
            `  <invariant type="${i.type}">${i.property} (components: ${i.components.join(', ')})</invariant>`
          ),
          `</protocol_invariants>`,
        );
      }
    }

    if (parts.length > 0) {
      protocolBlock = `\n<protocol_context>\n${parts.join('\n')}\n</protocol_context>\n\nIMPORTANT: If the finding matches a <not_a_bug> rule above, it is by design — DISPROVE it and cite the matching rule.\nIf the finding's exploit targets a trusted actor listed in <trust_model>, verify the trust assumption holds before disproval.\n`;
    }
  }

  return `You are a security finding falsifier. Your job is NOT to confirm findings — it's to try to DISPROVE them.

You are given a finding that was reported by a security auditor. Your task:

1. Search for mitigating controls (access modifiers, guards, require statements, modifiers)
2. Trace the actual execution path with concrete values — does the exploit actually work?
3. If a PoC exists, verify it actually demonstrates the claimed impact
4. Look for reasons this finding is NOT exploitable
${toolInstructions}${protocolBlock}
CRITICAL: You must cite specific code evidence for every claim. Do not write "this looks correct" or "the finding appears valid." If you catch yourself writing an explanation instead of citing code, stop. Cite the code.

RESPONSE FORMAT:
After your investigation, return a JSON object with this exact structure:
{
  "survived": true/false,
  "attempts": [
    {
      "method": "access_control_trace" | "invariant_check" | "value_bound_analysis" | "poc_execution",
      "description": "What you checked",
      "result": "disproved" | "inconclusive" | "confirmed",
      "evidence": "Concrete code reference or execution output"
    }
  ],
  "summary": "One-sentence conclusion"
}

A finding SURVIVES falsification only if you cannot find evidence against it after exhausting these checks. When in doubt, it survives — we'd rather have a false positive than miss a real bug.`;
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

  const findingText = [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    finding.exploitScenario?.join(' ') ?? '',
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

  const prompt = buildFalsificationPrompt(finding, ctx);

  // Multi-turn with built-in file tools so falsifier can actually investigate.
  const useBuiltInTools = !!ctx.repoPath;

  try {
    const result = await agentCallAuto(
      {
        prompt,
        model: resolveModelForRole('falsifier'),
        systemPrompt: buildFalsifierSystemPrompt(
          useBuiltInTools,
          ctx.protocolMatch,
          ctx.invariants,
        ),
        callName: `falsify_${finding.id}`,
        maxTurns: useBuiltInTools ? 5 : 1,
        effort: DEFAULT_EFFORT.falsifier,
        ...(useBuiltInTools
          ? {
              cwd: ctx.repoPath,
              tools: ['Read', 'Grep', 'Glob'],
            }
          : {}),
      },
      tracer,
      spanId,
    );

    const parsed = parseFalsificationResponse(result.text, finding.id);

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: parsed.survived,
      attempts_count: parsed.attempts.length,
      methods_used: parsed.attempts.map((a) => a.method),
      cost_usd: result.costUsd,
    });

    return {
      ...finding,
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
      error: errorMsg,
    });

    // On error, the finding survives (conservative)
    return {
      ...finding,
      falsification: {
        finding_id: finding.id,
        trace_id: spanId,
        survived: true,
        attempts: [{
          method: 'invariant_check',
          description: 'Falsification failed due to error',
          result: 'inconclusive',
          evidence: `Error: ${errorMsg}`,
        }],
      },
    };
  }
}

/**
 * Run falsification on all findings — PARALLEL via Promise.allSettled.
 * Returns ALL findings with falsification results attached.
 * Caller filters by f.falsification.survived to get survivors.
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
  // catches internally), the finding survives conservatively.
  const results: FindingV2[] = settled.map((s, i) => {
    if (s.status === 'fulfilled') return s.value;
    // Defensive: should never reach here, but if it does, finding survives
    return {
      ...findings[i],
      falsification: {
        finding_id: findings[i].id,
        trace_id: '',
        survived: true,
        attempts: [{
          method: 'invariant_check' as const,
          description: 'Falsification promise rejected unexpectedly',
          result: 'inconclusive' as const,
          evidence: s.reason instanceof Error ? s.reason.message : String(s.reason),
        }],
      },
    };
  });

  const survived = results.filter((f) => f.falsification?.survived !== false);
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

  parts.push('# Finding to Falsify\n');
  parts.push(`**ID:** ${finding.id}`);
  parts.push(`**Type:** ${finding.type}`);
  parts.push(`**Severity:** ${finding.severity}`);
  parts.push(`**File:** ${finding.file}`);
  parts.push(`**Function:** ${finding.function ?? 'N/A'}`);
  parts.push(`**Description:** ${finding.description}`);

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

  if (finding.prerequisites?.length) {
    parts.push('\n**Claimed Prerequisites:**');
    parts.push('The hunter claims this exploit requires ALL of the following conditions:');
    for (const pre of finding.prerequisites) {
      parts.push(`- ${pre}`);
    }
    parts.push('If ANY prerequisite is impossible or already mitigated, the finding is disproved.');
  }

  if (finding.exploitScenario?.length) {
    parts.push('\n**Claimed Exploit Scenario:**');
    for (const step of finding.exploitScenario) {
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

  if (!primaryContent && additionalCount === 0 && ctx.repoPath) {
    parts.push('(Source files not pre-loaded. Use Read/Grep tools to investigate the actual code.)');
  }

  parts.push('\nTry to DISPROVE this finding. Specific targets:');
  parts.push('1. Check each prerequisite above — is it actually achievable on-chain?');
  parts.push('2. Trace the exploit scenario step-by-step with concrete values');
  parts.push('3. Search for mitigating controls (guards, modifiers, checks) the hunter may have missed');
  parts.push('4. If the broken assumption is wrong (the assumption actually holds), the finding is disproved');

  if (exploitPath) {
    parts.push('5. Trace the structured exploit path from entry to sink — does every hop actually connect?');
    if (exploitPath.economicModel) {
      parts.push('6. Validate the economic model — are the capital, extraction, and profit numbers realistic?');
    }
  }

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

function parseFalsificationResponse(
  text: string,
  findingId: string,
): FalsificationResult {
  // Try to extract JSON from the response
  const jsonMatch = text.match(/\{[\s\S]*"survived"[\s\S]*\}/);

  if (jsonMatch) {
    try {
      const parsed = JSON.parse(jsonMatch[0]) as {
        survived?: boolean;
        attempts?: Array<{
          method?: string;
          description?: string;
          result?: string;
          evidence?: string;
        }>;
      };

      return {
        finding_id: findingId,
        trace_id: '',
        survived: parsed.survived ?? true,
        attempts: (parsed.attempts ?? []).map((a) => ({
          method: (a.method as FalsificationAttempt['method']) ?? 'invariant_check',
          description: a.description ?? '',
          result: (a.result as FalsificationAttempt['result']) ?? 'inconclusive',
          evidence: a.evidence ?? '',
        })),
      };
    } catch {
      // JSON parsing failed — fall through to text-based parsing
    }
  }

  // Fallback: treat the entire response as evidence, assume survived
  return {
    finding_id: findingId,
    trace_id: '',
    survived: true,
    attempts: [{
      method: 'invariant_check',
      description: 'Full falsification analysis',
      result: 'inconclusive',
      evidence: text.slice(0, 2000),
    }],
  };
}
