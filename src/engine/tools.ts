/**
 * MCP tool definitions for Argus v2.
 *
 * Replaces the v1 160-line raw JSON Schema REPORT_FINDING_TOOL
 * with Zod-based definitions using the Agent SDK's createSdkMcpServer().
 *
 * Findings reported via these tools are collected by the coordinator
 * and passed through falsification before the final report.
 */

import { createSdkMcpServer, type SdkMcpToolDefinition } from '@anthropic-ai/claude-agent-sdk';
import { z } from 'zod';
import type { ToolDefinition, ToolResult } from '../providers/types.js';
import type { SourcePremise } from '../verify/source-premises.js';

// Re-export the config type for use in sdk-client.ts
export type McpSdkServerConfig = ReturnType<typeof createSdkMcpServer>;

// ─── Collected Findings Store ────────────────────────────────────────────────

/**
 * Per-call findings collector. Each query() call gets its own collector
 * instance so parallel calls don't stomp each other.
 *
 * Usage:
 *   const collector = createFindingsCollector();
 *   const server = createArgusToolServer(collector);
 *   // ... run query() with server ...
 *   const findings = collector.getFindings();
 */
export interface FindingsCollector {
  push(finding: RawFinding): void;
  getFindings(): RawFinding[];
  pushCandidate(candidate: RawCandidate): void;
  getCandidates(): RawCandidate[];
  getRejectedHypotheses(): RejectedHypothesis[];
  rejectHypothesis(hypothesis: RejectedHypothesis): void;
}

export interface RejectedHypothesis {
  id: string;
  type: string;
  /** File path where the hypothesis was investigated. */
  file: string;
  /** Function name investigated. Empty string if contract-level. */
  function: string;
  reason: string;
  /**
   * @deprecated Use `file` and `function` fields instead.
   * Kept for backward compat — populated as `${file}:${function}`.
   */
  location: string;
}

export function createFindingsCollector(): FindingsCollector {
  const findings: RawFinding[] = [];
  const candidates: RawCandidate[] = [];
  const rejectedHypotheses: RejectedHypothesis[] = [];
  return {
    push: (f: RawFinding) => findings.push(f),
    getFindings: () => [...findings],
    pushCandidate: (c: RawCandidate) => candidates.push(c),
    getCandidates: () => [...candidates],
    rejectHypothesis: (h: RejectedHypothesis) => rejectedHypotheses.push(h),
    getRejectedHypotheses: () => [...rejectedHypotheses],
  };
}

// ─── Finding Schema ──────────────────────────────────────────────────────────

/**
 * Raw schema shape for the finding tool. The SDK expects ZodRawShape
 * (the object literal), not a wrapped z.object().
 */
const FindingSchemaShape = {
  id: z
    .string()
    .describe('Unique finding ID (e.g., REENT-001, ACC-002)'),

  type: z
    .string()
    .describe('Vulnerability type slug (e.g., reentrancy-classic, missing-signer-check)'),

  severity: z
    .enum(['critical', 'high', 'medium', 'low', 'info'])
    .describe('Severity level'),

  location: z.object({
    file: z.string().describe('File path containing the vulnerable code'),
    function: z.string().optional().describe('Function name or signature. Omit for contract-level issues.'),
    line: z.number().optional().describe('Line number of the entry point'),
    endLine: z.number().optional().describe('End line of the vulnerable region'),
  }),

  evidence: z.object({
    description: z
      .string()
      .describe('What the vulnerability is and why it matters. Concrete, not vague.'),
    codeSnippet: z
      .string()
      .describe('Exact code showing the vulnerable pattern'),
    brokenAssumption: z
      .string()
      .optional()
      .describe('What security assumption is violated. Omit if not applicable.'),
    exploitScenario: z
      .array(z.string())
      .optional()
      .describe('Step-by-step exploit sequence with concrete values. Omit for informational findings.'),
    prerequisites: z
      .array(z.string())
      .optional()
      .describe('Conditions that must hold for exploitation'),
  }),

  exploitPath: z.object({
    entryPoint: z
      .string()
      .describe('Fully qualified entry: file:line:Contract.function'),
    sinkOperation: z
      .string()
      .describe('The vulnerable operation (e.g., token.transfer(attacker, amount))'),
    attackerControlAtSink: z
      .enum(['full', 'partial'])
      .describe('Attacker control level at the sink'),
    economicModel: z.object({
      capitalRequired: z.string().describe('Capital needed (e.g., flash loan amount)'),
      extractedValue: z.string().describe('Value extracted by attacker'),
      cost: z.string().describe('Gas + fees + premiums'),
      netProfit: z.string().describe('Extracted - cost'),
    }).optional().describe('For financial exploits'),
  }).optional().describe('Structured exploit path — only for exploitable findings'),

  recommendation: z
    .string()
    .describe('Concrete fix — code-level, not generic advice'),

  references: z
    .array(z.string())
    .optional()
    .describe('CWE IDs, similar exploits, or documentation links'),
} as const;

/** Wrapped schema for type inference. */
export const FindingSchema = z.object(FindingSchemaShape);
export type RawFinding = z.infer<typeof FindingSchema>;

// ─── Candidate Ledger Schema ────────────────────────────────────────────────

const CandidateSchemaShape = {
  id: z
    .string()
    .describe('Unique candidate ID (e.g., CAND-001, ORACLE-DRIFT-001)'),
  type: z
    .string()
    .describe('Candidate vulnerability type or attack family'),
  status: z
    .enum(['unproven', 'needs-poc', 'needs-context', 'likely-low', 'likely-qa', 'scope-risk', 'falsified'])
    .describe('Why this is not yet a confirmed reportable finding'),
  severityGuess: z
    .enum(['critical', 'high', 'medium', 'low', 'info'])
    .optional()
    .describe('Current severity guess before validation'),
  location: z.object({
    file: z.string().describe('File path containing the suspicious code path'),
    function: z.string().optional().describe('Function name or signature. Omit for contract-level issues.'),
    line: z.number().optional().describe('Line number of the suspicious entry point'),
    endLine: z.number().optional().describe('End line of the suspicious region'),
  }),
  hypothesis: z
    .string()
    .describe('Concrete attack hypothesis, including the broken invariant or trust assumption'),
  evidence: z
    .string()
    .describe('Specific code/state evidence observed so far'),
  nextProbe: z
    .string()
    .describe('The next concrete test, fuzz target, fork simulation, or manual check needed'),
  blocker: z
    .string()
    .optional()
    .describe('What currently prevents this from being a confirmed finding'),
  rootCause: z
    .string()
    .optional()
    .describe('Concise root-cause shape, separate from the exploit hypothesis'),
  invariant: z
    .string()
    .optional()
    .describe('The protocol/security invariant this candidate may violate'),
  invariantTargetId: z
    .string()
    .optional()
    .describe('Optional Argus invariant target id if the candidate maps to one from the prompt'),
  actor: z
    .string()
    .optional()
    .describe('Actor that can trigger or benefit from the candidate path'),
  controlledVariables: z
    .array(z.string())
    .optional()
    .describe('Inputs, state, timing, balances, or external values the actor controls'),
  impactAsset: z
    .string()
    .optional()
    .describe('Asset or obligation affected if the candidate is exploitable'),
  falsificationCondition: z
    .string()
    .optional()
    .describe('Concrete observation or test result that would disprove this candidate'),
  probeType: z
    .enum(['unit', 'fuzz', 'invariant', 'fork', 'live-runtime', 'manual', 'static'])
    .optional()
    .describe('Kind of next probe needed'),
  runtimeDependency: z
    .string()
    .optional()
    .describe('External runtime, bridge, oracle, keeper, precompile, or chain behavior needed to validate'),
  severityRationale: z
    .string()
    .optional()
    .describe('Why the severity guess is plausible or why it may be downgraded'),
  duplicateRisk: z
    .string()
    .optional()
    .describe('Known-report, prior-audit, or scope-overlap risk that must be distinguished'),
  sourcePremises: z.array(z.object({
    kind: z.enum(['source-span', 'guard-presence', 'modifier-presence', 'declaration-value', 'call-edge', 'state-access']),
    file: z.string(),
    line: z.number().int().positive(),
    endLine: z.number().int().positive(),
    subject: z.string(),
    expectation: z.enum(['present', 'absent', 'equals', 'read', 'write']),
    expectedValue: z.string().optional(),
    snippet: z.string().optional(),
  })).optional().describe('Machine-checkable source facts passed to falsification as supporting or disconfirming evidence.'),
} as const;

export const CandidateSchema = z.object(CandidateSchemaShape);
export type RawCandidate = z.infer<typeof CandidateSchema>;
export type { SourcePremise };

// ─── Hypothesis Rejection Schema ────────────────────────────────────────────

/**
 * Raw schema shape for hypothesis rejection.
 */
const RejectHypothesisSchemaShape = {
  id: z
    .string()
    .describe('Hypothesis ID (e.g., REENT-001-REJECTED)'),
  type: z
    .string()
    .describe('Vulnerability type that was investigated'),
  file: z
    .string()
    .describe('File path where the hypothesis was investigated'),
  function: z
    .string()
    .describe('Function name investigated. Use empty string for contract-level issues.'),
  reason: z
    .string()
    .describe('Why this is NOT exploitable. Must cite specific code evidence.'),
} as const;

async function reportFindingHandler(
  collector: FindingsCollector,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  try {
    const parsed = FindingSchema.safeParse(args);
    if (!parsed.success) {
      return {
        content: [{ type: 'text' as const, text: `Error recording finding: invalid arguments (${parsed.error.issues[0]?.message ?? 'schema mismatch'})` }],
        isError: true,
      };
    }
    collector.push(parsed.data);
    const loc = parsed.data.location;
    return {
      content: [{
        type: 'text' as const,
        text: `Finding ${parsed.data.id} (${parsed.data.severity} ${parsed.data.type}) recorded at ${loc.file}${loc.function ? ':' + loc.function : ''}`,
      }],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: 'text' as const, text: `Error recording finding: ${msg}` }],
      isError: true,
    };
  }
}

async function reportCandidateHandler(
  collector: FindingsCollector,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  try {
    const parsed = CandidateSchema.safeParse(args);
    if (!parsed.success) {
      return {
        content: [{ type: 'text' as const, text: `Error recording candidate: invalid arguments (${parsed.error.issues[0]?.message ?? 'schema mismatch'})` }],
        isError: true,
      };
    }
    collector.pushCandidate(parsed.data);
    const loc = parsed.data.location;
    return {
      content: [{
        type: 'text' as const,
        text: `Candidate ${parsed.data.id} (${parsed.data.status} ${parsed.data.type}) recorded at ${loc.file}${loc.function ? ':' + loc.function : ''}`,
      }],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: 'text' as const, text: `Error recording candidate: ${msg}` }],
      isError: true,
    };
  }
}

async function rejectHypothesisHandler(
  collector: FindingsCollector,
  args: Record<string, unknown>,
): Promise<ToolResult> {
  try {
    collector.rejectHypothesis({
      id: String(args.id),
      type: String(args.type),
      file: String(args.file),
      function: String(args.function),
      reason: String(args.reason),
      location: args.function ? `${String(args.file)}:${String(args.function)}` : String(args.file),
    });
    return {
      content: [{
        type: 'text' as const,
        text: `Hypothesis ${String(args.id)} rejected: ${String(args.reason).slice(0, 100)}`,
      }],
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      content: [{ type: 'text' as const, text: `Error recording rejection: ${msg}` }],
      isError: true,
    };
  }
}

export function createArgusToolDefinitions(collector: FindingsCollector): ToolDefinition[] {
  return [
    {
      name: 'report_finding',
      description:
        'Report a confirmed security vulnerability with concrete exploit evidence. ' +
        'You MUST call this tool once for each distinct vulnerability you find. ' +
        'If you cannot fill the required fields with concrete values, you do not have ' +
        'an exploit — use reject_hypothesis instead to record what you investigated.',
      inputSchema: z.toJSONSchema(FindingSchema),
      effect: 'non-idempotent',
      handler: async (args) => reportFindingHandler(collector, args),
    },
    {
      name: 'report_candidate',
      description:
        'Record a concrete suspicious attack path that is not yet a confirmed vulnerability. ' +
        'Use this for near-misses, smells, scope-risk issues, low/QA candidates, and hypotheses that need a PoC/fork check. ' +
        'Candidates are preserved for later rounds; do not discard a concrete path just because it is not reportable yet.',
      inputSchema: z.toJSONSchema(CandidateSchema),
      effect: 'non-idempotent',
      handler: async (args) => reportCandidateHandler(collector, args),
    },
    {
      name: 'reject_hypothesis',
      description:
        'Record that you investigated a potential vulnerability and determined it is NOT exploitable. ' +
        'This is different from not finding anything — it means you actively looked and found evidence against it. ' +
        'Use this to distinguish "found nothing" from "explicitly ruled out X."',
      inputSchema: z.toJSONSchema(z.object(RejectHypothesisSchemaShape)),
      effect: 'non-idempotent',
      handler: async (args) => rejectHypothesisHandler(collector, args),
    },
  ];
}


// ─── MCP Tool + Server Factory ──────────────────────────────────────────────

/**
 * Creates an Argus MCP server bound to a specific findings collector.
 * Each query() call should get its own server+collector pair so
 * parallel calls don't interfere with each other.
 *
 * Two tools:
 *   - report_finding: confirmed vulnerability with evidence
 *   - reject_hypothesis: explicitly ruled out a potential vulnerability
 */
export function createArgusToolServer(collector: FindingsCollector): McpSdkServerConfig {
  const reportFindingTool: SdkMcpToolDefinition<typeof FindingSchemaShape> = {
    name: 'report_finding',
    description:
      'Report a confirmed security vulnerability with concrete exploit evidence. ' +
      'You MUST call this tool once for each distinct vulnerability you find. ' +
      'If you cannot fill the required fields with concrete values, you do not have ' +
      'an exploit — use reject_hypothesis instead to record what you investigated.',
    inputSchema: FindingSchemaShape,
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
    },
    handler: async (args) => (await reportFindingHandler(
      collector,
      args as Record<string, unknown>,
    )) as any,
  };

  const rejectHypothesisTool: SdkMcpToolDefinition<typeof RejectHypothesisSchemaShape> = {
    name: 'reject_hypothesis',
    description:
      'Record that you investigated a potential vulnerability and determined it is NOT exploitable. ' +
      'This is different from not finding anything — it means you actively looked and found evidence against it. ' +
      'Use this to distinguish "found nothing" from "explicitly ruled out X."',
    inputSchema: RejectHypothesisSchemaShape,
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
    },
    handler: async (args) => (await rejectHypothesisHandler(
      collector,
      args as Record<string, unknown>,
    )) as any,
  };

  const reportCandidateTool: SdkMcpToolDefinition<typeof CandidateSchemaShape> = {
    name: 'report_candidate',
    description:
      'Record a concrete suspicious attack path that is not yet a confirmed vulnerability. ' +
      'Use this for near-misses, smells, scope-risk issues, low/QA candidates, and hypotheses that need a PoC/fork check. ' +
      'Candidates are preserved for later rounds; do not discard a concrete path just because it is not reportable yet.',
    inputSchema: CandidateSchemaShape,
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
    },
    handler: async (args) => (await reportCandidateHandler(
      collector,
      args as Record<string, unknown>,
    )) as any,
  };

  return createSdkMcpServer({
    name: 'argus',
    version: '2.0.0',
    tools: [reportFindingTool, reportCandidateTool, rejectHypothesisTool],
  });
}
