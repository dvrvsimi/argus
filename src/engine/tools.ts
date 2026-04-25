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
  const rejectedHypotheses: RejectedHypothesis[] = [];
  return {
    push: (f: RawFinding) => findings.push(f),
    getFindings: () => [...findings],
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
    collector.push(args as RawFinding);
    const loc = args.location as { file: string; function?: string };
    return {
      content: [{
        type: 'text' as const,
        text: `Finding ${String(args.id)} (${String(args.severity)} ${String(args.type)}) recorded at ${loc.file}${loc.function ? ':' + loc.function : ''}`,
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
      handler: async (args) => reportFindingHandler(collector, args),
    },
    {
      name: 'reject_hypothesis',
      description:
        'Record that you investigated a potential vulnerability and determined it is NOT exploitable. ' +
        'This is different from not finding anything — it means you actively looked and found evidence against it. ' +
        'Use this to distinguish "found nothing" from "explicitly ruled out X."',
      inputSchema: z.toJSONSchema(z.object(RejectHypothesisSchemaShape)),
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
      idempotentHint: true,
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
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
    },
    handler: async (args) => (await rejectHypothesisHandler(
      collector,
      args as Record<string, unknown>,
    )) as any,
  };

  return createSdkMcpServer({
    name: 'argus',
    version: '2.0.0',
    tools: [reportFindingTool, rejectHypothesisTool],
  });
}
