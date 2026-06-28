/**
 * MCP Audit Tool
 *
 * Runs comprehensive smart contract security audit through MCP interface.
 */

import type { FindingV2 } from '../../types/index.js';
import type { AuditOptions } from '../../orchestrator-v2.js';
import {
  getPersistedAuditReport,
  listPersistedAuditIds,
} from '../../report/artifact-service.js';

export { listPersistedAuditIds };

// ─── Types ──────────────────────────────────────────────────────────────────

export interface AuditCacheEntry {
  auditId: string;
  startTime: number;
  endTime?: number;
  status: 'running' | 'completed' | 'failed';
  repoPath: string;
  findings: FindingV2[];
  confirmedFindings: FindingV2[];
  reportPath?: string;
  reportMarkdown?: string;
  error?: string;
}

// ─── Cache ──────────────────────────────────────────────────────────────────

/**
 * In-memory cache for audit results.
 * Keyed by audit ID for retrieval by get_finding_details tool.
 */
export const auditCache = new Map<string, AuditCacheEntry>();

export async function getAuditFromCacheOrDisk(auditId: string): Promise<AuditCacheEntry | null> {
  const cached = auditCache.get(auditId);
  if (cached) return cached;

  const persisted = await getPersistedAuditReport(auditId);
  if (!persisted) return null;

  const entry: AuditCacheEntry = {
    auditId,
    startTime: 0,
    endTime: 0,
    status: 'completed',
    repoPath: persisted.repoPath,
    findings: persisted.findings,
    confirmedFindings: persisted.confirmedFindings,
    reportPath: persisted.reportPath,
    reportMarkdown: persisted.reportMarkdown,
  };
  auditCache.set(auditId, entry);
  return entry;
}

export function mapMcpAuditArgsToOptions(args: {
  chain?: 'evm' | 'solana' | 'stellar';
  scope?: string[];
  exclude?: string[];
  effort?: 'fast' | 'balanced' | 'thorough';
}): AuditOptions {
  return {
    preferredChain: args.chain,
    scope: args.scope,
    exclude: args.exclude,
    effortProfile: args.effort ?? 'balanced',
  };
}

// ─── Schema ─────────────────────────────────────────────────────────────────

const auditCodebaseSchema = {
  type: 'object' as const,
  properties: {
    path: {
      type: 'string',
      description: 'Absolute path to the smart contract codebase',
    },
    chain: {
      type: 'string',
      enum: ['evm', 'solana', 'stellar'],
      description: 'Target blockchain. Auto-detected if omitted.',
    },
    scope: {
      type: 'array',
      items: { type: 'string' },
      description: 'Glob patterns for files to include (e.g., ["src/**/*.sol"])',
    },
    exclude: {
      type: 'array',
      items: { type: 'string' },
      description: 'Glob patterns for files to exclude (e.g., ["test/**", "mocks/**"])',
    },
    effort: {
      type: 'string',
      enum: ['fast', 'balanced', 'thorough'],
      default: 'balanced',
      description: 'Audit depth: fast=quick scan, balanced=standard audit, thorough=deep analysis',
    },
  },
  required: ['path'],
};

// ─── Tool Definition ────────────────────────────────────────────────────────

export const auditCodebaseTool = {
  name: 'audit_codebase',

  description: `Run comprehensive smart contract security audit.

Supports:
- EVM chains (Solidity, Vyper)
- Solana (Rust, Anchor)
- Stellar (Soroban)

Uses multiple specialized hunter agents with adversarial falsification.
Returns severity-ranked findings with exploit evidence.

Duration: 5-30 minutes depending on codebase size and effort level.

Progress phases:
- recon: Detecting chain, framework, architecture
- hunting: Running specialized vulnerability hunters (multiple rounds)
- falsifying: Verifying findings with adversarial analysis
- reporting: Generating final report`,

  inputSchema: auditCodebaseSchema,

  async handler(args: {
    path: string;
    chain?: 'evm' | 'solana' | 'stellar';
    scope?: string[];
    exclude?: string[];
    effort?: 'fast' | 'balanced' | 'thorough';
  }): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
    const startTime = Date.now();

    try {
      // Validate path exists
      const fs = await import('fs/promises');
      const path = await import('path');

      const resolvedPath = path.resolve(args.path);
      const stat = await fs.stat(resolvedPath).catch(() => null);

      if (!stat || !stat.isDirectory()) {
        throw new Error(`Path does not exist or is not a directory: ${resolvedPath}`);
      }

      // Dynamic import to avoid loading heavy dependencies until needed
      const { audit } = await import('../../orchestrator-v2.js');

      // Run the audit - now returns structured result
      const result = await audit(
        resolvedPath,
        undefined,
        mapMcpAuditArgsToOptions(args),
      );

      // Cache the result for get_finding_details
      const cacheEntry: AuditCacheEntry = {
        auditId: result.auditId,
        startTime,
        endTime: Date.now(),
        status: 'completed',
        repoPath: resolvedPath,
        findings: result.findings,
        confirmedFindings: result.confirmedFindings,
        reportPath: result.reportPath,
        reportMarkdown: result.reportMarkdown,
      };
      auditCache.set(result.auditId, cacheEntry);

      // Build summary response
      const confirmed = result.confirmedFindings;
      const summary = {
        audit_id: result.auditId,
        status: 'completed',
        duration_ms: result.durationMs,
        path: resolvedPath,
        chain: result.chain,
        files_analyzed: result.filesAnalyzed,
        cost_usd: result.totalCostUsd,
        findings_summary: {
          total: result.findings.length,
          confirmed: confirmed.length,
          by_severity: {
            critical: confirmed.filter((f) => f.severity === 'critical').length,
            high: confirmed.filter((f) => f.severity === 'high').length,
            medium: confirmed.filter((f) => f.severity === 'medium').length,
            low: confirmed.filter((f) => f.severity === 'low').length,
            info: confirmed.filter((f) => f.severity === 'info').length,
          },
        },
        findings: confirmed.map((f) => ({
          id: f.id,
          type: f.type,
          severity: f.severity,
          file: f.file,
          function: f.function,
          lines: f.lines,
          description: f.description?.slice(0, 200) ?? f.brokenAssumption?.slice(0, 200) ?? '',
        })),
        report_path: result.reportPath,
        next_steps: [
          `Use get_finding_details(audit_id="${result.auditId}", finding_id="<ID>") to see full finding details`,
          `Use resource argus://audits/${result.auditId}/report to get the full markdown report`,
        ],
      };

      return {
        content: [{ type: 'text', text: JSON.stringify(summary, null, 2) }],
      };
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : String(error);

      return {
        content: [
          {
            type: 'text',
            text: JSON.stringify(
              {
                status: 'failed',
                error: errorMsg,
                duration_ms: Date.now() - startTime,
              },
              null,
              2,
            ),
          },
        ],
        isError: true,
      };
    }
  },
};
