/**
 * MCP Audit Tool
 *
 * Runs comprehensive smart contract security audit through MCP interface.
 */

import type { FindingV2 } from '../../types/index.js';
import type { AuditOptions } from '../../orchestrator-v2.js';
import { resolve } from 'path';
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
  provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  recon_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  meta_hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  falsifier_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  validator_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
  model?: string;
  recon_model?: string;
  hunter_model?: string;
  hunter_adversarial_model?: string;
  meta_hunter_model?: string;
  falsifier_model?: string;
  validator_model?: string;
  chain?: 'evm' | 'solana' | 'stellar';
  scope?: string[];
  exclude?: string[];
  effort?: 'fast' | 'balanced' | 'thorough';
  memory?: boolean;
  recon_narrow?: boolean;
  slot_graph_refresh?: boolean;
  execute_target?: boolean;
  scope_file?: string;
  immunefi_url?: string;
  rpc_url?: string;
  fork_block?: number;
  chain_id?: number;
  poc_work_dir?: string;
  poc_addresses?: Record<string, string>;
}): AuditOptions {
  const providerOverrides = {
    ...(args.recon_provider ? { recon: args.recon_provider } : {}),
    ...(args.hunter_provider ? { hunter: args.hunter_provider } : {}),
    ...(args.meta_hunter_provider ? { meta_hunter: args.meta_hunter_provider } : {}),
    ...(args.falsifier_provider ? { falsifier: args.falsifier_provider } : {}),
    ...(args.validator_provider ? { validator: args.validator_provider } : {}),
  };
  const modelOverrides = {
    ...((args.recon_model ?? args.model) ? { recon: args.recon_model ?? args.model! } : {}),
    ...((args.hunter_model ?? args.model) ? { hunter: args.hunter_model ?? args.model! } : {}),
    ...((args.hunter_adversarial_model ?? args.model)
      ? { hunter_adversarial: args.hunter_adversarial_model ?? args.model! }
      : {}),
    ...((args.meta_hunter_model ?? args.model) ? { meta_hunter: args.meta_hunter_model ?? args.model! } : {}),
    ...((args.falsifier_model ?? args.model) ? { falsifier: args.falsifier_model ?? args.model! } : {}),
    ...((args.validator_model ?? args.model) ? { validator: args.validator_model ?? args.model! } : {}),
  };
  const hasPocOption = args.rpc_url !== undefined
    || args.fork_block !== undefined
    || args.chain_id !== undefined
    || args.poc_work_dir !== undefined
    || args.poc_addresses !== undefined;
  if (hasPocOption && (!args.rpc_url || args.fork_block === undefined || args.chain_id === undefined)) {
    throw new Error('rpc_url, fork_block, and chain_id are required together for PoC generation');
  }
  if (args.fork_block !== undefined && (!Number.isSafeInteger(args.fork_block) || args.fork_block < 0)) {
    throw new Error('fork_block must be a non-negative safe integer');
  }
  if (args.chain_id !== undefined && (!Number.isSafeInteger(args.chain_id) || args.chain_id <= 0)) {
    throw new Error('chain_id must be a positive safe integer');
  }

  return {
    provider: args.provider,
    providerRouting: Object.keys(providerOverrides).length > 0 ? { providerOverrides } : undefined,
    modelOverrides: Object.keys(modelOverrides).length > 0 ? modelOverrides : undefined,
    preferredChain: args.chain,
    scope: args.scope,
    exclude: args.exclude,
    effortProfile: args.effort ?? 'balanced',
    memoryMode: args.memory === false ? 'off' : args.memory === true ? 'on' : undefined,
    reconNarrow: args.recon_narrow,
    slotGraphRefresh: args.slot_graph_refresh,
    allowTargetExecution: args.execute_target,
    scopeFile: args.scope_file ? resolve(args.scope_file) : undefined,
    immunefiUrl: args.immunefi_url,
    ...(hasPocOption ? {
      poc: {
        rpcUrl: args.rpc_url!,
        blockNumber: args.fork_block!,
        chainId: args.chain_id!,
        addresses: args.poc_addresses ?? {},
        ...(args.poc_work_dir ? { workDir: resolve(args.poc_work_dir) } : {}),
      },
    } : {}),
  };
}

// ─── Schema ─────────────────────────────────────────────────────────────────

function providerOverrideSchema(role: string) {
  return {
    type: 'string' as const,
    enum: ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
    description: `Provider override for ${role}; scoped to this audit.`,
  };
}

const auditCodebaseSchema = {
  type: 'object' as const,
  properties: {
    path: {
      type: 'string',
      description: 'Absolute path to the smart contract codebase',
    },
    provider: {
      type: 'string',
      enum: ['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi'],
      default: 'auto',
      description: 'Model provider; auto uses credential-aware routing.',
    },
    recon_provider: providerOverrideSchema('recon'),
    hunter_provider: providerOverrideSchema('standard hunters'),
    meta_hunter_provider: providerOverrideSchema('meta-hunters'),
    falsifier_provider: providerOverrideSchema('falsification'),
    validator_provider: providerOverrideSchema('validation'),
    model: { type: 'string', description: 'Model override for every task role.' },
    recon_model: { type: 'string', description: 'Model override for recon.' },
    hunter_model: { type: 'string', description: 'Model override for standard hunters.' },
    hunter_adversarial_model: { type: 'string', description: 'Model override for the adversarial hunter.' },
    meta_hunter_model: { type: 'string', description: 'Model override for chain/path meta-hunters.' },
    falsifier_model: { type: 'string', description: 'Model override for falsification.' },
    validator_model: { type: 'string', description: 'Model override for validation.' },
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
    memory: { type: 'boolean', description: 'Store this run in local post-run history; stored history never affects audit decisions.' },
    recon_narrow: { type: 'boolean', description: 'Allow recon to reduce the primary hunt set.' },
    slot_graph_refresh: { type: 'boolean', description: 'Force fresh slot-graph extraction.' },
    execute_target: { type: 'boolean', description: 'Run target build/tests and compiler-backed analyzers; enable only for trusted or externally sandboxed clones.' },
    scope_file: { type: 'string', description: 'Explicit scope.txt-compatible file.' },
    immunefi_url: { type: 'string', description: 'Immunefi bounty URL used to acquire and enforce scope.' },
    rpc_url: { type: 'string', description: 'EVM RPC URL for executable Foundry PoCs.' },
    fork_block: { type: 'integer', minimum: 0, description: 'Fork block for executable Foundry PoCs.' },
    chain_id: { type: 'integer', minimum: 1, description: 'EVM chain ID for executable Foundry PoCs.' },
    poc_work_dir: { type: 'string', description: 'Optional generated PoC working directory.' },
    poc_addresses: {
      type: 'object',
      additionalProperties: { type: 'string' },
      description: 'Optional symbolic-name to deployed-address mapping for PoC templates.',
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
    provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    recon_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    meta_hunter_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    falsifier_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    validator_provider?: 'auto' | 'anthropic' | 'claude-direct' | 'openai' | 'codex' | 'kimi';
    model?: string;
    recon_model?: string;
    hunter_model?: string;
    hunter_adversarial_model?: string;
    meta_hunter_model?: string;
    falsifier_model?: string;
    validator_model?: string;
    chain?: 'evm' | 'solana' | 'stellar';
    scope?: string[];
    exclude?: string[];
    effort?: 'fast' | 'balanced' | 'thorough';
    memory?: boolean;
    recon_narrow?: boolean;
    slot_graph_refresh?: boolean;
    execute_target?: boolean;
    scope_file?: string;
    immunefi_url?: string;
    rpc_url?: string;
    fork_block?: number;
    chain_id?: number;
    poc_work_dir?: string;
    poc_addresses?: Record<string, string>;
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
        post_run_warnings: result.postRunWarnings,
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
