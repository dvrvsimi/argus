/**
 * Argus MCP Server
 *
 * Exposes Argus security auditing capabilities through the Model Context Protocol.
 * Can be used from Claude Code, Cursor, or any MCP-compatible client.
 *
 * Tools:
 *   - audit_codebase: Run comprehensive smart contract security audit
 *   - get_finding_details: Get full details for a specific finding
 *   - search_vulnerability_patterns: Search knowledge base for known patterns
 *
 * Resources:
 *   - argus://audits/{audit_id}/report: Get full markdown report for a completed audit
 *
 * Usage:
 *   $ npx argus mcp
 *
 * Configuration (claude_desktop_config.json or .claude/mcp.json):
 *   {
 *     "mcpServers": {
 *       "argus": {
 *         "command": "npx",
 *         "args": ["-y", "argus-audit", "mcp"]
 *       }
 *     }
 *   }
 */

import { McpServer, ResourceTemplate } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  auditCodebaseTool,
  auditCache,
  getAuditFromCacheOrDisk,
  listPersistedAuditIds,
} from './tools/audit.js';
import { getFindingDetailsTool } from './tools/findings.js';
import { searchVulnerabilityPatternsTool } from './tools/knowledge.js';

// ─── Server Instance ────────────────────────────────────────────────────────

const server = new McpServer({
  name: 'argus',
  version: '2.0.0',
  description: 'Multi-agent blockchain security auditor with MCP support',
});

// ─── Tool Registration ──────────────────────────────────────────────────────

// Audit codebase tool
server.tool(
  auditCodebaseTool.name,
  auditCodebaseTool.description,
  {
    path: z.string().describe('Absolute path to the smart contract codebase'),
    provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).default('auto').describe('Model provider'),
    recon_provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Audit-scoped recon provider override'),
    hunter_provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Audit-scoped hunter provider override'),
    meta_hunter_provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Audit-scoped meta-hunter provider override'),
    falsifier_provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Audit-scoped falsifier provider override'),
    validator_provider: z.enum(['auto', 'anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Deprecated alias of falsifier_provider'),
    refusal_fallback: z.boolean().optional().describe('Allow fallback after a typed provider refusal'),
    refusal_fallback_provider: z.enum(['anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Exact preflighted provider used after a typed refusal or unsalvaged platform filter'),
    provider_fallback: z.boolean().optional().describe('Allow fallback to another provider after terminal failure'),
    provider_fallback_provider: z.enum(['anthropic', 'claude-direct', 'openai', 'codex', 'kimi']).optional().describe('Exact preflighted provider used after other fallback-eligible failures'),
    max_attempts_per_provider: z.number().int().positive().optional().describe('Maximum runner-visible attempts per provider and logical call'),
    max_fallback_attempts: z.number().int().positive().optional().describe('Total recovery-route attempts per logical call'),
    provider_concurrency: z.object({
      anthropic: z.number().int().positive().optional(),
      'claude-direct': z.number().int().positive().optional(),
      openai: z.number().int().positive().optional(),
      codex: z.number().int().positive().optional(),
      kimi: z.number().int().positive().optional(),
    }).strict().optional().describe('Audit-scoped maximum concurrent physical attempts by provider'),
    model: z.string().optional().describe('Model override for every task role'),
    recon_model: z.string().optional().describe('Model override for recon'),
    hunter_model: z.string().optional().describe('Model override for standard hunters'),
    hunter_adversarial_model: z.string().optional().describe('Model override for the adversarial hunter'),
    meta_hunter_model: z.string().optional().describe('Model override for meta-hunters'),
    falsifier_model: z.string().optional().describe('Model override for falsification'),
    validator_model: z.string().optional().describe('Deprecated alias of falsifier_model'),
    chain: z.enum(['evm', 'solana', 'stellar']).optional().describe('Target blockchain'),
    scope: z.array(z.string()).optional().describe('Glob patterns for files to include'),
    exclude: z.array(z.string()).optional().describe('Glob patterns for files to exclude'),
    effort: z.enum(['fast', 'balanced', 'thorough']).default('balanced').describe('Audit depth'),
    memory: z.boolean().optional().describe('Store this run in local post-run history; stored history never affects audit decisions'),
    recon_narrow: z.boolean().optional().describe('Allow recon to reduce the primary hunt set'),
    slot_graph_refresh: z.boolean().optional().describe('Force fresh slot-graph extraction'),
    execute_target: z.boolean().optional().describe('Run hash-bound Foundry build/tests in the native sandbox; requires execution_manifest'),
    execution_manifest: z.string().optional().describe('Operator-authored JSON sealing the target, independent harness, and exact toolchain'),
    scope_file: z.string().optional().describe('Explicit scope.txt-compatible file'),
    immunefi_url: z.string().url().optional().describe('Immunefi bounty URL used to acquire and enforce scope'),
    rpc_url: z.string().url().optional().describe('EVM RPC URL for executable Foundry PoCs'),
    fork_block: z.number().int().nonnegative().optional().describe('Fork block for executable Foundry PoCs'),
    chain_id: z.number().int().positive().optional().describe('EVM chain ID for executable Foundry PoCs'),
    poc_work_dir: z.string().optional().describe('Optional generated PoC working directory'),
    poc_addresses: z.record(z.string(), z.string()).optional().describe('Symbolic-name to deployed-address mapping for PoC templates'),
  },
  async (args) => {
    const result = await auditCodebaseTool.handler(args);
    return result;
  },
);

// Get finding details tool
server.tool(
  getFindingDetailsTool.name,
  getFindingDetailsTool.description,
  {
    audit_id: z.string().describe('The audit ID returned from audit_codebase'),
    finding_id: z.string().describe('The finding ID (e.g., REENT-001)'),
  },
  async (args) => {
    const result = await getFindingDetailsTool.handler(args);
    return result;
  },
);

// Search vulnerability patterns tool
server.tool(
  searchVulnerabilityPatternsTool.name,
  searchVulnerabilityPatternsTool.description,
  {
    query: z.string().describe('Search query (e.g., "reentrancy", "flash loan")'),
    chain: z.enum(['evm', 'solana', 'stellar']).optional().describe('Filter by blockchain'),
    limit: z.number().default(10).describe('Max results to return'),
    include_exploits: z.boolean().default(true).describe('Include real-world exploit examples'),
  },
  async (args) => {
    const result = await searchVulnerabilityPatternsTool.handler(args);
    return result;
  },
);

// ─── Resource Registration ──────────────────────────────────────────────────

// Dynamic resource using ResourceTemplate for forward compatibility with MCP SDK v2
// Pattern follows: https://github.com/modelcontextprotocol/typescript-sdk
server.registerResource(
  'audit-report',
  new ResourceTemplate('argus://audits/{audit_id}/report', {
    // List callback to enumerate available audit reports
    list: async () => {
      const resources: Array<{ uri: string; name: string }> = [];
      for (const [auditId] of auditCache.entries()) {
        resources.push({
          uri: `argus://audits/${auditId}/report`,
          name: `Audit Report: ${auditId}`,
        });
      }
      for (const auditId of await listPersistedAuditIds()) {
        if (auditCache.has(auditId)) continue;
        resources.push({
          uri: `argus://audits/${auditId}/report`,
          name: `Audit Report: ${auditId}`,
        });
      }
      return { resources };
    },
  }),
  {
    description: 'Get the full markdown report for a completed audit',
    mimeType: 'text/markdown',
  },
  async (uri, params) => {
    // params.audit_id is extracted from the URI template
    const auditId = params.audit_id as string;
    const cachedAudit = await getAuditFromCacheOrDisk(auditId);

    if (!cachedAudit) {
      throw new Error(`Audit ${auditId} not found in cache`);
    }

    return {
      contents: [
        {
          uri: uri.href,
          text: cachedAudit.reportMarkdown ?? 'Report not available',
          mimeType: 'text/markdown',
        },
      ],
    };
  },
);

// ─── Server Startup ─────────────────────────────────────────────────────────

export async function startMcpServer(): Promise<void> {
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('[Argus MCP] Server started on stdio');
}

// Direct execution
const isDirectRun =
  process.argv[1]?.endsWith('server.ts') || process.argv[1]?.endsWith('server.js');

if (isDirectRun) {
  startMcpServer().catch((err) => {
    console.error('[Argus MCP] Failed to start:', err);
    process.exit(1);
  });
}
