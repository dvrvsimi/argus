#!/usr/bin/env node
/**
 * Argus CLI
 *
 * Multi-agent blockchain security auditor with MCP support.
 *
 * Modes:
 *   - CLI: Direct command-line audit
 *   - MCP: Model Context Protocol server for Claude Code, Cursor, etc.
 *
 * Usage:
 *   argus audit <path>         Run security audit
 *   argus mcp                  Start MCP server
 *   argus verdict              Manage audit verdicts
 *   argus breaker              View circuit breaker status
 */

import 'dotenv/config';
import { Command } from 'commander';
import { resolve } from 'path';
import { existsSync } from 'fs';
import chalk from 'chalk';
import { getRouter, loadConfigFromEnv } from './providers/index.js';
import type { ProviderName } from './providers/index.js';
import { buildAuditOptions } from './cli-options.js';

const program = new Command();

program
  .name('argus')
  .description('Multi-agent blockchain security auditor with MCP support')
  .version('2.0.0');

// ─── Audit Command ──────────────────────────────────────────────────────────

program
  .command('audit <path>')
  .description('Run security audit on smart contract codebase')
  .option('-o, --output <file>', 'Write report to file')
  .option('-s, --scope <file>', 'Use explicit scope file (scope.txt format)')
  .option('--include <glob...>', 'Include only files matching glob(s) relative to the target repo')
  .option('--exclude <glob...>', 'Exclude files matching glob(s) relative to the target repo')
  .option('-i, --immunefi <url>', 'Immunefi bounty URL (fetches scope automatically)')
  .option('-p, --provider <name>', 'Model provider (auto, anthropic, claude-direct, openai, codex, kimi)', 'auto')
  .option('-e, --effort <level>', 'Audit effort (fast, balanced, thorough)', 'balanced')
  .option('-m, --model <name>', 'Override the default model for all phases')
  .option('--recon-model <name>', 'Override the recon model')
  .option('--hunter-model <name>', 'Override the standard hunter model')
  .option('--hunter-adversarial-model <name>', 'Override the adversarial hunter model')
  .option('--falsifier-model <name>', 'Override the falsifier model')
  .option('--validator-model <name>', 'Override the validator model')
  .option('--refusal-fallback', 'Allow one cross-provider retry after a policy refusal')
  .option('--provider-fallback', 'Allow fallback from an explicitly selected provider')
  .option('--provider-attempts <number>', 'Maximum physical attempts per provider for retryable failures')
  .option('--rpc-url <url>', 'EVM RPC URL for executable Foundry PoC generation')
  .option('--fork-block <number>', 'Fork block number for executable Foundry PoC generation')
  .option('--chain-id <number>', 'EVM chain ID for executable Foundry PoC generation')
  .option('--poc-work-dir <path>', 'Working directory for generated PoC harnesses')
  .option('--recon-narrow', 'Allow recon to reduce the primary hunt set')
  .option('--slot-graph-refresh', 'Force fresh slot-graph extraction')
  .option('--execute-target', 'Run target build/tests and compiler-backed analyzers (only for trusted or externally sandboxed clones)')
  .option('--no-memory', 'Disable local post-run memory indexing (stored history never affects audits)')
  .option('--verdict-store <path>', 'Override the verdict store path (defaults to ~/.argus/verdicts.json)')
  .action(async (path: string, options) => {
    const absolutePath = resolve(path);

    if (!existsSync(absolutePath)) {
      console.error(chalk.red(`Error: Path does not exist: ${absolutePath}`));
      process.exit(1);
    }

    // Configure provider if specified. Commander always supplies the default,
    // so make every explicit/default provider value override stale env state.
    if (options.provider) {
      const provider = String(options.provider) as ProviderName;
      const envConfig = loadConfigFromEnv();
      getRouter({
        ...envConfig,
        defaultProvider: provider,
      });
      if (provider === 'auto') {
        process.env.ARGUS_PROVIDER = 'auto';
      } else {
        process.env.ARGUS_PROVIDER = provider;
      }
      process.env.ARGUS_USE_ROUTER = 'true';
    }

    if (typeof options.model === 'string') process.env.ARGUS_MODEL = options.model;
    if (typeof options.reconModel === 'string') process.env.ARGUS_RECON_MODEL = options.reconModel;
    if (typeof options.hunterModel === 'string') process.env.ARGUS_HUNTER_MODEL = options.hunterModel;
    if (typeof options.hunterAdversarialModel === 'string') process.env.ARGUS_HUNTER_ADVERSARIAL_MODEL = options.hunterAdversarialModel;
    if (typeof options.falsifierModel === 'string') process.env.ARGUS_FALSIFIER_MODEL = options.falsifierModel;
    if (typeof options.validatorModel === 'string') process.env.ARGUS_VALIDATOR_MODEL = options.validatorModel;
    if (typeof options.verdictStore === 'string') process.env.ARGUS_VERDICT_STORE = resolve(options.verdictStore);

    // Dynamic import to avoid loading heavy dependencies until needed
    const orchestrator = await import('./orchestrator-v2.js');

    let auditOptions: import('./orchestrator-v2.js').AuditOptions;
    try {
      auditOptions = buildAuditOptions(options);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.error(chalk.red(`Error: ${message}`));
      process.exit(1);
    }

    await orchestrator.audit(
      absolutePath,
      typeof options.output === 'string' ? options.output : undefined,
      auditOptions,
    );
  });

// ─── MCP Server Command ─────────────────────────────────────────────────────

program
  .command('mcp')
  .description('Start MCP server (for Claude Code, Cursor, etc.)')
  .action(async () => {
    // Dynamic import to avoid loading MCP deps in CLI mode
    const { startMcpServer } = await import('./mcp/server.js');
    await startMcpServer();
  });

// ─── Verdict Command ────────────────────────────────────────────────────────

program
  .command('verdict [report]')
  .description('Manage audit verdicts')
  .option('-f, --finding <id>', 'Finding ID (e.g., REENT-001)')
  .option('-s, --status <status>', 'Verdict status (true_positive, true_but_known, false_positive, not_applicable, submitted, accepted, rejected, pending)')
  .option('-r, --reason <text>', 'Free-text reason for the verdict')
  .option('--stats', 'Show verdict statistics')
  .option('--repair', 'Quarantine and repair a malformed verdict store')
  .action(async (report: string | undefined, options) => {
    // Re-use existing verdict logic from orchestrator
    const args: string[] = [];
    if (options.repair) {
      args.push('repair');
    } else if (options.stats) {
      args.push('stats');
    } else {
      if (report) args.push(report);
      if (options.finding) args.push('--finding', options.finding);
      if (options.status) args.push('--status', options.status);
      if (options.reason) args.push('--reason', options.reason);
    }

    // Dynamic import
    const { verdictCommand } = await import('./orchestrator-v2.js');
    await verdictCommand(args);
  });

// ─── Breaker Command ────────────────────────────────────────────────────────

program
  .command('breaker')
  .description('View circuit breaker status')
  .action(async () => {
    const { breakerCommand } = await import('./orchestrator-v2.js');
    await breakerCommand();
  });

// ─── Stats Command (alias) ──────────────────────────────────────────────────

program
  .command('stats')
  .description('View verdict statistics')
  .action(async () => {
    const { verdictCommand } = await import('./orchestrator-v2.js');
    await verdictCommand(['stats']);
  });

// Legacy handler removed - was causing option conflicts with subcommands.
// Use `argus audit <path>` instead of `argus <path>`.

// ─── Parse ──────────────────────────────────────────────────────────────────

await program.parseAsync();
