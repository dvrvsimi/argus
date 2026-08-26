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
import { Command, Option } from 'commander';
import { resolve } from 'path';
import { stat } from 'fs/promises';
import chalk from 'chalk';
import {
  AUDIT_EFFORTS,
  buildAuditOptions,
  CONCRETE_PROVIDER_NAMES,
  PROTOCOL_CONTEXT_MODES,
  PROVIDER_NAMES,
} from './cli-options.js';

const program = new Command();

function providerOption(flags: string, description: string): Option {
  return new Option(flags, description).choices([...PROVIDER_NAMES]);
}

function concreteProviderOption(flags: string, description: string): Option {
  return new Option(flags, description).choices([...CONCRETE_PROVIDER_NAMES]);
}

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
  .addOption(providerOption('-p, --provider <name>', 'Default model provider for this audit').default('auto'))
  .addOption(new Option('-e, --effort <level>', 'Audit depth profile')
    .choices([...AUDIT_EFFORTS])
    .default('balanced'))
  .addOption(new Option('--protocol-context-mode <mode>', 'Protocol-profile context delivery mode')
    .choices([...PROTOCOL_CONTEXT_MODES])
    .default('legacy-full'))
  .option('-m, --model <name>', 'Override the default model for all phases')
  .option('--recon-model <name>', 'Override the recon model')
  .option('--hunter-model <name>', 'Override the standard hunter model')
  .option('--hunter-adversarial-model <name>', 'Override the adversarial hunter model')
  .option('--meta-hunter-model <name>', 'Override the chain/path meta-hunter model')
  .option('--falsifier-model <name>', 'Override the falsifier model')
  .option('--validator-model <name>', 'Deprecated alias of --falsifier-model')
  .addOption(providerOption('--recon-provider <name>', 'Override the provider for recon'))
  .addOption(providerOption('--hunter-provider <name>', 'Override the provider for standard hunters'))
  .addOption(providerOption('--meta-hunter-provider <name>', 'Override the provider for all meta-hunters'))
  .addOption(providerOption('--falsifier-provider <name>', 'Override the provider for falsification'))
  .addOption(providerOption('--validator-provider <name>', 'Deprecated alias of --falsifier-provider'))
  .option('--refusal-fallback', 'Allow one cross-provider retry after a policy refusal')
  .addOption(concreteProviderOption('--refusal-fallback-provider <name>', 'Pin and preflight the provider used after a policy refusal or unsalvaged platform filter'))
  .option('--provider-fallback', 'Allow fallback from an explicitly selected provider')
  .addOption(concreteProviderOption('--provider-fallback-provider <name>', 'Pin and preflight the provider used after other fallback-eligible failures'))
  .option('--provider-attempts <number>', 'Maximum physical attempts per provider for retryable failures')
  .option('--rpc-url <url>', 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable')
  .option('--fork-block <number>', 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable')
  .option('--chain-id <number>', 'Reserved PoC option; currently rejected because the PoC sandbox runner is unavailable')
  .option('--poc-work-dir <path>', 'Reserved PoC workspace option; audits fail closed until a sandboxed PoC runner is available')
  .option('--recon-narrow', 'Allow recon to reduce the primary hunt set')
  .option('--slot-graph-refresh', 'Force fresh slot-graph extraction')
  .option('--execute-target', 'Run hash-bound Foundry build/tests in the native sandbox (requires --execution-manifest)')
  .option('--execution-manifest <file>', 'Operator-authored JSON sealing the target, independent harness, and exact toolchain')
  .option('--no-memory', 'Disable local post-run memory indexing (stored history never affects audits)')
  .option('--verdict-store <path>', 'Override the verdict store path (defaults to ~/.argus/verdicts.json)')
  .action(async (path: string, options) => {
    const absolutePath = resolve(path);

    const targetStat = await stat(absolutePath).catch(() => null);
    if (!targetStat?.isDirectory()) {
      console.error(chalk.red(`Error: Path does not exist or is not a directory: ${absolutePath}`));
      process.exit(1);
    }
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
