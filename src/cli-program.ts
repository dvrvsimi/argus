import { Command, CommanderError, Option } from 'commander';
import { stat } from 'node:fs/promises';
import { resolve } from 'node:path';

import { AUDIT_EFFORTS, buildAuditOptions, CONCRETE_PROVIDER_NAMES, PROTOCOL_CONTEXT_MODES, PROVIDER_NAMES } from './cli-options.js';
import { CliUsageError, cliExitCode } from './cli-errors.js';
import { AuditCancelledError } from './runtime/cancellation.js';
import { VERDICT_STATUS_VALUES } from './feedback/verdicts.js';

export interface CliDependencies {
  loadOrchestrator: () => Promise<typeof import('./orchestrator-v2.js')>;
  startMcpServer: () => Promise<void>;
  statPath: typeof stat;
  onSignal: (signal: NodeJS.Signals, listener: () => void) => void;
  offSignal: (signal: NodeJS.Signals, listener: () => void) => void;
  forceExit: (code: number) => never | void;
  error: (message: string) => void;
}

const defaults: CliDependencies = {
  loadOrchestrator: () => import('./orchestrator-v2.js'),
  startMcpServer: async () => (await import('./mcp/server.js')).startMcpServer(),
  statPath: stat,
  onSignal: (signal, listener) => process.on(signal, listener),
  offSignal: (signal, listener) => process.off(signal, listener),
  forceExit: (code) => process.exit(code),
  error: (message) => console.error(message),
};

const providerOption = (flags: string, description: string) =>
  new Option(flags, description).choices([...PROVIDER_NAMES]);
const concreteProviderOption = (flags: string, description: string) =>
  new Option(flags, description).choices([...CONCRETE_PROVIDER_NAMES]);

export async function runAuditWithInterrupts<T>(run: (signal: AbortSignal) => Promise<T>, deps: CliDependencies): Promise<T> {
  const controller = new AbortController();
  let interrupts = 0;
  const interrupt = () => {
    interrupts++;
    if (interrupts === 1) controller.abort(new AuditCancelledError('Audit cancelled by interrupt'));
    else deps.forceExit(130);
  };
  deps.onSignal('SIGINT', interrupt);
  deps.onSignal('SIGTERM', interrupt);
  try {
    return await run(controller.signal);
  } finally {
    deps.offSignal('SIGINT', interrupt);
    deps.offSignal('SIGTERM', interrupt);
  }
}

export function createCliProgram(overrides: Partial<CliDependencies> = {}): Command {
  const deps = { ...defaults, ...overrides };
  const program = new Command().name('argus')
    .description('Multi-agent blockchain security auditor with MCP support')
    .version('2.0.0')
    // Commander otherwise prints its diagnostic before throwing and runCli
    // prints the same error a second time.
    .configureOutput({ writeErr: () => {} })
    .exitOverride();

  program.command('audit <path>').description('Run security audit on smart contract codebase')
    .option('-o, --output <file>', 'Write report to file')
    .option('-s, --scope <file>', 'Use explicit scope file')
    .option('--include <glob...>', 'Include files matching glob(s)')
    .option('--exclude <glob...>', 'Exclude files matching glob(s)')
    .option('-i, --immunefi <url>', 'Immunefi bounty URL')
    .addOption(providerOption('-p, --provider <name>', 'Default model provider').default('auto'))
    .addOption(new Option('-e, --effort <level>', 'Audit depth').choices([...AUDIT_EFFORTS]).default('balanced'))
    .addOption(new Option('--protocol-context-mode <mode>', 'Protocol-profile delivery').choices([...PROTOCOL_CONTEXT_MODES]).default('legacy-full'))
    .option('-m, --model <name>', 'Override every phase model')
    .option('--recon-model <name>').option('--hunter-model <name>').option('--hunter-adversarial-model <name>')
    .option('--meta-hunter-model <name>').option('--falsifier-model <name>').option('--validator-model <name>')
    .addOption(providerOption('--recon-provider <name>', 'Recon provider'))
    .addOption(providerOption('--hunter-provider <name>', 'Hunter provider'))
    .addOption(providerOption('--meta-hunter-provider <name>', 'Meta-hunter provider'))
    .addOption(providerOption('--falsifier-provider <name>', 'Falsifier provider'))
    .addOption(providerOption('--validator-provider <name>', 'Deprecated falsifier alias'))
    .option('--refusal-fallback').addOption(concreteProviderOption('--refusal-fallback-provider <name>', 'Refusal fallback provider'))
    .option('--provider-fallback').addOption(concreteProviderOption('--provider-fallback-provider <name>', 'Failure fallback provider'))
    .option('--provider-attempts <number>')
    .option('--fallback-attempts <number>', 'Total recovery-route attempts per logical call')
    .addOption(new Option('--provider-concurrency <provider=count...>', 'Audit-scoped hunter-wave parallelism by primary provider'))
    .option('--rpc-url <url>').option('--fork-block <number>').option('--chain-id <number>').option('--poc-work-dir <path>')
    .option('--recon-narrow').option('--slot-graph-refresh').option('--execute-target')
    .option('--execution-manifest <file>').option('--no-memory').option('--verdict-store <path>')
    .action(async (path: string, options) => {
      const absolutePath = resolve(path);
      const targetStat = await deps.statPath(absolutePath).catch(() => null);
      if (!targetStat?.isDirectory()) throw new CliUsageError(`Path does not exist or is not a directory: ${absolutePath}`);
      const auditOptions = buildAuditOptions(options);
      const orchestrator = await deps.loadOrchestrator();
      await runAuditWithInterrupts((signal) => orchestrator.audit(
        absolutePath,
        typeof options.output === 'string' ? options.output : undefined,
        { ...auditOptions, signal },
      ), deps);
    });

  program.command('mcp').description('Start MCP server').action(deps.startMcpServer);
  program.command('verdict [report]').description('Manage audit verdicts')
    .option('-f, --finding <id>').addOption(new Option('-s, --status <status>').choices([...VERDICT_STATUS_VALUES]))
    .option('-r, --reason <text>').option('--stats').option('--repair').option('--verdict-store <path>')
    .action(async (report: string | undefined, options) => {
      const detail = Boolean(report || options.finding || options.status || options.reason);
      if (options.stats && (options.repair || detail)) throw new CliUsageError('--stats cannot be combined with report/status arguments or --repair');
      if (options.repair && detail) throw new CliUsageError('--repair cannot be combined with report/status arguments');
      const args: string[] = options.repair ? ['repair'] : options.stats ? ['stats'] : [];
      if (!options.repair && !options.stats) {
        if (report) args.push(report);
        if (options.finding) args.push('--finding', options.finding);
        if (options.status) args.push('--status', options.status);
        if (options.reason) args.push('--reason', options.reason);
      }
      await (await deps.loadOrchestrator()).verdictCommand(args, typeof options.verdictStore === 'string' ? resolve(options.verdictStore) : undefined);
    });
  program.command('breaker').option('--verdict-store <path>').action(async (options) =>
    (await deps.loadOrchestrator()).breakerCommand(typeof options.verdictStore === 'string' ? resolve(options.verdictStore) : undefined));
  program.command('stats').option('--verdict-store <path>').action(async (options) =>
    (await deps.loadOrchestrator()).verdictCommand(['stats'], typeof options.verdictStore === 'string' ? resolve(options.verdictStore) : undefined));
  return program;
}

export async function runCli(argv = process.argv, overrides: Partial<CliDependencies> = {}): Promise<number> {
  const deps = { ...defaults, ...overrides };
  try {
    await createCliProgram(deps).parseAsync(argv);
    return 0;
  } catch (error) {
    if (error instanceof CommanderError && error.exitCode === 0) return 0;
    deps.error(error instanceof CommanderError
      ? error.message
      : error instanceof Error ? `Error: ${error.message}` : `Error: ${String(error)}`);
    return cliExitCode(error);
  }
}
