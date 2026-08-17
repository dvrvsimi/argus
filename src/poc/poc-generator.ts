/**
 * Dynamic PoC Generation via Foundry Fork Tests (Feature 5, V1)
 *
 * Generates executable Foundry fork tests from validated findings
 * that have complete exploit paths (sink_reached=true).
 *
 * Pipeline (ReX/PoCo/A1 hybrid):
 *   1. Detect Foundry installation
 *   2. Select template from vulnerability type (generic or reentrancy)
 *   3. Populate template with exploit path data
 *   4. LLM fills exploit logic (Sonnet — cheaper than Opus, sufficient for code gen)
 *   5. A1 code sanitizer pre-pass
 *   6. Compiler-in-the-loop: up to 3 rounds of compile → error → LLM fix
 *   7. Execution: run test, capture trace + balance deltas
 *   8. If execution fails: one Quimera-style trace feedback round
 *
 * V1 scope:
 *   - EVM-only (no Solana)
 *   - 2 templates (generic + reentrancy)
 *   - No revenue calculation — raw token deltas only
 *   - Addresses from user-provided config or deployment map
 *   - Explicit fork-block and chain-id required
 *
 * Research grounding:
 *   - ReX (2025): Templated harness + compiler feedback (92% success)
 *   - PoCo (2025/2026): Agentic Reason-Act-Observe with Foundry tools
 *   - A1 (2025): 6 domain tools, 5-iteration cap, revenue calculator
 *   - Quimera (2025): Execution trace as LLM feedback signal
 */

import { createHash } from 'crypto';
import { existsSync, mkdirSync, readdirSync, realpathSync, writeFileSync } from 'fs';
import { homedir } from 'os';
import { join, parse, resolve } from 'path';
import type { AnthropicLike } from '../providers/types.js';
import { isPolicyRefusalReason } from '../providers/refusal.js';
import { extractProviderFailure } from '../providers/outcomes.js';
import { selectTemplate, FORK_RPC_ALIAS, type TemplateParams, type ContractRef, type TokenRef } from './templates.js';
import { sanitizeSoliditySource } from './sanitizer.js';
import { sanitizedTargetEnv } from '../utils/child-env.js';
import { existingFoundryConfigError } from '../utils/foundry-config-guard.js';
import { resolveExecutable, runTargetProcess } from '../utils/subprocess.js';
import { SecretValue } from '../utils/secrets.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';

// ─── Rate Limit Retry ───────────────────────────────────────────────────────

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

const MAX_RETRIES = 5;
const INITIAL_BACKOFF_MS = 30000;

async function withRetry<T>(fn: () => Promise<T>, context: string): Promise<T> {
  let lastError: Error | null = null;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
    try {
      return await fn();
    } catch (e: any) {
      const is429 = e?.status === 429 || e?.message?.includes('429') || e?.error?.type === 'rate_limit_error';
      if (!is429) throw e;
      lastError = e;
      const backoffMs = INITIAL_BACKOFF_MS * Math.pow(2, attempt);
      console.error(`[${context}] Rate limited (${attempt + 1}/${MAX_RETRIES}), waiting ${backoffMs / 1000}s...`);
      await new Promise(r => setTimeout(r, backoffMs));
    }
  }
  throw lastError || new Error(`${context}: Max retries exceeded`);
}

// ─── Types ──────────────────────────────────────────────────────────────────

export interface PoCConfig {
  /** Ethereum JSON-RPC URL for forking (e.g., Alchemy/Infura mainnet) */
  rpcUrl: string;
  /** Block number to fork at — REQUIRED, no magic defaults */
  blockNumber: number;
  /** Chain ID (1=mainnet, 42161=Arbitrum, 10=Optimism, etc.) */
  chainId: number;
  /** Working directory for Foundry project (defaults to the Argus runtime directory) */
  workDir: string;
  /** Contract addresses — keyed by human-readable name */
  addresses: Record<string, string>;
  /** Max compiler feedback iterations (default: 3) */
  maxIterations?: number;
  /** Timeout per forge execution in ms (default: 120000) */
  forgeTimeout?: number;
}

/** Minimal finding shape consumed by PoC generator — avoids importing HunterFinding */
export interface PoCFinding {
  id: string;
  type: string;
  severity: string;
  location: {
    file: string;
    line?: number;
    function?: string;
  };
  evidence: Record<string, unknown>;
  brokenAssumption: string;
  exploit_path: {
    entry_point: string;
    data_flow: Array<{
      step: number;
      function_signature: string;
      location: string;
      attacker_control: string;
      tainted_variables?: Array<{ name: string; taint_source: string }>;
      state_change: string;
    }>;
    sink_reached: boolean;
    sink_operation: string;
    attacker_control_at_sink: string;
    path_broken_at: string | null;
    economic_model: {
      capital_required: string;
      extracted_value: string;
      cost: string;
      net_profit: string;
    } | null;
  };
}

export interface CompilerFeedback {
  round: number;
  success: boolean;
  errors: string[];
  correctedSource?: string;
}

export interface ExecutionResult {
  passed: boolean;
  output: string;
  revertReason?: string;
  gasUsed?: number;
  /** Raw token balance deltas from trace parsing */
  balanceDeltas: Array<{
    token: string;
    symbol: string;
    before: string;
    after: string;
    delta: string;
  }>;
  trace?: string;
}

export interface PoCResult {
  findingId: string;
  success: boolean;
  testSource?: string;
  testPath?: string;
  compilerRounds: CompilerFeedback[];
  execution?: ExecutionResult;
  failureReason?: string;
  /** ReX failure taxonomy for analytics. 'provider-refusal' (roadmap §2.4):
   *  the model provider refused the PoC-generation request — the finding is
   *  inconclusive, NEVER a reasoning failure of the exploit hypothesis. */
  failureCategory?: 'syntactic' | 'harness' | 'invariant' | 'reasoning' | 'timeout' | 'foundry-missing' | 'provider-refusal';
  /** Executed assertion bound to the finding's claimed call and observed state. */
  observationProof?: PoCObservationProof;
  /** Fork trace evidence that the configured deployed target executed the claimed method. */
  executionProof?: PoCExecutionProof;
}

export interface PoCObservationProof {
  findingId: string;
  sourceHash: string;
  targetInteraction: string;
  observation: string;
  assertion: string;
}

export interface PoCExecutionProof {
  chainId: number;
  blockNumber: number;
  targetAddress: string;
  method: string;
  traceHash: string;
}

// ─── Model ──────────────────────────────────────────────────────────────────

const POC_MODEL = 'claude-sonnet-4-20250514';

const SOLIDITY_RESERVED_WORDS = new Set([
  'address', 'after', 'alias', 'apply', 'auto', 'case', 'catch', 'constant', 'contract',
  'default', 'define', 'delete', 'event', 'external', 'false', 'function', 'immutable',
  'import', 'indexed', 'interface', 'internal', 'library', 'mapping', 'memory', 'modifier',
  'new', 'override', 'payable', 'private', 'public', 'pure', 'receive', 'return', 'returns',
  'revert', 'storage', 'struct', 'super', 'this', 'true', 'try', 'type', 'using', 'view',
]);

// ─── Logging ────────────────────────────────────────────────────────────────

function log(msg: string): void {
  const ts = new Date().toISOString().slice(11, 19);
  console.error(`[${ts}] ${msg}`);
}

export function validatePoCConfig(config: PoCConfig): string | null {
  if (!config.rpcUrl?.trim()) return 'No RPC URL provided (--rpc-url required for PoC generation)';
  try {
    const parsed = new URL(config.rpcUrl);
    if (!['http:', 'https:', 'ws:', 'wss:'].includes(parsed.protocol)) {
      return 'RPC URL must use http, https, ws, or wss';
    }
  } catch {
    return 'RPC URL is not a valid URL';
  }
  if (!Number.isSafeInteger(config.blockNumber) || config.blockNumber < 0) {
    return 'Fork block number must be a non-negative safe integer';
  }
  if (!Number.isSafeInteger(config.chainId) || config.chainId <= 0) {
    return 'Chain ID must be a positive safe integer';
  }
  if (!config.workDir?.trim()) return 'PoC working directory must not be empty';
  const resolvedWorkDir = resolve(config.workDir);
  if (resolvedWorkDir === parse(resolvedWorkDir).root || resolvedWorkDir === resolve(homedir())) {
    return 'PoC working directory must not be a filesystem root or home directory';
  }
  if (config.maxIterations !== undefined && (!Number.isSafeInteger(config.maxIterations) || config.maxIterations < 1)) {
    return 'PoC compiler iterations must be a positive integer';
  }
  if (config.forgeTimeout !== undefined && (!Number.isFinite(config.forgeTimeout) || config.forgeTimeout <= 0)) {
    return 'Forge timeout must be a positive finite number';
  }
  for (const [name, address] of Object.entries(config.addresses)) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(address)) {
      return `PoC address ${JSON.stringify(name)} must be a 20-byte hex EVM address`;
    }
  }
  return null;
}

function uniqueSolidityIdentifier(value: string, used: Set<string>, prefix: string): string {
  let identifier = value.replace(/[^A-Za-z0-9_]/g, '_').replace(/^([0-9])/, '_$1');
  if (!identifier || SOLIDITY_RESERVED_WORDS.has(identifier.toLowerCase())) identifier = `${prefix}_${identifier || 'target'}`;
  let unique = identifier;
  let suffix = 2;
  while (used.has(unique)) unique = `${identifier}_${suffix++}`;
  used.add(unique);
  return unique;
}

// ─── Foundry Detection ──────────────────────────────────────────────────────

/**
 * Check if Foundry (forge) is installed and accessible.
 * Returns the version string or null if not found.
 *
 * Roadmap §3.3: resolved to an absolute path and probed through
 * runTargetProcess (allowlisted env, hard deadline, non-blocking) instead of
 * a blocking execFileSync with the ambient environment.
 */
export async function detectFoundry(): Promise<string | null> {
  const forgePath = resolveExecutable('forge');
  if (!forgePath) return null;
  const probe = await runTargetProcess({
    command: forgePath,
    args: ['--version'],
    env: sanitizedTargetEnv(),
    timeoutMs: 10_000,
  });
  return probe.status === 'ok' ? probe.stdout.trim() : null;
}

// ─── Foundry Project Scaffold ───────────────────────────────────────────────

/**
 * Initialize a minimal Foundry project structure in workDir
 * if it doesn't already exist. Uses `forge init --no-git` to avoid
 * nested git repos.
 */

async function ensureFoundryProject(
  workDir: string,
  forgePath: string,
  env: NodeJS.ProcessEnv,
): Promise<string | null> {
  if (existsSync(workDir)) {
    try {
      const resolved = realpathSync(workDir);
      if (resolved === parse(resolved).root || resolved === realpathSync(homedir())) {
        return 'Refusing to use a filesystem root or home directory as the PoC project';
      }
    } catch (error) {
      return `Could not resolve PoC working directory: ${error instanceof Error ? error.message : String(error)}`;
    }
  }

  if (existsSync(join(workDir, 'foundry.toml'))) {
    const configError = existingFoundryConfigError(workDir);
    if (configError) return configError;
    mkdirSync(join(workDir, 'test'), { recursive: true });
    return null;
  }

  if (existsSync(workDir)) {
    const entries = readdirSync(workDir).filter((name) => name !== '.DS_Store');
    if (entries.length > 0) {
      return 'PoC working directory is non-empty but is not a Foundry project; refusing to overwrite it';
    }
  }

  mkdirSync(workDir, { recursive: true });

  // Write minimal foundry.toml. The fork alias is the ONLY RPC channel into
  // generated tests: it resolves ${RPC_URL} from the fork subprocess env, so
  // the raw URL never appears in generated Solidity (roadmap §3.2).
  writeFileSync(join(workDir, 'foundry.toml'), `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
evm_version = "paris"

[rpc_endpoints]
${FORK_RPC_ALIAS} = "\${RPC_URL}"
`);

  // Create directory structure
  mkdirSync(join(workDir, 'src'), { recursive: true });
  mkdirSync(join(workDir, 'test'), { recursive: true });

  // Install forge-std
  try {
    const install = await runTargetProcess({
      command: forgePath,
      args: ['install', 'foundry-rs/forge-std', '--no-git', '--no-commit'],
      cwd: workDir,
      env,
      timeoutMs: 60000,
    });
    if (install.status !== 'ok' && !existsSync(join(workDir, 'lib', 'forge-std'))) {
      log('[PoC] WARNING: Could not install forge-std. Tests may fail to compile.');
    }
  } catch {
    // forge-std might already be present or network unavailable
    // Create a minimal lib/forge-std if missing
    if (!existsSync(join(workDir, 'lib', 'forge-std'))) {
      log('[PoC] WARNING: Could not install forge-std. Tests may fail to compile.');
    }
  }

  // Write remappings
  writeFileSync(join(workDir, 'remappings.txt'), 'forge-std/=lib/forge-std/src/\n');
  return null;
}

// ─── Exploit Path Serialization ─────────────────────────────────────────────

/**
 * Convert exploit path data flow into a concise string for template injection.
 * This becomes the LLM's primary guide for writing exploit logic.
 */
function serializeExploitPath(ep: PoCFinding['exploit_path']): string {
  const steps = ep.data_flow.map(s =>
    `Step ${s.step}: ${s.function_signature} [${s.attacker_control}] → ${s.state_change}`
  );
  return steps.join(' → ');
}

/**
 * Serialize economic model for template context.
 */
function serializeEconomicModel(ep: PoCFinding['exploit_path']): string {
  if (!ep.economic_model) return 'No economic model provided';
  const em = ep.economic_model;
  return `Capital: ${em.capital_required}, Extract: ${em.extracted_value}, Cost: ${em.cost}, Net: ${em.net_profit}`;
}

// ─── Template Population ────────────────────────────────────────────────────

/**
 * Build template params from a finding + config.
 * Maps addresses from config to ContractRef/TokenRef structures.
 */
function buildTemplateParams(
  finding: PoCFinding,
  config: PoCConfig,
): TemplateParams {
  const usedContractNames = new Set<string>();
  // Extract contract references from addresses config
  const contracts: ContractRef[] = Object.entries(config.addresses).map(([name, address]) => ({
    name: uniqueSolidityIdentifier(name, usedContractNames, 'target'),
    address,
  }));

  // Extract tokens from addresses — keys containing 'token' or known ERC20 patterns
  const usedTokenSymbols = new Set<string>();
  const tokens: TokenRef[] = Object.entries(config.addresses)
    .filter(([name]) => /token|erc20|usdc|usdt|dai|weth|wbtc/i.test(name))
    .map(([name, address]) => ({
      symbol: uniqueSolidityIdentifier(name.toUpperCase(), usedTokenSymbols, 'TOKEN'),
      address,
      interfaceName: 'IERC20',
    }));

  return {
    blockNumber: config.blockNumber,
    chainId: config.chainId,
    contracts,
    tokens,
    entryPoint: finding.exploit_path.entry_point,
    sinkOperation: finding.exploit_path.sink_operation,
    exploitPathSummary: serializeExploitPath(finding.exploit_path),
    economicContext: serializeEconomicModel(finding.exploit_path),
    vulnType: finding.type,
  };
}

// ─── LLM Exploit Logic Generation ───────────────────────────────────────────

/**
 * Build the system prompt for PoC generation.
 * Follows ReX's "prompt refactoring" — structured metadata, not prose.
 */
function buildPoCSystemPrompt(): string {
  return `You are an expert Solidity exploit developer generating Foundry fork tests.

ROLE: Fill in exploit logic inside a provided Foundry test template.

CONSTRAINTS:
- ONLY write Solidity code. No explanations, no markdown.
- Do NOT modify setUp() or balance tracking.
- Replace the assertion placeholder with at least one explicit forge-std assertion that proves the claimed broken invariant.
- Record the same claim-relevant target state before and after the exploit call, and assert over those observations (or a delta derived from them).
- Bind the observed state to the claimed sink/affected asset; unrelated local variables do not prove the finding.
- Do NOT add new imports (the template has everything needed).
- Write the MINIMAL code needed to demonstrate the exploit.
- Use concrete values, not placeholders. Compute actual amounts.
- If flash loans are needed, use deal() to simulate borrowed capital.
- Use vm.prank(address) for caller impersonation.
- Use vm.roll(block) for block number manipulation.
- Use vm.warp(timestamp) for timestamp manipulation.
- All exploit logic must execute atomically in a single test function.

OUTPUT: Return ONLY the complete Solidity file with your exploit logic filled in.
Do not wrap in markdown code blocks. Return raw Solidity source.`;
}

/**
 * Build the user message for initial PoC generation.
 */
function buildPoCUserPrompt(
  template: string,
  finding: PoCFinding,
): string {
  return `Fill in the exploit logic in this Foundry test template.

VULNERABILITY:
- Type: ${finding.type}
- Severity: ${finding.severity}
- Location: ${finding.location.file}${finding.location.line ? ':' + finding.location.line : ''}${finding.location.function ? ' in ' + finding.location.function : ''}
- Broken assumption: ${finding.brokenAssumption}

EXPLOIT PATH:
Entry: ${finding.exploit_path.entry_point}
${finding.exploit_path.data_flow.map(s =>
  `  Step ${s.step}: ${s.function_signature} @ ${s.location}
    Control: ${s.attacker_control}
    Tainted: ${(s.tainted_variables || []).map(v => `${v.name} (${v.taint_source})`).join(', ') || 'none'}
    Effect: ${s.state_change}`
).join('\n')}
Sink: ${finding.exploit_path.sink_operation} [control: ${finding.exploit_path.attacker_control_at_sink}]
${finding.exploit_path.economic_model ? `
ECONOMICS:
  Capital: ${finding.exploit_path.economic_model.capital_required}
  Extract: ${finding.exploit_path.economic_model.extracted_value}
  Cost: ${finding.exploit_path.economic_model.cost}
  Net profit: ${finding.exploit_path.economic_model.net_profit}` : ''}

TEMPLATE (fill in the marked sections):
${template}`;
}

/**
 * Build the feedback prompt for compiler error rounds.
 */
function buildCompilerFeedbackPrompt(
  currentSource: string,
  errors: string[],
): string {
  return `The previous Solidity code failed to compile. Fix the errors and return the COMPLETE corrected file.

ERRORS:
${errors.join('\n')}

CURRENT SOURCE:
${currentSource}

Return ONLY the complete corrected Solidity file. No explanations.`;
}

/**
 * Build the feedback prompt for execution failure (Quimera-style).
 */
function buildTraceFeedbackPrompt(
  currentSource: string,
  revertReason: string,
  trace: string,
): string {
  return `The exploit test compiled but failed during execution. Analyze the trace and fix the exploit logic.

REVERT REASON: ${revertReason}

EXECUTION TRACE (truncated):
${trace.slice(0, 3000)}

CURRENT SOURCE:
${currentSource}

Common issues:
- Wrong function parameters or argument order
- Insufficient approval or balance for token operations
- Missing vm.prank() before a privileged call
- Incorrect timing (need vm.warp or vm.roll)
- Flash loan amount exceeds available pool liquidity

Return ONLY the complete corrected Solidity file. No explanations.`;
}

function testBodies(source: string): string[] {
  const code = maskSolidityCommentsAndStrings(source);
  const signature = /\bfunction\s+test[A-Za-z0-9_]*\s*\([^)]*\)[^{;]*\{/g;
  const bodies: string[] = [];
  let match: RegExpExecArray | null;
  while ((match = signature.exec(code))) {
    const open = code.indexOf('{', match.index);
    let depth = 0;
    for (let index = open; index < code.length; index++) {
      if (code[index] === '{') depth++;
      else if (code[index] === '}') depth--;
      if (depth !== 0) continue;
      bodies.push(code.slice(open + 1, index));
      signature.lastIndex = index + 1;
      break;
    }
  }
  return bodies;
}

function isObviouslyVacuousAssertion(name: string, rawArgs: string): boolean {
  const args = rawArgs.split(',').map((arg) => arg.replace(/\s+/g, '')).filter(Boolean);
  if (name === 'assertTrue' && args[0] === 'true') return true;
  if (name === 'assertFalse' && args[0] === 'false') return true;
  if (name === 'assertEq' && args.length >= 2 && args[0] === args[1]) return true;
  if ((name === 'assert' || name === 'assertTrue') && /^([A-Za-z_]\w*)==\1$/.test(args[0] ?? '')) return true;
  const literal = /^(?:true|false|0x[0-9a-f]+|\d+(?:e\d+)?)$/i;
  if (/^assert(?:Eq|NotEq|Gt|Ge|Lt|Le)$/.test(name) && args.length >= 2 && literal.test(args[0]) && literal.test(args[1])) {
    return true;
  }
  return false;
}

/** A passing test without a non-tautological vulnerability assertion is vacuous. */
export function hasExplicitPoCAssertion(source: string): boolean {
  for (const body of testBodies(source)) {
    const assertion = /\b(assert(?:Eq|NotEq|Gt|Ge|Lt|Le|True|False|ApproxEqAbs|ApproxEqRel)?)\s*\(([^;\n]*)\)/g;
    let match: RegExpExecArray | null;
    while ((match = assertion.exec(body))) {
      if (!isObviouslyVacuousAssertion(match[1], match[2])) return true;
    }
  }
  return false;
}

/** Require the test to call something other than Foundry/console helpers and template balance reads. */
export function hasPoCTargetInteraction(source: string): boolean {
  for (const body of testBodies(source)) {
    const memberCall = /(?:(\b[A-Za-z_]\w*)|\))\s*\.\s*([A-Za-z_]\w*)\s*\(/g;
    let match: RegExpExecArray | null;
    while ((match = memberCall.exec(body))) {
      const receiver = match[1]?.toLowerCase() ?? '';
      const method = match[2].toLowerCase();
      if (['vm', 'console', 'console2', 'abi', 'this'].includes(receiver)) continue;
      if (method === 'balanceof') continue; // emitted by the untouched template
      return true;
    }
  }
  return false;
}

export function hasExecutablePoCProofStructure(source: string): boolean {
  return hasExplicitPoCAssertion(source) && hasPoCTargetInteraction(source);
}

const OBSERVATION_HELPERS = new Set([
  'balanceof', 'allowance', 'ownerof', 'totalassets', 'totalsupply', 'totalshares',
  'previewdeposit', 'previewmint', 'previewwithdraw', 'previewredeem',
]);

function identifiers(value: string): Set<string> {
  return new Set(value.match(/\b[A-Za-z_]\w*\b/g) ?? []);
}

function claimMethods(finding: PoCFinding): Set<string> {
  const methods = new Set<string>();
  const addSignature = (value: string): void => {
    const callable = value.match(/\b([A-Za-z_]\w*)\s*\(/);
    if (callable) {
      methods.add(callable[1].toLowerCase());
      return;
    }
    const dotted = value.match(/(?:^|\.)([A-Za-z_]\w*)\s*$/);
    if (dotted) methods.add(dotted[1].toLowerCase());
  };
  addSignature(finding.exploit_path.entry_point);
  for (const step of finding.exploit_path.data_flow) addSignature(step.function_signature);
  return methods;
}

export function sourceBindsConfiguredFork(source: string, config: PoCConfig): boolean {
  const code = maskSolidityCommentsAndStrings(source);
  const forkAtBlock = new RegExp(
    `\\bvm\\s*\\.\\s*createSelectFork\\s*\\([\\s\\S]{0,500},\\s*${config.blockNumber}\\s*\\)`,
  ).test(code);
  const chainCheck = new RegExp(
    `\\brequire\\s*\\(\\s*block\\s*\\.\\s*chainid\\s*==\\s*${config.chainId}\\b`,
  ).test(code);
  // State-forging cheatcodes can make a configured address behave like a
  // local mock. Such harnesses may be useful diagnostically but cannot grant
  // automatic live-target proof.
  const mutatesForkState = /\bvm\s*\.\s*(?:etch|mockCall|mockCallRevert|store)\s*\(/.test(code);
  return forkAtBlock && chainCheck && !mutatesForkState;
}

export function findExecutedClaimInteraction(
  execution: ExecutionResult | undefined,
  finding: PoCFinding,
  config: PoCConfig,
): PoCExecutionProof | null {
  if (!execution?.passed) return null;
  const trace = execution.trace ?? execution.output;
  if (!trace.trim()) return null;
  const methods = claimMethods(finding);
  if (methods.size === 0) return null;
  const configuredAddresses = Object.values(config.addresses).map((address) => address.toLowerCase());
  for (const line of trace.split(/\r?\n/)) {
    const lower = line.toLowerCase();
    const targetAddress = configuredAddresses.find((address) => lower.includes(address));
    if (!targetAddress) continue;
    const method = [...methods].find((candidate) =>
      new RegExp(`(?:\\.|::)${escapeRegExp(candidate)}\\s*\\(`, 'i').test(line),
    );
    if (!method) continue;
    return {
      chainId: config.chainId,
      blockNumber: config.blockNumber,
      targetAddress,
      method,
      traceHash: createHash('sha256').update(trace).digest('hex'),
    };
  }
  return null;
}

interface SourceAssignment {
  name: string;
  expression: string;
  offset: number;
}

function sourceAssignments(body: string): SourceAssignment[] {
  const assignments: SourceAssignment[] = [];
  const pattern = /\b(?:u?int(?:8|16|32|64|128|256)?|address|bool|bytes\d*|[A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*([^;]+);/g;
  let match: RegExpExecArray | null;
  while ((match = pattern.exec(body))) {
    assignments.push({ name: match[1], expression: match[2], offset: match.index });
  }
  return assignments;
}

function expandedDependencies(seed: Set<string>, assignments: SourceAssignment[]): Set<string> {
  const dependencies = new Set(seed);
  let changed = true;
  while (changed) {
    changed = false;
    for (const assignment of assignments) {
      if (!dependencies.has(assignment.name)) continue;
      for (const dependency of identifiers(assignment.expression)) {
        if (!dependencies.has(dependency)) {
          dependencies.add(dependency);
          changed = true;
        }
      }
    }
  }
  return dependencies;
}

/**
 * Locate an asserted before/after observation around a claim-relevant call.
 * This is deliberately stricter than the structural integrity check: local
 * arithmetic and unrelated calls cannot grant executable proof.
 */
export function findClaimBoundPoCObservation(
  source: string,
  finding: PoCFinding,
): PoCObservationProof | null {
  const methods = claimMethods(finding);
  const claimText = [
    finding.type,
    finding.brokenAssumption,
    finding.exploit_path.sink_operation,
    ...finding.exploit_path.data_flow.map((step) => step.state_change),
  ].join(' ').toLowerCase();
  const allowsEconomicObservation = /balance|asset|token|fund|value|profit|loss|transfer|mint|burn|withdraw|deposit|share|collateral|debt|fee/.test(claimText);

  for (const body of testBodies(source)) {
    const assignments = sourceAssignments(body);
    const allCalls: Array<{ method: string; text: string; offset: number }> = [];
    const callPattern = /\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\([^;]*?\)/g;
    let call: RegExpExecArray | null;
    while ((call = callPattern.exec(body))) {
      const receiver = call[1].toLowerCase();
      const method = call[2].toLowerCase();
      if (['vm', 'console', 'console2', 'abi', 'this'].includes(receiver)) continue;
      allCalls.push({ method, text: call[0], offset: call.index });
    }
    const calls = allCalls.filter(({ method }) =>
      methods.has(method) || (/reentran/.test(claimText) && ['attack', 'trigger'].includes(method)),
    );

    const assertionPattern = /\b(assert(?:Eq|NotEq|Gt|Ge|Lt|Le|True|False|ApproxEqAbs|ApproxEqRel)?)\s*\(([^;\n]*)\)/g;
    let assertion: RegExpExecArray | null;
    while ((assertion = assertionPattern.exec(body))) {
      if (isObviouslyVacuousAssertion(assertion[1], assertion[2])) continue;
      const dependencies = expandedDependencies(identifiers(assertion[2]), assignments);
      for (const interaction of calls.filter((candidate) => candidate.offset < assertion!.index)) {
        const before = assignments.filter((item) => item.offset < interaction.offset && dependencies.has(item.name));
        const after = assignments.filter((item) => item.offset > interaction.offset && item.offset < assertion!.index && dependencies.has(item.name));
        for (const finalObservation of after) {
          const observationCall = finalObservation.expression.match(/\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(([^)]*)\)/);
          if (!observationCall) continue;
          const observationMethod = observationCall[2].toLowerCase();
          const matchingBefore = before.find((initial) => {
            const initialCall = initial.expression.match(/\b([A-Za-z_]\w*)\s*\.\s*([A-Za-z_]\w*)\s*\(([^)]*)\)/);
            return initialCall !== null &&
              initialCall[1].toLowerCase() === observationCall[1].toLowerCase() &&
              initialCall[2].toLowerCase() === observationMethod &&
              initialCall[3].replace(/\s+/g, '') === observationCall[3].replace(/\s+/g, '');
          });
          if (!matchingBefore) continue;
          if (allCalls.some((candidate) =>
            candidate.offset > interaction.offset && candidate.offset < finalObservation.offset
          )) continue;
          const assertionArgs = assertion[2].split(',').map((part) => part.replace(/\s+/g, ''));
          const beforeName = matchingBefore.name;
          const afterName = finalObservation.name;
          const assertionName = assertion[1];
          const provesStrictChange =
            /(?:NotEq|Gt|Lt|ApproxEqAbs|ApproxEqRel)$/.test(assertionName) ||
            (assertionName === 'assertEq' && assertionArgs.some((arg) =>
              arg.includes(beforeName) && arg !== beforeName && /[+\-*/]/.test(arg)
            )) ||
            (assertionName === 'assert' || assertionName === 'assertTrue') &&
              new RegExp(`(?:${escapeRegExp(afterName)}\\s*(?:!=|>|<)\\s*${escapeRegExp(beforeName)}|${escapeRegExp(beforeName)}\\s*(?:!=|>|<)\\s*${escapeRegExp(afterName)})`).test(assertion[2]);
          if (!provesStrictChange) continue;
          const claimBoundObserver = methods.has(observationMethod) ||
            (OBSERVATION_HELPERS.has(observationMethod) && allowsEconomicObservation) ||
            (observationMethod === 'reentrycount' && /reentran/.test(claimText)) ||
            claimText.includes(observationMethod);
          if (!claimBoundObserver) continue;
          return {
            findingId: finding.id,
            sourceHash: createHash('sha256').update(source).digest('hex'),
            targetInteraction: interaction.text,
            observation: finalObservation.expression,
            assertion: assertion[0],
          };
        }
      }
    }
  }
  return null;
}

function maskSolidityCommentsAndStrings(source: string): string {
  let out = '';
  let mode: 'code' | 'line-comment' | 'block-comment' | 'string' = 'code';
  let quote = '';
  let escaped = false;
  for (let index = 0; index < source.length; index++) {
    const ch = source[index];
    const next = source[index + 1];
    if (mode === 'line-comment') {
      if (ch === '\n') { mode = 'code'; out += ch; } else out += ' ';
      continue;
    }
    if (mode === 'block-comment') {
      if (ch === '*' && next === '/') { out += '  '; index++; mode = 'code'; }
      else out += ch === '\n' ? '\n' : ' ';
      continue;
    }
    if (mode === 'string') {
      out += ch === '\n' ? '\n' : ' ';
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) mode = 'code';
      continue;
    }
    if (ch === '/' && next === '/') { out += '  '; index++; mode = 'line-comment'; continue; }
    if (ch === '/' && next === '*') { out += '  '; index++; mode = 'block-comment'; continue; }
    if (ch === '"' || ch === "'") { out += ' '; mode = 'string'; quote = ch; continue; }
    out += ch;
  }
  return out;
}

// ─── LLM Interaction ────────────────────────────────────────────────────────

/**
 * Call the LLM to generate or fix exploit code.
 * Returns the raw text response (expected to be Solidity source).
 */
async function callLLM(
  client: AnthropicLike,
  systemPrompt: string,
  userPrompt: string,
): Promise<string> {
  const response = await withRetry(
    () => client.messages.create({
      model: POC_MODEL,
      max_tokens: 8192,
      system: systemPrompt,
      messages: [{ role: 'user', content: userPrompt }],
    }),
    'POC-GEN'
  );

  // Extract text from response
  const textBlock = response.content.find(b => b.type === 'text');
  let source = textBlock?.text || '';

  // Strip markdown code fences if LLM wraps in ```solidity ... ```
  source = source.replace(/^```(?:solidity)?\s*\n?/m, '').replace(/\n?```\s*$/m, '');

  return source.trim();
}

// ─── Compilation ────────────────────────────────────────────────────────────

function isStackTooDeepCompileFailure(text: string): boolean {
  return /\bstack too deep\b/i.test(text) && /\bvia-ir\b|\bviaIR\b/i.test(text);
}

// ─── Generated-source secret guard (roadmap §3.2) ───────────────────────────

// URL-shaped strings in generated source are treated as potential credential
// leaks: the source is embedded verbatim in LLM prompts, written to disk,
// carried on PoCResult, and serialized into the JSON report.
const GENERATED_SOURCE_URL_PATTERN = /\b(?:https?|wss?):\/\/[^\s"']+/i;

/**
 * Assertion run before ANY generated source is persisted or executed: the raw
 * RPC URL (or any URL-shaped string) must never appear in the file. Returns a
 * failure reason, or null when the source is safe to write.
 */
export function generatedSourceSafetyError(source: string, rpcUrl: SecretValue): string | null {
  if (source.includes(rpcUrl.expose())) {
    return 'Generated PoC source contains the raw RPC URL; refusing to persist it (fork endpoint must come from the env-alias channel)';
  }
  const urlLike = GENERATED_SOURCE_URL_PATTERN.exec(source);
  if (urlLike) {
    return `Generated PoC source contains a URL-shaped string (${urlLike[0].slice(0, 32)}…); refusing to persist a potential credential leak`;
  }
  return null;
}

/** Build forge arguments without passing configurable values through a shell. */
export function forgeBuildArgs(workDir: string, viaIr = false): string[] {
  return ['build', ...(viaIr ? ['--via-ir'] : []), '--root', workDir];
}

/**
 * Build forge test arguments without passing paths or RPC URLs through a shell.
 *
 * The raw RPC URL deliberately does NOT appear here: argv is visible to
 * same-UID processes via `ps`. The fork endpoint reaches forge exclusively
 * through the environment (RPC_URL + the `mainnet` alias in the generated
 * foundry.toml; generated tests call `vm.createSelectFork("mainnet", …)`).
 *
 * Roadmap §6.1 reconciliation: §6.1 (PR 6) designates `--fork-url <secret>`
 * as the canonical mechanism. Its intent is "CLI-selected fork, not an URL
 * baked into generated code" — the env-alias channel satisfies that intent
 * (forge resolves ${RPC_URL} itself) without exposing the credential in argv.
 * PR 6 will rebuild fork-arg handling; until then this is the sanctioned form.
 */
export function forgeTestArgs(workDir: string, testFile: string, blockNumber: number): string[] {
  // -vvvv is required even for passing tests: promotion consumes the call
  // trace to prove that the configured deployed target actually executed.
  return ['test', '--root', workDir, '--match-path', testFile, '-vvvv', '--fork-block-number', String(blockNumber)];
}

/**
 * Attempt to compile a Solidity test file using forge build.
 * Returns structured errors if compilation fails.
 *
 * Roadmap §3.3: forge is resolved to an absolute path and run through
 * runTargetProcess (argument array, hard deadline, bounded output tails,
 * process-group kill). Compiler diagnostics echo source lines, so every
 * capture is redacted against `secrets` before it can flow into LLM feedback
 * prompts, PoCResult.compilerRounds, or reports (roadmap §3.2).
 */
export async function compileTest(
  workDir: string,
  _testFile: string,
  timeout: number,
  forgePath: string,
  env: NodeJS.ProcessEnv,
  secrets: SecretValue[] = [],
): Promise<{ success: boolean; errors: string[] }> {
  const first = await runTargetProcess({
    command: forgePath,
    args: forgeBuildArgs(workDir),
    cwd: workDir,
    env,
    timeoutMs: timeout,
    secrets,
  });
  if (first.status === 'ok') return { success: true, errors: [] };

  const output = `${first.stderr}\n${first.stdout}`;

  if (first.status === 'failed' && isStackTooDeepCompileFailure(output)) {
    const retry = await runTargetProcess({
      command: forgePath,
      args: forgeBuildArgs(workDir, true),
      cwd: workDir,
      env,
      timeoutMs: timeout,
      secrets,
    });
    if (retry.status === 'ok') return { success: true, errors: [] };
    const retryOutput = `${retry.stderr}\n${retry.stdout}`;
    const retryErrorLines = retryOutput
      .split('\n')
      .filter(l => /error|Error|-->/.test(l))
      .slice(0, 20);

    return {
      success: false,
      errors: retryErrorLines.length > 0
        ? ['Retried with --via-ir after stack-too-deep failure:', ...retryErrorLines]
        : ['Compilation failed after retrying with --via-ir'],
    };
  }

  if (first.status !== 'failed') {
    // Deadline/spawn failures have no compiler diagnostics to parse.
    return {
      success: false,
      errors: [first.error ?? `forge build ${first.status === 'timeout' ? `exceeded ${timeout / 1000}s timeout` : `failed to run (${first.status})`}`],
    };
  }

  // Parse forge compilation errors into structured messages
  const errorLines = output
    .split('\n')
    .filter(l => /error|Error|-->/.test(l))
    .slice(0, 20); // Cap at 20 error lines to avoid token waste

  return {
    success: false,
    errors: errorLines.length > 0 ? errorLines : ['Compilation failed (no structured errors captured)'],
  };
}

// ─── Execution ──────────────────────────────────────────────────────────────

/**
 * Run the compiled test using forge test.
 * Captures pass/fail, revert reason, gas usage, and balance deltas from log output.
 *
 * The fork RPC URL is the one sanctioned secret channel (roadmap §3.2): it
 * reaches ONLY this subprocess's environment (`RPC_URL`, resolved by forge
 * via the foundry.toml `mainnet` alias) — never argv, never generated source
 * — and every captured diagnostic is redacted before it can flow into
 * results or reports.
 */
export async function executeTest(
  workDir: string,
  _testFile: string,
  rpcUrl: SecretValue,
  blockNumber: number,
  timeout: number,
  forgePath: string,
  env: NodeJS.ProcessEnv,
): Promise<ExecutionResult> {
  const result = await runTargetProcess({
    command: forgePath,
    args: forgeTestArgs(workDir, _testFile, blockNumber),
    cwd: workDir,
    env,
    timeoutMs: timeout,
    secrets: [rpcUrl],
  });

  if (result.status === 'ok') {
    // Parse balance deltas from log output (emit log_named_int)
    const balanceDeltas = parseBalanceDeltas(result.stdout);

    return {
      passed: true,
      output: result.stdout.slice(0, 5000),
      balanceDeltas,
    };
  }

  const fullOutput = [result.stdout, result.stderr, result.error].filter(Boolean).join('\n');

  // Extract revert reason
  const revertMatch = fullOutput.match(/revert(?:ed)?(?:\s+with)?\s*[:\s]*(.*)/i);
  const revertReason = revertMatch ? revertMatch[1].trim() : 'Unknown revert';

  // Extract gas used
  const gasMatch = fullOutput.match(/gas:\s*(\d+)/);
  const gasUsed = gasMatch ? parseInt(gasMatch[1], 10) : undefined;

  return {
    passed: false,
    output: fullOutput.slice(0, 5000),
    revertReason,
    gasUsed,
    balanceDeltas: parseBalanceDeltas(fullOutput),
    trace: fullOutput.slice(0, 8000),
  };
}

/**
 * Parse token balance delta logs from forge test output.
 * Looks for log_named_int emissions matching our template pattern.
 */
function parseBalanceDeltas(output: string): ExecutionResult['balanceDeltas'] {
  const deltas: ExecutionResult['balanceDeltas'] = [];
  const deltaRegex = /(\w+)\s+delta:\s*(-?\d+)/g;
  let match: RegExpExecArray | null;

  while ((match = deltaRegex.exec(output)) !== null) {
    deltas.push({
      token: match[1],
      symbol: match[1],
      before: 'N/A', // forge logs only emit the delta
      after: 'N/A',
      delta: match[2],
    });
  }

  return deltas;
}

// ─── Main Pipeline ──────────────────────────────────────────────────────────

/**
 * Generate a PoC for a single validated finding.
 *
 * Full pipeline:
 *   1. Select and populate template
 *   2. LLM generates exploit logic
 *   3. Sanitizer pre-pass (A1 model)
 *   4. Compiler feedback loop (up to maxIterations rounds)
 *   5. Execute and verify
 *   6. If execution fails, one Quimera-style trace feedback round
 */
export async function generatePoC(
  finding: PoCFinding,
  config: PoCConfig,
  client: AnthropicLike,
  executionContext?: TargetExecutionContext,
): Promise<PoCResult> {
  const maxIter = config.maxIterations ?? 3;
  const forgeTimeout = config.forgeTimeout ?? 120_000;
  const compilerRounds: CompilerFeedback[] = [];

  const configError = validatePoCConfig(config);
  if (configError) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: configError,
      failureCategory: 'harness',
    };
  }

  // Roadmap §3.3: forge is resolved to an absolute path once per PoC and all
  // invocations go through the hardened runner. Roadmap §3.1/§3.2: with an
  // audit execution context, forge runs with the per-audit home and the RPC
  // URL reaches only the fork subprocess env; without one, fall back to the
  // allowlisted environment.
  const forgePath = resolveExecutable('forge');
  if (!forgePath) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'Foundry (forge) not found on PATH',
      failureCategory: 'foundry-missing',
    };
  }
  const forkRpcUrl = new SecretValue(config.rpcUrl);
  const forgeEnv = executionContext?.envFor('foundry') ?? sanitizedTargetEnv();
  const forkEnv = executionContext
    ? executionContext.envFor('foundry', { rpcUrl: forkRpcUrl })
    : sanitizedTargetEnv({ RPC_URL: config.rpcUrl });

  // Roadmap §3.2: every diagnostic string that can flow into LLM prompts,
  // PoCResult, or the JSON report passes through the context redactor (all
  // secrets registered with the audit context), on top of the per-process
  // redaction runTargetProcess applies at capture time.
  const redact = (text: string): string => (executionContext ? executionContext.redact(text) : text);
  const redactExecution = (result: ExecutionResult): ExecutionResult => ({
    ...result,
    output: redact(result.output),
    revertReason: result.revertReason === undefined ? undefined : redact(result.revertReason),
    trace: result.trace === undefined ? undefined : redact(result.trace),
  });

  log(`[PoC] Generating for finding ${finding.id} (${finding.type})`);

  // ─── Step 1: Select template and populate ──────────────────
  const templateFn = selectTemplate(finding.type);
  const templateParams = buildTemplateParams(finding, config);
  const populatedTemplate = templateFn(templateParams);

  // ─── Step 2: LLM generates exploit logic ───────────────────
  log(`[PoC] Requesting exploit logic from LLM...`);
  let source: string;
  try {
    source = await callLLM(
      client,
      buildPoCSystemPrompt(),
      buildPoCUserPrompt(populatedTemplate, finding),
    );
  } catch (err: unknown) {
    const message = err instanceof Error ? err.message : String(err);
    // Roadmap §2.4: a provider refusal is NOT a reasoning failure — the
    // finding's PoC status stays inconclusive with a provider-refusal marker.
    const refusal =
      extractProviderFailure(err)?.kind === 'policy_refusal' ||
      isPolicyRefusalReason(err);
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: refusal
        ? `PoC generation refused by model provider policy: ${message}`
        : `LLM generation failed: ${message}`,
      failureCategory: refusal ? 'provider-refusal' : 'reasoning',
    };
  }

  if (!source || source.length < 50) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'LLM returned empty or minimal response',
      failureCategory: 'reasoning',
    };
  }

  // ─── Step 3: Sanitizer pre-pass ────────────────────────────
  const { sanitized, fixes } = sanitizeSoliditySource(source);
  if (fixes.length > 0) {
    log(`[PoC] Sanitizer applied ${fixes.length} fix(es): ${fixes.join(', ')}`);
  }
  source = sanitized;

  if (!hasExecutablePoCProofStructure(source)) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'Generated PoC lacks a non-vacuous assertion or target interaction; refusing vacuous executable proof',
      failureCategory: 'reasoning',
    };
  }

  // ─── Step 4: Ensure Foundry project ────────────────────────
  const projectError = await ensureFoundryProject(config.workDir, forgePath, forgeEnv);
  if (projectError) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: projectError,
      failureCategory: 'harness',
    };
  }
  const findingSlug = finding.id.replace(/[^a-zA-Z0-9]/g, '_').slice(0, 80) || 'finding';
  const findingDigest = createHash('sha256').update(finding.id).digest('hex').slice(0, 10);
  const testFileName = `Exploit_${findingSlug}_${findingDigest}.t.sol`;
  const testPath = join('test', testFileName);
  const testFullPath = join(config.workDir, testPath);

  // ─── Step 5: Compiler feedback loop ────────────────────────
  for (let round = 1; round <= maxIter; round++) {
    // §3.2 assertion: never persist source carrying the raw RPC URL or any
    // URL-shaped string — the file is embedded in prompts and reports.
    const unsafeSource = generatedSourceSafetyError(source, forkRpcUrl);
    if (unsafeSource) {
      return {
        findingId: finding.id,
        success: false,
        compilerRounds,
        failureReason: unsafeSource,
        failureCategory: 'harness',
      };
    }
    writeFileSync(testFullPath, source, 'utf-8');
    log(`[PoC] Compiler round ${round}/${maxIter}...`);

    const compilation = await compileTest(config.workDir, testPath, forgeTimeout, forgePath, forgeEnv, [forkRpcUrl]);
    compilation.errors = compilation.errors.map(redact);
    compilerRounds.push({
      round,
      success: compilation.success,
      errors: compilation.errors,
      correctedSource: source,
    });

    if (compilation.success) {
      log(`[PoC] Compilation succeeded on round ${round}`);
      break;
    }

    if (round === maxIter) {
      log(`[PoC] Compilation failed after ${maxIter} rounds`);
      return {
        findingId: finding.id,
        success: false,
        testSource: source,
        testPath: testFullPath,
        compilerRounds,
        failureReason: `Compilation failed after ${maxIter} rounds: ${compilation.errors.slice(0, 3).join('; ')}`,
        failureCategory: 'syntactic',
      };
    }

    // Feed errors to LLM for correction
    log(`[PoC] Feeding ${compilation.errors.length} errors to LLM for correction...`);
    try {
      source = await callLLM(
        client,
        buildPoCSystemPrompt(),
        buildCompilerFeedbackPrompt(source, compilation.errors),
      );
      const reSanitized = sanitizeSoliditySource(source);
      source = reSanitized.sanitized;
      if (!hasExecutablePoCProofStructure(source)) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          failureReason: 'Compiler repair removed the assertion or target interaction required for executable proof',
          failureCategory: 'reasoning',
        };
      }
    } catch (correctionErr: unknown) {
      // Same §2.4 accounting for the compiler-feedback LLM round: refusal is
      // inconclusive/provider-refusal, not a syntactic failure of the PoC.
      const refusal =
        extractProviderFailure(correctionErr)?.kind === 'policy_refusal' ||
        isPolicyRefusalReason(correctionErr);
      return {
        findingId: finding.id,
        success: false,
        testSource: source,
        testPath: testFullPath,
        compilerRounds,
        failureReason: refusal
          ? 'PoC compiler-feedback round refused by model provider policy'
          : 'LLM correction failed during compiler feedback loop',
        failureCategory: refusal ? 'provider-refusal' : 'syntactic',
      };
    }
  }

  // ─── Step 6: Execute test ──────────────────────────────────
  log(`[PoC] Executing test...`);
  let execution = redactExecution(
    await executeTest(config.workDir, testPath, forkRpcUrl, config.blockNumber, forgeTimeout, forgePath, forkEnv),
  );

  let observationProof = findClaimBoundPoCObservation(source, finding);
  if (execution.passed && observationProof) {
    log(`[PoC] SUCCESS — test passed for finding ${finding.id}`);
    return {
      findingId: finding.id,
      success: true,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution,
      observationProof,
    };
  }
  if (execution.passed) {
    return {
      findingId: finding.id,
      success: false,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution,
      failureReason: 'Passing PoC lacks an asserted before/after observation bound to the claimed target interaction',
      failureCategory: 'reasoning',
    };
  }

  // ─── Step 7: Quimera-style trace feedback (one round) ─────
  if (execution.trace && execution.revertReason) {
    log(`[PoC] Execution failed (${execution.revertReason}), attempting trace feedback...`);
    try {
      source = await callLLM(
        client,
        buildPoCSystemPrompt(),
        buildTraceFeedbackPrompt(source, execution.revertReason, execution.trace),
      );
      const reSanitized = sanitizeSoliditySource(source);
      source = reSanitized.sanitized;

      if (!hasExecutablePoCProofStructure(source)) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          execution,
          failureReason: 'Trace repair removed the assertion or target interaction required for executable proof',
          failureCategory: 'reasoning',
        };
      }

      // Same §3.2 assertion before persisting the repaired source.
      const unsafeRepaired = generatedSourceSafetyError(source, forkRpcUrl);
      if (unsafeRepaired) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          execution,
          failureReason: unsafeRepaired,
          failureCategory: 'harness',
        };
      }

      writeFileSync(testFullPath, source, 'utf-8');

      // Recompile
      const recompile = await compileTest(config.workDir, testPath, forgeTimeout, forgePath, forgeEnv, [forkRpcUrl]);
      recompile.errors = recompile.errors.map(redact);
      if (recompile.success) {
        execution = redactExecution(
          await executeTest(config.workDir, testPath, forkRpcUrl, config.blockNumber, forgeTimeout, forgePath, forkEnv),
        );
        observationProof = findClaimBoundPoCObservation(source, finding);
        if (execution.passed && observationProof) {
          log(`[PoC] SUCCESS after trace feedback — test passed for finding ${finding.id}`);
          return {
            findingId: finding.id,
            success: true,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution,
            observationProof,
          };
        }
        if (execution.passed) {
          return {
            findingId: finding.id,
            success: false,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution,
            failureReason: 'Passing repaired PoC lacks an asserted before/after observation bound to the claimed target interaction',
            failureCategory: 'reasoning',
          };
        }
      }
    } catch {
      // Trace feedback failed — fall through to failure
    }
  }

  // ─── Failure ───────────────────────────────────────────────
  const category: PoCResult['failureCategory'] =
    execution.revertReason?.includes('assert') ? 'invariant' :
    execution.revertReason?.includes('revert') ? 'invariant' :
    'reasoning';

  log(`[PoC] FAILED for finding ${finding.id}: ${execution.revertReason || 'unknown'}`);

  return {
    findingId: finding.id,
    success: false,
    testSource: source,
    testPath: testFullPath,
    compilerRounds,
    execution,
    failureReason: `Execution failed: ${execution.revertReason || 'unknown error'}`,
    failureCategory: category,
  };
}

// ─── Batch Entry Point ──────────────────────────────────────────────────────

/**
 * Generate PoCs for all confirmed findings with complete exploit paths.
 * Runs sequentially — Foundry fork execution is single-threaded.
 * Skips findings without sink_reached=true.
 */
export async function generateAllPoCs(
  findings: PoCFinding[],
  config: PoCConfig,
  client: AnthropicLike,
  executionContext?: TargetExecutionContext,
): Promise<PoCResult[]> {
  if (findings.length === 0) return [];

  const configError = validatePoCConfig(config);
  if (configError) {
    return findings.map((finding) => ({
      findingId: finding.id,
      success: false,
      compilerRounds: [],
      failureReason: configError,
      failureCategory: 'harness' as const,
    }));
  }

  // Pre-flight: detect Foundry
  const forgeVersion = await detectFoundry();
  if (!forgeVersion) {
    log('[PoC] ERROR: Foundry (forge) not found. Install via: curl -L https://foundry.paradigm.xyz | bash && foundryup');
    return findings.map(f => ({
      findingId: f.id,
      success: false,
      compilerRounds: [],
      failureReason: 'Foundry (forge) not installed. Install: curl -L https://foundry.paradigm.xyz | bash && foundryup',
      failureCategory: 'foundry-missing' as const,
    }));
  }
  log(`[PoC] Foundry detected: ${forgeVersion}`);

  // Filter to findings with complete exploit paths
  const eligible = findings.filter(f =>
    f.exploit_path && f.exploit_path.sink_reached === true
  );
  log(`[PoC] ${eligible.length}/${findings.length} findings have complete exploit paths`);

  const results: PoCResult[] = [];

  for (const finding of eligible) {
    const result = await generatePoC(finding, config, client, executionContext);
    results.push(result);
  }

  // Add skip results for ineligible findings
  for (const finding of findings) {
    if (!eligible.includes(finding)) {
      results.push({
        findingId: finding.id,
        success: false,
        compilerRounds: [],
        failureReason: 'Skipped: exploit path incomplete (sink_reached !== true)',
        failureCategory: 'reasoning',
      });
    }
  }

  return results;
}
