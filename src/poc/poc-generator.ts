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
import { sanitizeSolidityEditableSection } from './sanitizer.js';
import {
  extractEditableSections,
  harnessIdentityHash,
  hasUniqueWrapperCompletion,
  injectEditableSections,
  observationSpecsForFinding,
  parseRuntimeObservations,
  validateObservationSpecs,
  type ObservationSpec,
  type ParsedRuntimeObservation,
} from './observation-harness.js';
import {
  createHttpJsonRpcClient,
  performForkPreflight,
  type ForkIdentity,
  type ForkJsonRpcClient,
} from './fork-identity.js';
import { functionSelector } from '../utils/keccak.js';
import { sanitizedTargetEnvFor } from '../utils/child-env.js';
import { existingFoundryConfigError, foundryInvocationConfigError } from '../utils/foundry-config-guard.js';
import { resolveExecutable, runTargetProcess, type TargetProcessStatus } from '../utils/subprocess.js';
import { SecretValue } from '../utils/secrets.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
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
  /**
   * Roadmap §6.2 preflight seam. Defaults to an HTTP JSON-RPC client over
   * rpcUrl; tests inject fakes — no live RPC in tests.
   */
  rpcClient?: ForkJsonRpcClient;
  /**
   * Optional expected deployed-code hashes (keccak256 of bytecode), keyed by
   * lowercase address. A mismatch makes the preflight inconclusive (§6.2
   * 'unexpected codeHash').
   */
  expectedCodeHashes?: Record<string, string>;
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
  /** Typed subprocess termination, retained so timeouts never become invariant failures. */
  processStatus?: TargetProcessStatus;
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
  /**
   * Full captured forge output (secret-redacted at capture time, NOT
   * truncated). Roadmap §6.3: the trace is parsed and hashed BEFORE the
   * truncated copy flows into results/reports. Internal to the generator —
   * stripped from PoCResult after proof extraction.
   */
  trace?: string;
  /** sha256 over the full captured forge output (pre-truncation). */
  traceHash?: string;
  /** True when the capture bound dropped trace bytes — an incomplete trace can never ground a proof. */
  traceTruncated?: boolean;
  /** Test names recovered from anchored Foundry `[PASS] name()` result lines. */
  executedTestNames?: string[];
}

export type PoCTriageReason =
  | 'human-review-required'
  | 'abi-signature-unresolved'
  | 'state-forging'
  | 'reentrancy-signal-only'
  | 'harness-integrity';

export type PoCArtifactQuality =
  | 'diagnostic'
  | 'source'
  | 'compiled'
  | 'executed'
  | 'fork-observed';

export type PoCHarnessIntegrityFlag =
  | 'reserved-observation-marker'
  | 'terminating-assembly'
  | 'selfdestruct';

export interface PoCTriageDisposition {
  reasons: PoCTriageReason[];
  summary: string;
  /** Every generated PoC is an operator-review artifact, never a verdict. */
  reviewRequired?: true;
  /** Furthest lifecycle stage reached, retained for prioritizing review. */
  quality?: PoCArtifactQuality;
  /** Integrity signals detected in model-owned editable sections. */
  integrityFlags?: PoCHarnessIntegrityFlag[];
  /** Hashes bind the review record to the retained source/harness. */
  sourceHash?: string;
  harnessHash?: string;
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
   *  inconclusive, NEVER a reasoning failure of the exploit hypothesis.
   *  'fork-preflight' (roadmap §6.2): the configured fork failed chain/block/
   *  code identity verification — inconclusive, never a proof. */
  failureCategory?: 'syntactic' | 'harness' | 'invariant' | 'reasoning' | 'timeout' | 'foundry-missing' | 'provider-refusal' | 'provider-error' | 'fork-preflight';
  /** Executed assertion bound to the finding's claimed call and observed state. */
  observationProof?: PoCObservationProof;
  /** Fork trace evidence that the configured deployed target executed the claimed method. */
  executionProof?: PoCExecutionProof;
  /** §6.2 fork identity established by preflight (present whenever preflight passed). */
  forkIdentity?: ForkIdentity;
  /**
   * §6.5 negative evidence: present ONLY when the failed execution reached
   * the claimed entry point on the preflight-verified fork and captured an
   * identified blocker. A merely-failing test carries none and stays
   * inconclusive. Binding is assigned by the evidence ledger.
   */
  counterexample?: PoCCounterexampleEvidence;
  /** Retained diagnostic artifact that is never eligible to change a verdict. */
  triageOnly?: PoCTriageDisposition;
}

export interface PoCObservationProof {
  findingId: string;
  sourceHash: string;
  targetInteraction: string;
  observation: string;
  assertion: string;
}

/** Runtime observation recovered from the harness's structured argusobs_* events. */
export type RuntimeObservation = ParsedRuntimeObservation;

/** §6.5 counterexample substance, minus the ledger-assigned ClaimBinding. */
export interface PoCCounterexampleEvidence {
  kind: 'necessary-premise-blocked' | 'bounded-domain-exhausted';
  fork?: ForkIdentity;
  reachedEntryPoint: boolean;
  blocker: {
    targetAddress?: string;
    selector?: string;
    revertSelector?: string;
    sourceLocation?: string;
    guardId?: string;
  };
  invalidatedPremise: string;
  coverage: {
    mode: 'necessary-premise' | 'exhaustive';
    alternativesChecked: string[];
    residualPaths: string[];
  };
}

/**
 * Roadmap §6.3 execution proof: binds the fork identity (§6.2 preflight),
 * the claim/harness hashes, the executed test, the traced target calls, the
 * runtime observations, and the full-trace hash. Populated by the generator
 * on success; REQUIRED by the ledger before a fork/executable-level verdict
 * can stand.
 */
export interface PoCExecutionProof {
  fork: ForkIdentity;
  findingId: string;
  /** Generation-time claim digest (canonical ledger binding lives on the record). */
  claimHash: string;
  /** sha256 of the exact test source executed. */
  sourceHash: string;
  /** sha256 of the immutable harness wrapper (editable sections blanked). */
  harnessHash: string;
  executedTest: string;
  executedTestCount: number;
  targetCalls: Array<{
    address: string;
    selector: string;
    method?: string;
    traceOffset: number;
    /** Structural call-tree depth recovered from the Foundry trace. */
    traceDepth?: number;
  }>;
  observations: RuntimeObservation[];
  traceHash: string;
}

// ─── Model ──────────────────────────────────────────────────────────────────

// The production PoC adapter ignores the model field and resolves the model
// via resolveModelForRole (see src/phases/post-hunt.ts). This sentinel keeps
// the Anthropic-SDK-shaped AnthropicLike contract satisfied without naming a
// concrete provider model that nothing actually uses.
const POC_MODEL_SENTINEL = 'adapter-selected';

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

/**
 * Render only signatures whose parameters are unambiguous Solidity value
 * types. Dynamic/reference types need data locations and tuple reconstruction
 * from a verified ABI, so they remain address-typed instead of risking a
 * fabricated interface.
 */
export function canonicalPoCFunctionSignature(value: string): string | null {
  const callable = value.match(/\b([A-Za-z_]\w*)\s*\(([^)]*)\)/);
  // A bare method name does not establish arity. Never fabricate name().
  if (!callable) return null;
  const args = callable[2].trim();
  if (!args) return `${callable[1]}()`;
  const params: string[] = [];
  for (const raw of args.split(',')) {
    const parameter = raw.trim().replace(/\b(?:memory|calldata|storage|indexed)\b/g, ' ').replace(/\s+/g, ' ').trim();
    const match = parameter.match(/^(address(?:\s+payable)?|bool|u?int(?:8|16|32|64|128|256)?|bytes(?:[1-9]|[12]\d|3[0-2]))(?:\s+[A-Za-z_]\w*)?$/);
    if (!match) return null;
    let type = match[1].replace(/\s+payable$/, '');
    if (type === 'uint') type = 'uint256';
    if (type === 'int') type = 'int256';
    params.push(type);
  }
  return `${callable[1]}(${params.join(',')})`;
}

function interfaceNameFor(identifier: string): string {
  return `I${identifier[0]?.toUpperCase() ?? 'Target'}${identifier.slice(1)}`;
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
    env: sanitizedTargetEnvFor('foundry'),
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
    const invocationConfigError = foundryInvocationConfigError(workDir, [
      'install', 'foundry-rs/forge-std', '--no-git', '--no-commit',
    ]);
    if (invocationConfigError) return invocationConfigError;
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
  const signatures = [...new Set([
    finding.exploit_path.entry_point,
    ...finding.exploit_path.data_flow.map((step) => step.function_signature),
  ].map(canonicalPoCFunctionSignature).filter((signature): signature is string => signature !== null))];
  const addressEntries = Object.entries(config.addresses);
  const primaryContractIndex = Math.max(0, addressEntries.findIndex(([name]) =>
    !/token|erc20|usdc|usdt|dai|weth|wbtc/i.test(name),
  ));
  // Extract contract references from addresses config
  const contracts: ContractRef[] = addressEntries.map(([name, address], index) => {
    const identifier = uniqueSolidityIdentifier(name, usedContractNames, 'target');
    return {
      name: identifier,
      address,
      ...(signatures.length > 0 && index === primaryContractIndex
        ? { interfaceName: interfaceNameFor(identifier), functionSignatures: signatures }
        : {}),
    };
  });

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
- Return the COMPLETE Solidity file, preserving every "// ==== ARGUS EDITABLE SECTION <n> BEGIN/END ====" marker pair exactly.
- Edit ONLY inside ARGUS EDITABLE SECTION markers — fork setup, observation capture, assertions, and structured events outside the markers are immutable Argus harness code. Anything you change outside them is discarded.
- Do NOT write assertions or pre/post balance tracking — the harness observes claim-relevant state and asserts it. Your job is the target-specific setup + action sequence that makes those observations move.
- Your action sequence MUST call the claimed entry point on the configured target; unrelated local calls cannot prove the finding.
- Do NOT add new imports (the template has everything needed).
- NEVER call vm.createFork/vm.selectFork, and never call vm.createSelectFork with anything but the existing "mainnet" alias — the harness owns the single configured fork.
- NEVER use deal/vm.deal/hoax/startHoax/vm.etch/vm.store/vm.mockCall — forged state cannot prove a live-target finding.
- Write the MINIMAL code needed to demonstrate the exploit.
- Use concrete values, not placeholders. Compute actual amounts.
- If capital is needed, acquire it through real on-fork actions visible in the trace.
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
Preserve every ARGUS EDITABLE SECTION marker pair and change only the editable content — the immutable harness sections are regenerated around your edits, so edits outside the markers are discarded.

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

interface SolidityFunctionBody {
  name: string;
  body: string;
}

function solidityFunctionBodies(source: string): SolidityFunctionBody[] {
  const code = maskSolidityCommentsAndStrings(source);
  const signature = /\bfunction\s+([A-Za-z_]\w*)\s*\([^)]*\)[^{;]*\{/g;
  const bodies: SolidityFunctionBody[] = [];
  let match: RegExpExecArray | null;
  while ((match = signature.exec(code))) {
    const open = code.indexOf('{', match.index);
    let depth = 0;
    for (let index = open; index < code.length; index++) {
      if (code[index] === '{') depth++;
      else if (code[index] === '}') depth--;
      if (depth !== 0) continue;
      bodies.push({ name: match[1], body: code.slice(open + 1, index) });
      signature.lastIndex = index + 1;
      break;
    }
  }
  return bodies;
}

function testBodies(source: string): string[] {
  return solidityFunctionBodies(source)
    .filter(({ name }) => name.startsWith('test'))
    .map(({ body }) => body);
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
  const editable = extractEditableSections(source);
  const bodies = [
    ...testBodies(source),
    ...(editable ? [...editable.values()].map((section) => maskSolidityCommentsAndStrings(section)) : []),
  ];
  for (const body of bodies) {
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

/**
 * Verdict-grade PoCs may impersonate callers, but may not manufacture the
 * observed state transition. This covers both forge-std helpers (`deal`,
 * `hoax`) and direct VM state mutation.
 */
export function hasStateForgingPoCAction(source: string): boolean {
  const code = maskSolidityCommentsAndStrings(source);
  const codeWithStrings = maskSolidityCommentsAndStrings(source, false);
  const methods = '(?:deal|hoax|startHoax|etch|mockCall|mockCallRevert|store)';
  if (new RegExp(`\\b(?:deal|hoax|startHoax)\\s*\\(`).test(code)) return true;
  if (new RegExp(`\\bvm\\s*\\.\\s*${methods}\\s*\\(`).test(code)) return true;

  // Aliased Vm handles and explicit casts are semantically identical to
  // vm.store/vm.etch. Track conservative, local alias declarations.
  const vmAliases = new Set<string>(['vm']);
  for (const match of code.matchAll(/\bVm\s+([A-Za-z_]\w*)\s*=\s*(?:vm|Vm\s*\(\s*address\s*\(\s*vm\s*\)\s*\))\s*;/g)) {
    vmAliases.add(match[1]);
  }
  for (const alias of vmAliases) {
    if (new RegExp(`\\b${escapeRegExp(alias)}\\s*\\.\\s*${methods}\\s*\\(`).test(code)) return true;
  }
  if (new RegExp(`\\bVm\\s*\\(\\s*address\\s*\\(\\s*vm\\s*\\)\\s*\\)\\s*\\.\\s*${methods}\\s*\\(`).test(code)) {
    return true;
  }

  // Low-level calls to the canonical HEVM address can hide the same methods
  // behind abi.encodeWithSignature/Selector. Keep string contents visible.
  const hevmReceiver = '(?:address\\s*\\(\\s*vm\\s*\\)|0x7109709ecfa91a80626ff3989d68f67f5b1dd12d)';
  const lowLevelVmCall = new RegExp(`${hevmReceiver}[\\s\\S]{0,400}?\\.\\s*(?:call|delegatecall)\\s*\\([\\s\\S]{0,400}?(?:encodeWithSignature\\s*\\(\\s*["']${methods}\\s*\\(|\\.selector)`, 'i');
  return lowLevelVmCall.test(codeWithStrings);
}

/**
 * Inspect only model-owned editable fragments for constructs that can bypass
 * or counterfeit the immutable observation wrapper. These artifacts are
 * retained for human triage, but Argus will not compile or execute them.
 */
export function editableHarnessIntegrityFlags(source: string): PoCHarnessIntegrityFlag[] {
  const sections = extractEditableSections(source);
  if (!sections) return [];
  const flags = new Set<PoCHarnessIntegrityFlag>();

  for (const section of sections.values()) {
    const code = maskSolidityCommentsAndStrings(section);
    const codeWithStrings = maskSolidityCommentsAndStrings(section, false);
    if (/\bargusobs_[A-Za-z0-9_]*\b|\bargus_wrapper_complete\b/i.test(codeWithStrings)) {
      flags.add('reserved-observation-marker');
    }
    if (/\bassembly\b\s*(?:\([^)]*\)\s*)?\{[\s\S]*?\b(?:return|stop|selfdestruct)\s*\(/i.test(code)) {
      flags.add('terminating-assembly');
    }
    if (/\bselfdestruct\s*\(/i.test(code)) flags.add('selfdestruct');
  }

  return [...flags];
}

/**
 * Claim-bound call identities: bare method names for trace matching plus the
 * canonical signatures needed to derive real 4-byte selectors.
 */
function claimMethods(finding: PoCFinding): Set<string> {
  return new Set(claimSignatures(finding).keys());
}

function claimSignatures(finding: PoCFinding): Map<string, string> {
  const signatures = new Map<string, string>();
  const addSignature = (value: string): void => {
    const canonical = canonicalPoCFunctionSignature(value);
    if (!canonical) return;
    const method = canonical.slice(0, canonical.indexOf('('));
    signatures.set(method.toLowerCase(), canonical);
  };
  addSignature(finding.exploit_path.entry_point);
  for (const step of finding.exploit_path.data_flow) addSignature(step.function_signature);
  return signatures;
}

/**
 * §6.3: extract the configured-target calls the executed trace proves
 * happened. A call counts when a trace line names a configured address AND a
 * claim-relevant method. The selector is keccak-derived from the canonical
 * signature in the finding's exploit path; calldata observed in the trace
 * AFTER the method text wins when present.
 */
export function findExecutedTargetCalls(
  trace: string,
  finding: PoCFinding,
  config: PoCConfig,
): PoCExecutionProof['targetCalls'] {
  if (!trace.trim()) return [];
  const signatures = claimSignatures(finding);
  if (signatures.size === 0) return [];
  const configuredAddresses = Object.values(config.addresses).map((address) => address.toLowerCase());
  const calls: PoCExecutionProof['targetCalls'] = [];
  const lines = trace.split(/\r?\n/);
  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    // Accept only a structural Foundry call-tree line: optional tree glyphs,
    // gas bracket, then address::method(. An address/method mentioned in a
    // console string or revert message is not an executed call.
    const structural = line.match(/^\s*(?:(?:\||│)\s*)*(?:(?:\|-|`-|├─|└─)\s*)?\[(\d+)\]\s+(0x[0-9a-fA-F]{40})(?:::|\.)([A-Za-z_]\w*)\s*\(/);
    if (!structural) continue;
    const targetAddress = structural[2].toLowerCase();
    if (!configuredAddresses.includes(targetAddress)) continue;
    const method = structural[3].toLowerCase();
    if (!signatures.has(method)) continue;
    const methodAt = line.indexOf(structural[3], structural.index ?? 0);
    // Decoded trace arguments may themselves be long hex values; they are
    // not raw calldata. Derive the selector only from the canonical typed ABI
    // signature rather than misreading an address/bytes argument as calldata.
    const selector = functionSelector(signatures.get(method)!);
    const callMarker = line.search(/\[\d+\]/);
    const tracePrefix = callMarker >= 0 ? line.slice(0, callMarker) : line.slice(0, methodAt);
    // Foundry uses both ASCII (`|   |-`) and Unicode (`│   └─`) trees.
    // Column groups are stable for both, including a last-child branch whose
    // prefix contains spaces but no vertical bar.
    const traceDepth = Math.floor(tracePrefix.replace(/\t/g, '    ').length / 4);
    calls.push({ address: targetAddress, selector, method, traceOffset: index, traceDepth });
  }
  return calls;
}

/** A reentrancy verdict needs a configured-target call nested below another. */
export function hasNestedReentrantTargetCall(proof: Pick<PoCExecutionProof, 'targetCalls'>): boolean {
  if (proof.targetCalls.length < 2) return false;
  return proof.targetCalls.some((outer, outerIndex) =>
    proof.targetCalls.some((inner, innerIndex) =>
      innerIndex > outerIndex &&
      inner.traceOffset > outer.traceOffset &&
      inner.address === outer.address &&
      inner.traceDepth !== undefined &&
      outer.traceDepth !== undefined &&
      inner.traceDepth > outer.traceDepth,
    ),
  );
}

/** Generation-time claim digest over the PoCFinding's claim content (§6.3). */
export function pocClaimHash(finding: PoCFinding): string {
  return createHash('sha256').update(JSON.stringify({
    id: finding.id,
    type: finding.type,
    file: finding.location.file,
    function: finding.location.function ?? null,
    entryPoint: finding.exploit_path.entry_point,
    sink: finding.exploit_path.sink_operation,
    dataFlow: finding.exploit_path.data_flow.map((step) => step.function_signature),
  })).digest('hex');
}

/**
 * §6.5: a failed execution is a counterexample ONLY when it invalidates a
 * necessary claim premise — the trace must show the claimed entry-point call
 * reached the configured (preflight-verified) target and reverted with an
 * identified blocker. Anything less (never reached the entry point,
 * unparseable revert, no fork identity) is inconclusive, never `refuted`.
 */
export function derivePoCCounterexample(
  execution: ExecutionResult,
  finding: PoCFinding,
  config: PoCConfig,
  fork: ForkIdentity | undefined,
): PoCCounterexampleEvidence | null {
  // A single model-generated execution cannot establish that one caller,
  // parameter choice, or observed revert exhausts an existential exploit
  // claim. In particular, a harness assertion may fail after the target call,
  // and for DoS findings the target revert is positive evidence. Qualified
  // counterexamples remain supported by the evidence ledger, but must come
  // from deterministic guard-dominance or bounded-domain analysis carrying
  // explicit coverage; forge execution failure alone is inconclusive.
  void execution;
  void config;
  void fork;
  void finding;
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
  const editable = extractEditableSections(source);
  const editableClaimCall = editable
    ? [...editable.values()].map((section) => maskSolidityCommentsAndStrings(section)).flatMap((section) => {
        const interactions: Array<{ method: string; text: string }> = [];
        const pattern = /(?:(\b[A-Za-z_]\w*)|(\)))\s*\.\s*([A-Za-z_]\w*)\s*\([^;]*?\)/g;
        let match: RegExpExecArray | null;
        while ((match = pattern.exec(section))) {
          const method = match[3].toLowerCase();
          if (methods.has(method)) interactions.push({ method, text: match[0] });
        }
        return interactions;
      })[0]
    : undefined;

  for (const body of testBodies(source)) {
    const assignments = sourceAssignments(body);
    const allCalls: Array<{ method: string; text: string; offset: number }> = [];
    // Receivers may be plain identifiers (vault.withdraw) or cast/parenthesized
    // expressions (IVault(vault).withdraw, IERC20(0x…).balanceOf).
    const callPattern = /(?:(\b[A-Za-z_]\w*)|(\)))\s*\.\s*([A-Za-z_]\w*)\s*\([^;]*?\)/g;
    let call: RegExpExecArray | null;
    while ((call = callPattern.exec(body))) {
      const receiver = (call[1] ?? call[2] ?? '').toLowerCase();
      const method = call[3].toLowerCase();
      if (['vm', 'console', 'console2', 'abi', 'this'].includes(receiver)) continue;
      allCalls.push({ method, text: call[0], offset: call.index });
    }
    // Generic templates execute model code through this internal helper so a
    // model `return` cannot bypass immutable assertions. For ordering, the
    // wrapper's helper invocation is the claim interaction point; the actual
    // configured-target expression remains sourced from the editable helper.
    if (editableClaimCall) {
      const helperOffset = body.search(/\b_argusExecuteAction\s*\(\s*\)\s*;/);
      if (helperOffset >= 0) {
        allCalls.push({ ...editableClaimCall, offset: helperOffset });
      }
    }
    const calls = allCalls.filter(({ method }) =>
      methods.has(method) || (/reentran/.test(claimText) && ['attack', 'trigger'].includes(method)),
    );

    // Observation reads are member CALLS (balanceOf(attacker)) or member
    // ACCESSES (address(this).balance) — both are legitimate §6.4 shapes.
    const observationRead = (expression: string) =>
      expression.match(/(?:(\b[A-Za-z_]\w*)|(\)))\s*\.\s*([A-Za-z_]\w*)\s*(\([^)]*\))?/);

    const assertionPattern = /\b(assert(?:Eq|NotEq|Gt|Ge|Lt|Le|True|False|ApproxEqAbs|ApproxEqRel)?)\s*\(([^;\n]*)\)/g;
    let assertion: RegExpExecArray | null;
    while ((assertion = assertionPattern.exec(body))) {
      if (isObviouslyVacuousAssertion(assertion[1], assertion[2])) continue;
      const dependencies = expandedDependencies(identifiers(assertion[2]), assignments);
      for (const interaction of calls.filter((candidate) => candidate.offset < assertion!.index)) {
        const before = assignments.filter((item) => item.offset < interaction.offset && dependencies.has(item.name));
        const after = assignments.filter((item) => item.offset > interaction.offset && item.offset < assertion!.index && dependencies.has(item.name));
        for (const finalObservation of after) {
          const observationCall = observationRead(finalObservation.expression);
          if (!observationCall) continue;
          const observationReceiver = (observationCall[1] ?? observationCall[2] ?? '').toLowerCase();
          const observationMethod = observationCall[3].toLowerCase();
          const observationArgs = (observationCall[4] ?? '').replace(/\s+/g, '');
          const matchingBefore = before.find((initial) => {
            const initialCall = observationRead(initial.expression);
            return initialCall !== null &&
              (initialCall[1] ?? initialCall[2] ?? '').toLowerCase() === observationReceiver &&
              initialCall[3].toLowerCase() === observationMethod &&
              (initialCall[4] ?? '').replace(/\s+/g, '') === observationArgs;
          });
          if (!matchingBefore) continue;
          if (allCalls.some((candidate) =>
            candidate.offset > interaction.offset && candidate.offset < finalObservation.offset
          )) continue;
          const assertionArgs = assertion[2].split(',').map((part) => part.replace(/\s+/g, ''));
          const beforeName = matchingBefore.name;
          const afterName = finalObservation.name;
          const assertionName = assertion[1];
          // §6.4: only STRICT-change forms count. Approximate equality
          // (assertApproxEqAbs/Rel) was removed from this list — it tolerates
          // drift and cannot evidence a strict state change — and a plain
          // assertEq(after, before) is a zero-delta equality form, rejected
          // here by construction (no arithmetic delta, no inequality).
          const provesStrictChange =
            /(?:NotEq|Gt|Lt)$/.test(assertionName) ||
            (assertionName === 'assertGe' && assertionArgs.some((arg) =>
              /[+\-*/]/.test(arg) && arg.includes(beforeName)
            )) ||
            (assertionName === 'assertEq' && assertionArgs.some((arg) =>
              arg.includes(beforeName) && arg !== beforeName && /[+\-*/]/.test(arg)
            )) ||
            (assertionName === 'assert' || assertionName === 'assertTrue') &&
              new RegExp(`(?:${escapeRegExp(afterName)}\\s*(?:!=|>|<)\\s*${escapeRegExp(beforeName)}|${escapeRegExp(beforeName)}\\s*(?:!=|>|<)\\s*${escapeRegExp(afterName)})`).test(assertion[2]);
          if (!provesStrictChange) continue;
          const claimBoundObserver = methods.has(observationMethod) ||
            (OBSERVATION_HELPERS.has(observationMethod) && allowsEconomicObservation) ||
            // §6.4 non-balance proof shapes: native balance, authorization
            // getters, replay nonces — bound by claim keywords, never blindly.
            (observationMethod === 'balance' && allowsEconomicObservation) ||
            (['owner', 'getowner', 'paused', 'hasrole', 'authorized', 'isauthorized', 'canwithdraw', 'whitelisted'].includes(observationMethod) &&
              /authorization|access.control|owner|pause|permission|whitelist/.test(claimText)) ||
            (observationMethod === 'nonces' && /replay|nonce/.test(claimText)) ||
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

function maskSolidityCommentsAndStrings(source: string, maskStrings = true): string {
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
      out += !maskStrings ? ch : ch === '\n' ? '\n' : ' ';
      if (escaped) escaped = false;
      else if (ch === '\\') escaped = true;
      else if (ch === quote) mode = 'code';
      continue;
    }
    if (ch === '/' && next === '/') { out += '  '; index++; mode = 'line-comment'; continue; }
    if (ch === '/' && next === '*') { out += '  '; index++; mode = 'block-comment'; continue; }
    if (ch === '"' || ch === "'") { out += maskStrings ? ' ' : ch; mode = 'string'; quote = ch; continue; }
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
  // Retry/fallback is owned by the provider runner used by the production
  // adapter. Keeping this layer single-attempt prevents an outer loop from
  // silently multiplying the configured physical-attempt budget.
  const response = await client.messages.create({
    model: POC_MODEL_SENTINEL,
    max_tokens: 8192,
    system: systemPrompt,
    messages: [{ role: 'user', content: userPrompt }],
  });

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
 *
 * Roadmap §6.1: generated code must also never create/select a SECOND fork —
 * the only permitted fork cheatcode is `vm.createSelectFork("mainnet", …)`,
 * which resolves the configured endpoint through the foundry.toml env alias.
 */
export function generatedSourceSafetyError(source: string, rpcUrl: SecretValue): string | null {
  if (source.includes(rpcUrl.expose())) {
    return 'Generated PoC source contains the raw RPC URL; refusing to persist it (fork endpoint must come from the env-alias channel)';
  }
  const urlLike = GENERATED_SOURCE_URL_PATTERN.exec(source);
  if (urlLike) {
    return `Generated PoC source contains a URL-shaped string (${urlLike[0].slice(0, 32)}…); refusing to persist a potential credential leak`;
  }
  // Fork-call detection masks comments but keeps string contents so the
  // sanctioned `"mainnet"` alias literal stays visible.
  const code = maskSolidityCommentsAndStrings(source, false);
  const forkCalls = code.matchAll(
    /\bvm\s*\.\s*(createFork|createSelectFork|selectFork)\s*\(([^)]*)\)/g,
  );
  for (const call of forkCalls) {
    const firstArg = call[2].split(',')[0]?.trim() ?? '';
    if (call[1] === 'createSelectFork' && firstArg === `"${FORK_RPC_ALIAS}"`) continue;
    return `Generated PoC source creates/selects a fork outside the configured "${FORK_RPC_ALIAS}" env alias (vm.${call[1]}); refusing to persist it (roadmap §6.1 — one fork mechanism only)`;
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

export interface ForgeTestOutcome {
  passedTestNames: string[];
  failedTestNames: string[];
  skippedTestNames: string[];
  isSingleStructuredPass: boolean;
}

/** Parse only anchored Foundry result lines; arbitrary `[PASS]` text is ignored. */
export function parseForgeTestOutcome(output: string): ForgeTestOutcome {
  const passedTestNames: string[] = [];
  const failedTestNames: string[] = [];
  const skippedTestNames: string[] = [];
  const resultLine = /^\s*\[(PASS|FAIL|SKIP)(?:[^\]]*)\]\s+([A-Za-z_]\w*)\s*\([^\n]*$/gm;
  let match: RegExpExecArray | null;
  while ((match = resultLine.exec(output))) {
    if (match[1] === 'PASS') passedTestNames.push(match[2]);
    else if (match[1] === 'FAIL') failedTestNames.push(match[2]);
    else skippedTestNames.push(match[2]);
  }
  return {
    passedTestNames,
    failedTestNames,
    skippedTestNames,
    isSingleStructuredPass:
      passedTestNames.length === 1 && failedTestNames.length === 0 && skippedTestNames.length === 0,
  };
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
  const args = forgeBuildArgs(workDir);
  const configError = foundryInvocationConfigError(workDir, args);
  if (configError) return { success: false, errors: [configError] };
  const first = await runTargetProcess({
    command: forgePath,
    args,
    cwd: workDir,
    env,
    timeoutMs: timeout,
    secrets,
  });
  if (first.status === 'ok') return { success: true, errors: [] };

  const output = `${first.stderr}\n${first.stdout}`;

  if (first.status === 'failed' && isStackTooDeepCompileFailure(output)) {
    const retryArgs = forgeBuildArgs(workDir, true);
    const retryConfigError = foundryInvocationConfigError(workDir, retryArgs);
    if (retryConfigError) return { success: false, errors: [retryConfigError] };
    const retry = await runTargetProcess({
      command: forgePath,
      args: retryArgs,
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
 *
 * Roadmap §6.3: the FULL trace is captured (`capture: 'full'`), hashed, and
 * returned on `trace` for BOTH outcomes — proof extraction parses it before
 * any truncation. `traceHash` covers the complete captured output; when the
 * capture bound truncates the trace, `traceTruncated` is set and no proof may
 * be built from it.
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
  const args = forgeTestArgs(workDir, _testFile, blockNumber);
  const configError = foundryInvocationConfigError(workDir, args);
  if (configError) {
    return {
      passed: false,
      processStatus: 'spawn-error',
      output: configError,
      revertReason: configError,
      balanceDeltas: [],
      trace: configError,
      traceHash: createHash('sha256').update(configError).digest('hex'),
      traceTruncated: false,
    };
  }

  const result = await runTargetProcess({
    command: forgePath,
    args,
    cwd: workDir,
    env,
    timeoutMs: timeout,
    secrets: [rpcUrl],
    capture: 'full',
    maxCaptureBytes: POC_TRACE_MAX_CAPTURE_BYTES,
  });

  const fullOutput = result.status === 'ok'
    ? result.stdout
    : [result.stdout, result.stderr, result.error].filter(Boolean).join('\n');
  const traceHash = createHash('sha256').update(fullOutput).digest('hex');
  const traceTruncated = result.stdoutTruncated || result.stderrTruncated;

  if (result.status === 'ok') {
    // Parse balance deltas from log output (emit log_named_int)
    const balanceDeltas = parseBalanceDeltas(result.stdout);
    const outcome = parseForgeTestOutcome(fullOutput);

    return {
      passed: outcome.isSingleStructuredPass,
      processStatus: result.status,
      output: result.stdout.slice(0, 5000),
      ...(!outcome.isSingleStructuredPass
        ? { revertReason: 'Forge exited successfully without exactly one anchored passing test result' }
        : {}),
      balanceDeltas,
      trace: fullOutput,
      traceHash,
      traceTruncated,
      executedTestNames: outcome.passedTestNames,
    };
  }

  // Extract revert reason
  const revertMatch = fullOutput.match(/revert(?:ed)?(?:\s+with)?\s*[:\s]*(.*)/i);
  const revertReason = revertMatch ? revertMatch[1].trim() : 'Unknown revert';

  // Extract gas used
  const gasMatch = fullOutput.match(/gas:\s*(\d+)/);
  const gasUsed = gasMatch ? parseInt(gasMatch[1], 10) : undefined;

  return {
    passed: false,
    processStatus: result.status,
    output: fullOutput.slice(0, 5000),
    revertReason,
    gasUsed,
    balanceDeltas: parseBalanceDeltas(fullOutput),
    trace: fullOutput,
    traceHash,
    traceTruncated,
    executedTestNames: parseForgeTestOutcome(fullOutput).passedTestNames,
  };
}

/** Full-trace capture ceiling for proof extraction (roadmap §6.3). */
const POC_TRACE_MAX_CAPTURE_BYTES = 16 * 1024 * 1024;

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

function pocArtifactQuality(result: PoCResult): PoCArtifactQuality {
  if (result.executionProof) return 'fork-observed';
  if (result.execution) return 'executed';
  if (result.compilerRounds.some((round) => round.success)) return 'compiled';
  if (result.testSource) return 'source';
  return 'diagnostic';
}

/** Apply the product-level rule that PoC output is triage material only. */
export function markPoCForReview(result: PoCResult): PoCResult {
  const reasons = new Set<PoCTriageReason>([
    'human-review-required',
    ...(result.triageOnly?.reasons ?? []),
  ]);
  const sourceHash = result.testSource
    ? createHash('sha256').update(result.testSource).digest('hex')
    : undefined;
  return {
    ...result,
    triageOnly: {
      reasons: [...reasons],
      summary: result.triageOnly?.summary
        ?? 'PoC candidate retained for operator review; automated execution never changes the finding verdict',
      reviewRequired: true,
      quality: pocArtifactQuality(result),
      ...(result.triageOnly?.integrityFlags
        ? { integrityFlags: result.triageOnly.integrityFlags }
        : {}),
      ...(sourceHash
        ? { sourceHash, harnessHash: harnessIdentityHash(result.testSource!) }
        : {}),
    },
  };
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
async function generatePoCCandidate(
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

  if (claimSignatures(finding).size === 0) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'Claim entry point has no canonical typed ABI signature; Argus will not fabricate a zero-argument call from a bare function name',
      failureCategory: 'harness',
      triageOnly: {
        reasons: ['abi-signature-unresolved'],
        summary: 'Retained for triage until a canonical ABI signature is available',
      },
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
  const forgeEnv = executionContext?.envFor('foundry') ?? sanitizedTargetEnvFor('foundry');
  const forkEnv = executionContext
    ? executionContext.envFor('foundry', { rpcUrl: forkRpcUrl })
    : sanitizedTargetEnvFor('foundry', { RPC_URL: config.rpcUrl });

  // Roadmap §3.2: every diagnostic string that can flow into LLM prompts,
  // PoCResult, or the JSON report passes through the context redactor (all
  // secrets registered with the audit context), on top of the per-process
  // redaction runTargetProcess applies at capture time.
  const redact = (text: string): string => (executionContext ? executionContext.redact(text) : text);
  const redactExecution = (result: ExecutionResult): ExecutionResult => {
    const trace = result.trace === undefined ? undefined : redact(result.trace);
    return {
      ...result,
      output: redact(result.output),
      revertReason: result.revertReason === undefined ? undefined : redact(result.revertReason),
      trace,
      // Bind the representation actually retained and parsed after all audit-
      // scoped redaction, not the pre-redaction subprocess capture.
      traceHash: trace === undefined
        ? result.traceHash
        : createHash('sha256').update(trace).digest('hex'),
    };
  };

  log(`[PoC] Generating for finding ${finding.id} (${finding.type})`);

  // ─── Step 1: Observation plan + immutable harness wrapper ─
  // Roadmap §6.4: Argus owns fork setup, pre/post observations, assertion
  // IDs, and structured events; the model fills ONLY the delimited editable
  // sections. The wrapper hash identifies the harness on the execution proof.
  const observations: ObservationSpec[] = observationSpecsForFinding(finding, config);
  if (observations.length === 0) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'No sound immutable observation is available for this claim shape; action-bound revert/event/authorization/storage proof requires a dedicated harness and remains inconclusive',
      failureCategory: 'harness',
    };
  }
  const specError = validateObservationSpecs(observations);
  if (specError) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: `Observation plan is not renderable: ${specError}`,
      failureCategory: 'harness',
    };
  }
  const templateFn = selectTemplate(finding.type);
  const templateParams: TemplateParams = { ...buildTemplateParams(finding, config), observations };
  const populatedTemplate = templateFn(templateParams);
  // Subject expressions must mirror the template's render context so parsed
  // runtime observations carry the same subject identity the harness used.
  const attackerSubject = finding.type.toLowerCase().includes('reentrancy')
    ? 'address(attacker)'
    : 'address(this)';

  // §6.4 repair integrity: rebuild the harness from the PRISTINE wrapper
  // around the model's editable sections — a generation or repair response
  // structurally cannot alter fork setup, observations, or assertions.
  const rebuildHarness = (modelOutput: string): string | null => {
    const sections = extractEditableSections(modelOutput);
    if (!sections) return null;
    const sanitizedSections = new Map<number, string>();
    for (const [index, section] of sections) {
      const sanitized = sanitizeSolidityEditableSection(section);
      if (sanitized.fixes.length > 0) {
        log(`[PoC] Editable section ${index} sanitizer: ${sanitized.fixes.join(', ')}`);
      }
      sanitizedSections.set(index, sanitized.sanitized);
    }
    return injectEditableSections(populatedTemplate, sanitizedSections);
  };
  const integrityFailure = (
    candidateSource: string,
    stage: string,
    testPath?: string,
    execution?: ExecutionResult,
  ): PoCResult | null => {
    const integrityFlags = editableHarnessIntegrityFlags(candidateSource);
    if (integrityFlags.length === 0) return null;
    return {
      findingId: finding.id,
      success: false,
      testSource: candidateSource,
      ...(testPath ? { testPath } : {}),
      compilerRounds,
      ...(execution ? { execution } : {}),
      failureReason: `${stage} contains editable code that can bypass or counterfeit the immutable observation wrapper: ${integrityFlags.join(', ')}`,
      failureCategory: 'harness',
      triageOnly: {
        reasons: ['harness-integrity'],
        summary: 'Harness-integrity signal detected; source retained without execution',
        integrityFlags,
      },
    };
  };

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
    const providerFailure = extractProviderFailure(err);
    const refusal =
      providerFailure?.kind === 'policy_refusal' ||
      isPolicyRefusalReason(err);
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: refusal
        ? `PoC generation refused by model provider policy: ${message}`
        : `LLM generation failed: ${message}`,
      failureCategory: refusal ? 'provider-refusal' : providerFailure ? 'provider-error' : 'reasoning',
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

  const rebuilt = rebuildHarness(source);
  if (!rebuilt) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: 'Model output dropped or mangled the ARGUS EDITABLE SECTION markers; the immutable harness sections are not negotiable (roadmap §6.4)',
      failureCategory: 'reasoning',
    };
  }
  source = rebuilt;

  const initialSafetyFailure = generatedSourceSafetyError(source, forkRpcUrl);
  if (initialSafetyFailure) {
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: initialSafetyFailure,
      failureCategory: 'harness',
    };
  }

  const initialIntegrityFailure = integrityFailure(source, 'Generated PoC');
  if (initialIntegrityFailure) return initialIntegrityFailure;

  // ─── Step 3: Editable-fragment sanitizer pre-pass ──────────
  // rebuildHarness already sanitized only the model-owned fragments and
  // reinserted them into the pristine immutable wrapper.

  if (hasStateForgingPoCAction(source)) {
    return {
      findingId: finding.id,
      success: false,
      testSource: source,
      compilerRounds,
      failureReason: 'Generated PoC uses a state-forging VM action; retaining the harness for diagnostic triage but excluding it from verdict evidence',
      failureCategory: 'harness',
      triageOnly: {
        reasons: ['state-forging'],
        summary: 'State-forging alias/cast/HEVM action detected; diagnostic artifact retained',
      },
    };
  }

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
      const correction = await callLLM(
        client,
        buildPoCSystemPrompt(),
        buildCompilerFeedbackPrompt(source, compilation.errors),
      );
      // §6.4: the repair round keeps ONLY the model's editable sections;
      // the immutable wrapper is regenerated from the pristine template.
      const repairedHarness = rebuildHarness(correction);
      if (!repairedHarness) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          failureReason: 'Compiler repair dropped or mangled the ARGUS EDITABLE SECTION markers; repair rounds must not alter the immutable harness (roadmap §6.4)',
          failureCategory: 'syntactic',
        };
      }
      source = repairedHarness;
      const compilerRepairSafetyFailure = generatedSourceSafetyError(source, forkRpcUrl);
      if (compilerRepairSafetyFailure) {
        return {
          findingId: finding.id,
          success: false,
          testPath: testFullPath,
          compilerRounds,
          failureReason: compilerRepairSafetyFailure,
          failureCategory: 'harness',
        };
      }
      const compilerRepairIntegrityFailure = integrityFailure(
        source,
        'Compiler repair',
        testFullPath,
      );
      if (compilerRepairIntegrityFailure) return compilerRepairIntegrityFailure;
      if (hasStateForgingPoCAction(source)) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          failureReason: 'Compiler repair introduced a state-forging VM action; retaining the repaired harness for diagnostic triage only',
          failureCategory: 'harness',
          triageOnly: {
            reasons: ['state-forging'],
            summary: 'State-forging action detected after compiler repair',
          },
        };
      }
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
      const providerFailure = extractProviderFailure(correctionErr);
      const refusal =
        providerFailure?.kind === 'policy_refusal' ||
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
        failureCategory: refusal ? 'provider-refusal' : providerFailure ? 'provider-error' : 'syntactic',
      };
    }
  }

  // ─── §6.2 Preflight: bind chain/block/code identity BEFORE execution ────
  // Wrong chain/block, missing or unexpected deployed code, an unresolved
  // proxy, or a configured address unrelated to the finding is inconclusive
  // (stage 'fork-preflight') — never a proof, never a counterexample.
  log('[PoC] Verifying fork identity (chain/block/code preflight)...');
  const rpcClient = config.rpcClient ?? createHttpJsonRpcClient(forkRpcUrl);
  const preflight = await performForkPreflight(config, finding, rpcClient, forkRpcUrl);
  if (!preflight.ok) {
    log(`[PoC] Fork preflight failed: ${preflight.reason}`);
    return {
      findingId: finding.id,
      success: false,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      failureReason: preflight.reason,
      failureCategory: 'fork-preflight',
    };
  }
  const forkIdentity = preflight.identity;

  // §6.3: parse the FULL trace before truncation — verify the configured
  // target call appears, recover runtime observations, and bind the trace
  // hash + fork identity into a PoCExecutionProof. A passing run without a
  // populated execution proof is NOT a proof.
  const buildExecutionProof = (exec: ExecutionResult, src: string): PoCExecutionProof | null => {
    if (!exec.passed || !exec.trace || !exec.traceHash || exec.traceTruncated) return null;
    const expectedTestName = finding.type.toLowerCase().includes('reentrancy')
      ? 'test_reentrancy_exploit'
      : 'test_exploit';
    if (exec.executedTestNames?.length !== 1 || exec.executedTestNames[0] !== expectedTestName) return null;
    if (!hasUniqueWrapperCompletion(exec.trace)) return null;
    const targetCalls = findExecutedTargetCalls(exec.trace, finding, config);
    if (targetCalls.length === 0) return null;
    const runtimeObservations = parseRuntimeObservations(exec.trace, observations, {
      subjects: { attacker: attackerSubject },
    });
    if (runtimeObservations.length !== observations.length) return null;
    if (finding.type.toLowerCase().includes('reentrancy')) {
      // A callback counter alone only proves that a callback happened. Require
      // at least two configured-target calls in the trace before granting a
      // reentrancy verdict; one ordinary callback cannot confirm the claim.
      if (!hasNestedReentrantTargetCall({ targetCalls })) return null;
    }
    return {
      fork: forkIdentity,
      findingId: finding.id,
      claimHash: pocClaimHash(finding),
      sourceHash: createHash('sha256').update(src).digest('hex'),
      harnessHash: harnessIdentityHash(src),
      executedTest: testPath,
      executedTestCount: exec.executedTestNames.length,
      targetCalls,
      observations: runtimeObservations,
      traceHash: exec.traceHash,
    };
  };

  // The full trace stays internal: PoCResult carries a bounded tail only.
  const stripFullTrace = (exec: ExecutionResult): ExecutionResult => ({
    ...exec,
    trace: exec.trace === undefined ? undefined : exec.trace.slice(0, 8000),
  });

  // ─── Step 6: Execute test ──────────────────────────────────
  log(`[PoC] Executing test...`);
  let execution = redactExecution(
    await executeTest(config.workDir, testPath, forkRpcUrl, config.blockNumber, forgeTimeout, forgePath, forkEnv),
  );

  if (execution.processStatus === 'timeout' || execution.processStatus === 'startup-timeout') {
    return {
      findingId: finding.id,
      success: false,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution: stripFullTrace(execution),
      forkIdentity,
      failureReason: `PoC execution exceeded its ${forgeTimeout}ms subprocess deadline`,
      failureCategory: 'timeout',
    };
  }

  let observationProof = findClaimBoundPoCObservation(source, finding);
  let executionProof = buildExecutionProof(execution, source);
  if (execution.passed && observationProof && executionProof) {
    log(`[PoC] SUCCESS — test passed for finding ${finding.id}`);
    const reentrancySignalOnly = finding.type.toLowerCase().includes('reentrancy');
    return {
      findingId: finding.id,
      success: true,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution: stripFullTrace(execution),
      observationProof,
      executionProof,
      forkIdentity,
      ...(reentrancySignalOnly ? {
        triageOnly: {
          reasons: ['reentrancy-signal-only'] as PoCTriageReason[],
          summary: 'Nested-call/reentry activity is retained as a review signal; impact assessment remains operator-owned',
        },
      } : {}),
    };
  }
  if (execution.passed) {
    return {
      findingId: finding.id,
      success: false,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution: stripFullTrace(execution),
      failureReason: 'Passing PoC lacks an asserted claim-bound observation or a populated execution proof (traced configured-target call on the preflight fork) — refusing unproven success (roadmap §6.3)',
      failureCategory: 'reasoning',
    };
  }

  // ─── Step 7: Quimera-style trace feedback (one round) ─────
  if (execution.trace && execution.revertReason) {
    log(`[PoC] Execution failed (${execution.revertReason}), attempting trace feedback...`);
    try {
      const traceCorrection = await callLLM(
        client,
        buildPoCSystemPrompt(),
        buildTraceFeedbackPrompt(source, execution.revertReason, execution.trace),
      );
      // Same §6.4 discipline as compiler repair: editable sections only.
      const traceRepairedHarness = rebuildHarness(traceCorrection);
      if (!traceRepairedHarness) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          execution: stripFullTrace(execution),
          failureReason: 'Trace repair dropped or mangled the ARGUS EDITABLE SECTION markers; repair rounds must not alter the immutable harness (roadmap §6.4)',
          failureCategory: 'reasoning',
        };
      }
      source = traceRepairedHarness;

      const traceRepairSafetyFailure = generatedSourceSafetyError(source, forkRpcUrl);
      if (traceRepairSafetyFailure) {
        return {
          findingId: finding.id,
          success: false,
          testPath: testFullPath,
          compilerRounds,
          execution: stripFullTrace(execution),
          failureReason: traceRepairSafetyFailure,
          failureCategory: 'harness',
        };
      }

      const traceRepairIntegrityFailure = integrityFailure(
        source,
        'Trace repair',
        testFullPath,
        stripFullTrace(execution),
      );
      if (traceRepairIntegrityFailure) return traceRepairIntegrityFailure;

      if (hasStateForgingPoCAction(source)) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          execution: stripFullTrace(execution),
          failureReason: 'Trace repair introduced a state-forging VM action; retaining the repaired harness for diagnostic triage only',
          failureCategory: 'harness',
          triageOnly: {
            reasons: ['state-forging'],
            summary: 'State-forging action detected after trace repair',
          },
        };
      }

      if (!hasExecutablePoCProofStructure(source)) {
        return {
          findingId: finding.id,
          success: false,
          testSource: source,
          testPath: testFullPath,
          compilerRounds,
          execution: stripFullTrace(execution),
          failureReason: 'Trace repair removed the assertion or target interaction required for executable proof',
          failureCategory: 'reasoning',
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
        if (execution.processStatus === 'timeout' || execution.processStatus === 'startup-timeout') {
          return {
            findingId: finding.id,
            success: false,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution: stripFullTrace(execution),
            forkIdentity,
            failureReason: `Repaired PoC execution exceeded its ${forgeTimeout}ms subprocess deadline`,
            failureCategory: 'timeout',
          };
        }
        observationProof = findClaimBoundPoCObservation(source, finding);
        executionProof = buildExecutionProof(execution, source);
        if (execution.passed && observationProof && executionProof) {
          log(`[PoC] SUCCESS after trace feedback — test passed for finding ${finding.id}`);
          const reentrancySignalOnly = finding.type.toLowerCase().includes('reentrancy');
          return {
            findingId: finding.id,
            success: true,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution: stripFullTrace(execution),
            observationProof,
            executionProof,
            forkIdentity,
            ...(reentrancySignalOnly ? {
              triageOnly: {
                reasons: ['reentrancy-signal-only'] as PoCTriageReason[],
                summary: 'Nested-call/reentry activity is retained as a review signal; impact assessment remains operator-owned',
              },
            } : {}),
          };
        }
        if (execution.passed) {
          return {
            findingId: finding.id,
            success: false,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution: stripFullTrace(execution),
            failureReason: 'Passing repaired PoC lacks an asserted claim-bound observation or a populated execution proof (roadmap §6.3)',
            failureCategory: 'reasoning',
          };
        }
      }
    } catch (traceError: unknown) {
      const providerFailure = extractProviderFailure(traceError);
      const refusal = providerFailure?.kind === 'policy_refusal' || isPolicyRefusalReason(traceError);
      return {
        findingId: finding.id,
        success: false,
        testSource: source,
        testPath: testFullPath,
        compilerRounds,
        execution: stripFullTrace(execution),
        forkIdentity,
        failureReason: refusal
          ? 'PoC trace-feedback round refused by model provider policy'
          : providerFailure
            ? `PoC trace-feedback provider failure: ${providerFailure.kind}`
            : `PoC trace-feedback repair failed: ${traceError instanceof Error ? traceError.message : String(traceError)}`,
        failureCategory: refusal ? 'provider-refusal' : providerFailure ? 'provider-error' : 'reasoning',
      };
    }
  }

  // ─── Failure ───────────────────────────────────────────────
  const category: PoCResult['failureCategory'] =
    execution.revertReason?.includes('assert') ? 'invariant' :
    execution.revertReason?.includes('revert') ? 'invariant' :
    'reasoning';

  log(`[PoC] FAILED for finding ${finding.id}: ${execution.revertReason || 'unknown'}`);

  // §6.5: a failed test may carry a structured candidate counterexample when
  // it reached the preflight-verified target and identified a blocker. It is
  // retained to improve human triage, never to refute the finding directly.
  const counterexample = derivePoCCounterexample(execution, finding, config, forkIdentity);

  return {
    findingId: finding.id,
    success: false,
    testSource: source,
    testPath: testFullPath,
    compilerRounds,
    execution: stripFullTrace(execution),
    forkIdentity,
    ...(counterexample ? { counterexample } : {}),
    failureReason: counterexample
      ? `Candidate execution counterexample (§6.5; review required): ${counterexample.invalidatedPremise}`
      : `Execution failed: ${execution.revertReason || 'unknown error'}`,
    failureCategory: category,
  };
}

/**
 * Generate and retain a PoC candidate without granting it verdict authority.
 * Compilation, fork identity, observations, and counterexamples remain useful
 * quality signals for the operator's queue, but every return path is marked
 * for explicit review here at the single public boundary.
 */
export async function generatePoC(
  finding: PoCFinding,
  config: PoCConfig,
  client: AnthropicLike,
  executionContext?: TargetExecutionContext,
): Promise<PoCResult> {
  return markPoCForReview(
    await generatePoCCandidate(finding, config, client, executionContext),
  );
}

// ─── Batch Entry Point ──────────────────────────────────────────────────────

/**
 * Generate triage-only PoC artifacts for eligible findings with complete
 * exploit paths.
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
    return findings.map((finding) => markPoCForReview({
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
    return findings.map(f => markPoCForReview({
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
      results.push(markPoCForReview({
        findingId: finding.id,
        success: false,
        compilerRounds: [],
        failureReason: 'Skipped: exploit path incomplete (sink_reached !== true)',
        failureCategory: 'reasoning',
      }));
    }
  }

  return results;
}
