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

import { execSync } from 'child_process';
import { existsSync, mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';
import type { AnthropicLike } from '../providers/types.js';
import { selectTemplate, type TemplateParams, type ContractRef, type TokenRef } from './templates.js';
import { sanitizeSoliditySource } from './sanitizer.js';

// ─── Rate Limit Retry ───────────────────────────────────────────────────────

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
  /** Working directory for Foundry project (default: .argus-poc in repo root) */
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
  /** ReX failure taxonomy for analytics */
  failureCategory?: 'syntactic' | 'harness' | 'invariant' | 'reasoning' | 'timeout' | 'foundry-missing';
}

// ─── Model ──────────────────────────────────────────────────────────────────

const POC_MODEL = 'claude-sonnet-4-20250514';

// ─── Logging ────────────────────────────────────────────────────────────────

function log(msg: string): void {
  const ts = new Date().toISOString().slice(11, 19);
  console.error(`[${ts}] ${msg}`);
}

// ─── Foundry Detection ──────────────────────────────────────────────────────

/**
 * Check if Foundry (forge) is installed and accessible.
 * Returns the version string or null if not found.
 */
export function detectFoundry(): string | null {
  try {
    const version = execSync('forge --version', {
      encoding: 'utf-8',
      timeout: 10000,
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
    return version;
  } catch {
    return null;
  }
}

// ─── Foundry Project Scaffold ───────────────────────────────────────────────

/**
 * Initialize a minimal Foundry project structure in workDir
 * if it doesn't already exist. Uses `forge init --no-git` to avoid
 * nested git repos.
 */
function ensureFoundryProject(workDir: string): void {
  if (existsSync(join(workDir, 'foundry.toml'))) return;

  mkdirSync(workDir, { recursive: true });

  // Write minimal foundry.toml
  writeFileSync(join(workDir, 'foundry.toml'), `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
evm_version = "paris"

[rpc_endpoints]
mainnet = "\${RPC_URL}"
`);

  // Create directory structure
  mkdirSync(join(workDir, 'src'), { recursive: true });
  mkdirSync(join(workDir, 'test'), { recursive: true });

  // Install forge-std
  try {
    execSync('forge install foundry-rs/forge-std --no-git --no-commit', {
      cwd: workDir,
      encoding: 'utf-8',
      timeout: 60000,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } catch {
    // forge-std might already be present or network unavailable
    // Create a minimal lib/forge-std if missing
    if (!existsSync(join(workDir, 'lib', 'forge-std'))) {
      log('[PoC] WARNING: Could not install forge-std. Tests may fail to compile.');
    }
  }

  // Write remappings
  writeFileSync(join(workDir, 'remappings.txt'), 'forge-std/=lib/forge-std/src/\n');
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
  // Extract contract references from addresses config
  const contracts: ContractRef[] = Object.entries(config.addresses).map(([name, address]) => ({
    name,
    address,
  }));

  // Extract tokens from addresses — keys containing 'token' or known ERC20 patterns
  const tokens: TokenRef[] = Object.entries(config.addresses)
    .filter(([name]) => /token|erc20|usdc|usdt|dai|weth|wbtc/i.test(name))
    .map(([name, address]) => ({
      symbol: name.toUpperCase().replace(/[^A-Z0-9]/g, ''),
      address,
      interfaceName: 'IERC20',
    }));

  return {
    rpcUrl: config.rpcUrl,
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
- Do NOT modify setUp(), balance tracking, or assertion sections.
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

/**
 * Attempt to compile a Solidity test file using forge build.
 * Returns structured errors if compilation fails.
 */
function compileTest(workDir: string, _testFile: string, timeout: number): { success: boolean; errors: string[] } {
  try {
    execSync(`forge build --root "${workDir}"`, {
      encoding: 'utf-8',
      timeout,
      stdio: ['pipe', 'pipe', 'pipe'],
      cwd: workDir,
    });
    return { success: true, errors: [] };
  } catch (err: unknown) {
    const execError = err as { stderr?: string; stdout?: string };
    const stderr = execError.stderr || '';
    const stdout = execError.stdout || '';
    const output = `${stderr}\n${stdout}`;

    if (isStackTooDeepCompileFailure(output)) {
      try {
        execSync(`forge build --via-ir --root "${workDir}"`, {
          encoding: 'utf-8',
          timeout,
          stdio: ['pipe', 'pipe', 'pipe'],
          cwd: workDir,
        });
        return { success: true, errors: [] };
      } catch (retryErr: unknown) {
        const retryError = retryErr as { stderr?: string; stdout?: string };
        const retryOutput = `${retryError.stderr || ''}\n${retryError.stdout || ''}`;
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
}

// ─── Execution ──────────────────────────────────────────────────────────────

/**
 * Run the compiled test using forge test.
 * Captures pass/fail, revert reason, gas usage, and balance deltas from log output.
 */
function executeTest(
  workDir: string,
  _testFile: string,
  rpcUrl: string,
  timeout: number,
): ExecutionResult {
  try {
    const output = execSync(
      `forge test --root "${workDir}" --match-path "${_testFile}" -vvv --fork-url "${rpcUrl}"`,
      {
        encoding: 'utf-8',
        timeout,
        stdio: ['pipe', 'pipe', 'pipe'],
        cwd: workDir,
        env: { ...process.env, RPC_URL: rpcUrl },
      },
    );

    // Parse balance deltas from log output (emit log_named_int)
    const balanceDeltas = parseBalanceDeltas(output);

    return {
      passed: true,
      output: output.slice(0, 5000),
      balanceDeltas,
    };
  } catch (err: unknown) {
    const execError = err as { stderr?: string; stdout?: string };
    const fullOutput = (execError.stdout || '') + '\n' + (execError.stderr || '');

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
): Promise<PoCResult> {
  const maxIter = config.maxIterations ?? 3;
  const forgeTimeout = config.forgeTimeout ?? 120_000;
  const compilerRounds: CompilerFeedback[] = [];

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
    return {
      findingId: finding.id,
      success: false,
      compilerRounds,
      failureReason: `LLM generation failed: ${message}`,
      failureCategory: 'reasoning',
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

  // ─── Step 4: Ensure Foundry project ────────────────────────
  ensureFoundryProject(config.workDir);
  const testFileName = `Exploit_${finding.id.replace(/[^a-zA-Z0-9]/g, '_')}.t.sol`;
  const testPath = join('test', testFileName);
  const testFullPath = join(config.workDir, testPath);

  // ─── Step 5: Compiler feedback loop ────────────────────────
  for (let round = 1; round <= maxIter; round++) {
    writeFileSync(testFullPath, source, 'utf-8');
    log(`[PoC] Compiler round ${round}/${maxIter}...`);

    const compilation = compileTest(config.workDir, testPath, forgeTimeout);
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
    } catch {
      return {
        findingId: finding.id,
        success: false,
        testSource: source,
        testPath: testFullPath,
        compilerRounds,
        failureReason: 'LLM correction failed during compiler feedback loop',
        failureCategory: 'syntactic',
      };
    }
  }

  // ─── Step 6: Execute test ──────────────────────────────────
  log(`[PoC] Executing test...`);
  let execution = executeTest(config.workDir, testPath, config.rpcUrl, forgeTimeout);

  if (execution.passed) {
    log(`[PoC] SUCCESS — test passed for finding ${finding.id}`);
    return {
      findingId: finding.id,
      success: true,
      testSource: source,
      testPath: testFullPath,
      compilerRounds,
      execution,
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

      writeFileSync(testFullPath, source, 'utf-8');

      // Recompile
      const recompile = compileTest(config.workDir, testPath, forgeTimeout);
      if (recompile.success) {
        execution = executeTest(config.workDir, testPath, config.rpcUrl, forgeTimeout);
        if (execution.passed) {
          log(`[PoC] SUCCESS after trace feedback — test passed for finding ${finding.id}`);
          return {
            findingId: finding.id,
            success: true,
            testSource: source,
            testPath: testFullPath,
            compilerRounds,
            execution,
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
): Promise<PoCResult[]> {
  // Pre-flight: detect Foundry
  const forgeVersion = detectFoundry();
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

  // Pre-flight: validate config
  if (!config.rpcUrl) {
    return findings.map(f => ({
      findingId: f.id,
      success: false,
      compilerRounds: [],
      failureReason: 'No RPC URL provided (--rpc-url required for PoC generation)',
      failureCategory: 'harness' as const,
    }));
  }

  if (!config.blockNumber) {
    return findings.map(f => ({
      findingId: f.id,
      success: false,
      compilerRounds: [],
      failureReason: 'No fork block number provided (--fork-block required for PoC generation)',
      failureCategory: 'harness' as const,
    }));
  }

  // Filter to findings with complete exploit paths
  const eligible = findings.filter(f =>
    f.exploit_path && f.exploit_path.sink_reached === true
  );
  log(`[PoC] ${eligible.length}/${findings.length} findings have complete exploit paths`);

  const results: PoCResult[] = [];

  for (const finding of eligible) {
    const result = await generatePoC(finding, config, client);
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
