/**
 * Cross-Function Consistency Checker (Feature 3)
 *
 * Two-tier approach inspired by:
 *   - SrcVul (ICSE 2025): security fingerprints via structural features
 *   - VulCoCo (2025): embedding retrieval + LLM validation
 *
 * Tier 1 (deterministic): Group functions by security-relevant structural
 *   fingerprint (external calls, state writes, guards, param count, value transfer).
 *   Functions with identical fingerprints are structural clones from a security
 *   perspective. If one has a finding and the other doesn't, that's an inconsistency.
 *
 * Tier 2 (optional LLM): For high-severity inconsistencies, ask Haiku to confirm
 *   whether the vulnerability transfers to the unflagged clone (VulCoCo pattern).
 */

import { createHash } from 'crypto';
import type { CallGraph, FileContent } from './context/deterministic.js';
import type { AnthropicLike } from './orchestrator.js';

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

export interface SecurityFingerprint {
  /** Sorted list of external call targets (contract.function) */
  externalCalls: string[];
  /** Sorted list of state variables written */
  stateWrites: string[];
  /** Sorted list of state variables read */
  stateReads: string[];
  /** Guard types present */
  guards: string[];
  /** Number of parameters */
  paramCount: number;
  /** Whether the function performs value transfer */
  hasValueTransfer: boolean;
}

export interface ConsistencyGroup {
  /** Fingerprint hash */
  fingerprintHash: string;
  /** Human-readable fingerprint description */
  description: string;
  /** Functions sharing this fingerprint */
  members: Array<{
    file: string;
    function: string;
    fingerprint: SecurityFingerprint;
  }>;
  /** Members that have findings against them */
  flagged: Array<{ file: string; function: string; findingIds: string[] }>;
  /** Members with NO finding — potential missed vulnerabilities */
  unflagged: Array<{ file: string; function: string }>;
}

export interface LLMValidationResult {
  group: ConsistencyGroup;
  unflaggedFunction: { file: string; function: string };
  verdict: 'likely_vulnerable' | 'likely_safe' | 'inconclusive';
  reasoning: string;
}

export interface ConsistencyResult {
  groups: ConsistencyGroup[];
  inconsistencies: ConsistencyGroup[];
  /** Tier 2 results — only if enableLLMValidation=true */
  llmValidated?: LLMValidationResult[];
}

// ─── Fingerprint Construction ───────────────────────────────────────────────

// Value-transfer signals for DeFi
const VALUE_TRANSFER_PATTERNS = [
  /\.transfer\b/i,
  /\.send\b/i,
  /\.call\{value/i,
  /safeTransfer/i,
  /transferFrom/i,
  /\.withdraw/i,
  /\.deposit/i,
  /mint\b/i,
  /burn\b/i,
];

// Guard patterns
const GUARD_PATTERNS: Array<[RegExp, string]> = [
  [/nonReentrant|reentrancy_guard|ReentrancyGuard/i, 'nonReentrant'],
  [/onlyOwner|only_owner|require_auth|has_role/i, 'accessControl'],
  [/whenNotPaused|when_not_paused/i, 'pausable'],
  [/require\s*\(|assert\s*\(|assert_with_error/i, 'require'],
];

/**
 * Build a security fingerprint for a function using call graph data.
 * Purely deterministic — no LLM calls.
 */
function buildSecurityFingerprint(
  funcName: string,
  file: string,
  callGraph: CallGraph,
  files?: FileContent[],
): SecurityFingerprint {
  // Collect external calls made by this function
  const externalCalls = callGraph.edges
    .filter(e => e.caller.file === file && e.caller.function === funcName &&
      (e.type === 'external' || e.type === 'cross_contract'))
    .map(e => e.callee)
    .sort();

  // Collect state writes
  const stateWrites = callGraph.stateAccesses
    .filter(sa => sa.file === file && sa.function === funcName && sa.accessType === 'write')
    .map(sa => sa.state)
    .sort();

  // Collect state reads
  const stateReads = callGraph.stateAccesses
    .filter(sa => sa.file === file && sa.function === funcName && sa.accessType === 'read')
    .map(sa => sa.state)
    .sort();

  // Get function scope for param count
  const scope = callGraph.functions.find(f => f.file === file && f.name === funcName);
  const paramCount = scope?.params.length ?? 0;

  // Detect guards from call graph guard data
  const funcGuards = callGraph.guards
    .filter(g => g.file === file && g.function === funcName)
    .map(g => g.condition);

  // Classify guards into types
  const guardTypes = new Set<string>();
  for (const guard of funcGuards) {
    for (const [pattern, label] of GUARD_PATTERNS) {
      if (pattern.test(guard)) {
        guardTypes.add(label);
      }
    }
  }

  // If we have source code, also check for guard patterns in function body
  if (files) {
    const fileContent = files.find(f => f.path === file);
    if (fileContent && scope) {
      const lines = fileContent.content.split('\n');
      const funcBody = lines.slice(scope.startLine - 1, scope.endLine).join('\n');
      for (const [pattern, label] of GUARD_PATTERNS) {
        if (pattern.test(funcBody)) {
          guardTypes.add(label);
        }
      }
    }
  }

  // Detect value transfer
  let hasValueTransfer = false;
  if (files) {
    const fileContent = files.find(f => f.path === file);
    if (fileContent && scope) {
      const lines = fileContent.content.split('\n');
      const funcBody = lines.slice(scope.startLine - 1, scope.endLine).join('\n');
      hasValueTransfer = VALUE_TRANSFER_PATTERNS.some(p => p.test(funcBody));
    }
  }
  // Also check external calls for transfer patterns
  if (!hasValueTransfer) {
    hasValueTransfer = externalCalls.some(c =>
      VALUE_TRANSFER_PATTERNS.some(p => p.test(c))
    );
  }

  return {
    externalCalls: [...new Set(externalCalls)].sort(),
    stateWrites: [...new Set(stateWrites)].sort(),
    stateReads: [...new Set(stateReads)].sort(),
    guards: Array.from(guardTypes).sort(),
    paramCount,
    hasValueTransfer,
  };
}

/**
 * Compute fingerprint hash — functions with identical hashes are
 * structural clones from a security perspective.
 * SrcVul-inspired: hash the security-relevant structure, not source text.
 */
function hashFingerprint(fp: SecurityFingerprint): string {
  const parts = [
    fp.externalCalls.join(','),
    fp.stateWrites.join(','),
    fp.guards.join(','),
    String(fp.paramCount),
    String(fp.hasValueTransfer),
  ];
  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 16);
}

/**
 * Build a human-readable description of a fingerprint.
 */
function describeFingerprint(fp: SecurityFingerprint): string {
  const parts: string[] = [];
  if (fp.externalCalls.length > 0) {
    parts.push(`calls: ${fp.externalCalls.slice(0, 3).join(', ')}${fp.externalCalls.length > 3 ? '...' : ''}`);
  }
  if (fp.stateWrites.length > 0) {
    parts.push(`writes: ${fp.stateWrites.slice(0, 3).join(', ')}${fp.stateWrites.length > 3 ? '...' : ''}`);
  }
  if (fp.guards.length > 0) parts.push(`guards: ${fp.guards.join(', ')}`);
  parts.push(`params: ${fp.paramCount}`);
  if (fp.hasValueTransfer) parts.push('value-transfer');
  return parts.join(' | ');
}

// ─── Tier 2: LLM Validation (VulCoCo pattern) ──────────────────────────────

const CONSISTENCY_VALIDATION_PROMPT = `You are comparing two functions that have identical security structure
(same external calls, same state writes, same guards, same parameter count).

Function A was flagged as vulnerable with this finding:
<finding>
{FINDING_DETAILS}
</finding>

Function B was NOT flagged:
<function_b>
{FUNCTION_B_CODE}
</function_b>

Question: Does the vulnerability in Function A also apply to Function B?
Consider: Are there any subtle differences in guards, parameter validation,
or state handling that would prevent the same attack on Function B?

Respond with ONLY a JSON object:
{
  "verdict": "likely_vulnerable" | "likely_safe" | "inconclusive",
  "reasoning": "1-2 sentences explaining your decision"
}`;

async function llmValidateInconsistency(
  group: ConsistencyGroup,
  unflaggedFunc: { file: string; function: string },
  findingDetails: string,
  functionCode: string,
  client: AnthropicLike,
): Promise<LLMValidationResult> {
  const prompt = CONSISTENCY_VALIDATION_PROMPT
    .replace('{FINDING_DETAILS}', findingDetails)
    .replace('{FUNCTION_B_CODE}', functionCode);

  try {
    const response = await withRetry(
      () => client.messages.create({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 300,
        system: 'You are a security analysis tool. Respond only with valid JSON.',
        messages: [{ role: 'user', content: prompt }],
      }),
      'CONSISTENCY'
    );

    const text = response.content.find(c => c.type === 'text')?.text || '';
    const parsed = JSON.parse(text);

    return {
      group,
      unflaggedFunction: unflaggedFunc,
      verdict: parsed.verdict || 'inconclusive',
      reasoning: parsed.reasoning || 'No reasoning provided',
    };
  } catch {
    return {
      group,
      unflaggedFunction: unflaggedFunc,
      verdict: 'inconclusive',
      reasoning: 'LLM validation failed',
    };
  }
}

// ─── Main Entry Point ───────────────────────────────────────────────────────

/** Minimal finding type for consistency checking — matches the shape used in orchestrator */
interface FindingRef {
  id: string;
  type: string;
  severity: string;
  location: { file: string; function?: string };
  brokenAssumption?: string;
  evidence?: Record<string, any>;
}

/**
 * Tier 1: Group functions by security fingerprint, identify inconsistencies.
 * Tier 2 (optional): For inconsistencies involving high/critical findings,
 * ask Haiku to confirm whether the vulnerability transfers (VulCoCo pattern).
 */
export async function checkConsistency(
  findings: FindingRef[],
  callGraph: CallGraph,
  options?: {
    enableLLMValidation?: boolean;
    client?: AnthropicLike;
    files?: FileContent[];
  },
): Promise<ConsistencyResult> {
  // Build fingerprints for all public functions in the call graph
  const fingerprints = new Map<string, {
    file: string;
    function: string;
    fingerprint: SecurityFingerprint;
    hash: string;
  }>();

  for (const func of callGraph.functions) {
    // Only fingerprint public functions (attackable surface)
    if (func.visibility !== 'public') continue;

    const fp = buildSecurityFingerprint(func.name, func.file, callGraph, options?.files);

    // Skip trivial fingerprints (no external calls, no state writes, no value transfer)
    if (fp.externalCalls.length === 0 && fp.stateWrites.length === 0 && !fp.hasValueTransfer) {
      continue;
    }

    const hash = hashFingerprint(fp);
    const key = `${func.file}:${func.name}`;
    fingerprints.set(key, { file: func.file, function: func.name, fingerprint: fp, hash });
  }

  // Group by hash
  const groupsByHash = new Map<string, Array<{
    file: string;
    function: string;
    fingerprint: SecurityFingerprint;
  }>>();

  for (const [, entry] of fingerprints) {
    if (!groupsByHash.has(entry.hash)) {
      groupsByHash.set(entry.hash, []);
    }
    groupsByHash.get(entry.hash)!.push({
      file: entry.file,
      function: entry.function,
      fingerprint: entry.fingerprint,
    });
  }

  // Build consistency groups (only for groups with 2+ members)
  const groups: ConsistencyGroup[] = [];

  // Index findings by file:function for fast lookup
  const findingsByFunc = new Map<string, FindingRef[]>();
  for (const f of findings) {
    if (!f.location.function) continue;
    const key = `${f.location.file}:${f.location.function}`;
    if (!findingsByFunc.has(key)) findingsByFunc.set(key, []);
    findingsByFunc.get(key)!.push(f);
  }

  for (const [hash, members] of groupsByHash) {
    if (members.length < 2) continue;

    const flagged: ConsistencyGroup['flagged'] = [];
    const unflagged: ConsistencyGroup['unflagged'] = [];

    for (const member of members) {
      const key = `${member.file}:${member.function}`;
      const memberFindings = findingsByFunc.get(key);
      if (memberFindings && memberFindings.length > 0) {
        flagged.push({
          file: member.file,
          function: member.function,
          findingIds: memberFindings.map(f => f.id),
        });
      } else {
        unflagged.push({ file: member.file, function: member.function });
      }
    }

    groups.push({
      fingerprintHash: hash,
      description: describeFingerprint(members[0].fingerprint),
      members,
      flagged,
      unflagged,
    });
  }

  // Identify inconsistencies (groups where some are flagged and some aren't)
  const inconsistencies = groups.filter(g => g.flagged.length > 0 && g.unflagged.length > 0);

  // Tier 2: Optional LLM validation
  let llmValidated: LLMValidationResult[] | undefined;

  if (options?.enableLLMValidation && options.client && options.files && inconsistencies.length > 0) {
    llmValidated = [];

    // Only validate high/critical severity inconsistencies to control costs
    const highPriorityInconsistencies = inconsistencies.filter(g =>
      g.flagged.some(f => {
        const finding = findings.find(ff => f.findingIds.includes(ff.id));
        return finding && (finding.severity === 'critical' || finding.severity === 'high');
      })
    );

    for (const group of highPriorityInconsistencies.slice(0, 5)) {
      // Get the finding details for the flagged member
      const flaggedFinding = findings.find(f => group.flagged[0].findingIds.includes(f.id));
      if (!flaggedFinding) continue;

      const findingDetails = JSON.stringify({
        id: flaggedFinding.id,
        type: flaggedFinding.type,
        severity: flaggedFinding.severity,
        brokenAssumption: flaggedFinding.brokenAssumption,
      });

      for (const unflagged of group.unflagged.slice(0, 3)) {
        // Get the function code
        const fileContent = options.files.find(f => f.path === unflagged.file);
        if (!fileContent) continue;

        const funcScope = callGraph.functions.find(
          f => f.file === unflagged.file && f.name === unflagged.function
        );
        if (!funcScope) continue;

        const lines = fileContent.content.split('\n');
        const funcCode = lines.slice(funcScope.startLine - 1, funcScope.endLine).join('\n');

        const result = await llmValidateInconsistency(
          group, unflagged, findingDetails, funcCode, options.client,
        );
        llmValidated.push(result);
      }
    }
  }

  return { groups, inconsistencies, llmValidated };
}
