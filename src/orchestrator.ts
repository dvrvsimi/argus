#!/usr/bin/env node
import 'dotenv/config';
import Anthropic from '@anthropic-ai/sdk';
import { readFile, readdir, writeFile } from 'fs/promises';
import { resolve, join, relative } from 'path';
import { existsSync, readFileSync } from 'fs';
import { jsonrepair } from 'jsonrepair';
import { postFilterFindings } from './post-filter.js';
import { filterScope } from './scope-filter.js';
import { normalizePath } from './utils/rust-crate.js';
import { extractDeterministic } from './context/deterministic.js';
import { matchProtocol, type ProtocolMatch, type ProtocolEntry } from './context/protocol-context.js';
import { buildHunterPreamble, buildPathHunterPreamble, buildValidatorContextBlock, buildDeploymentMapBlock, buildBountyContextBlock } from './context/hunter-preamble.js';
import type { CallGraph } from './context/deterministic.js';
import { initSemanticGraph, detectSemantics, generateHypotheses, filterBlockedHypotheses, type VulnerabilityHypothesis } from './context/semantic-detector.js';
import { expandContext, type StateDependency, type UnresolvedDependency } from './context/context-expander.js';
import { checkConsistency } from './consistency-checker.js';
import { generateAllPoCs, detectFoundry, type PoCResult, type PoCFinding, type PoCConfig } from './poc/poc-generator.js';

// Client interface — anything with a messages.create() method that returns
// the same shape as the Anthropic SDK.  Allows mock injection for testing.
export interface AnthropicLike {
  messages: {
    create(params: {
      model: string;
      max_tokens: number;
      system: string;
      messages: Array<{ role: string; content: string }>;
      tools?: Array<{ name: string; description: string; input_schema: Record<string, any> }>;
      tool_choice?: { type: string; name?: string };
    }): Promise<{
      content: Array<{ type: string; text?: string; name?: string; input?: Record<string, any> }>;
    }>;
  };
}

// Default client — real Anthropic SDK.  Overridden by audit() options.
// Cast needed because the SDK uses stricter literal types for role.
const defaultClient = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY! }) as unknown as AnthropicLike;

// Model assignments
const MODELS = {
  recon: 'claude-haiku-4-5-20251001',
  hunter: 'claude-sonnet-4-20250514',
  hunter_adversarial: 'claude-opus-4-1-20250805',
  validator: 'claude-sonnet-4-20250514'
} as const;

// Rate limiting - Max subscription needs longer delays
const DELAY_MS = 45000;

// Hunter runs for consistency (LLM non-determinism mitigation)
// Each run may discover unique findings due to LLM non-determinism.
const HUNTER_RUNS = 3;

// Validator runs for majority-vote consensus.  1 = single run (original),
// 2+ = recommended for high-confidence results.
const VALIDATOR_RUNS = 2;

// Batching config
const MAX_TOKENS_PER_BATCH = 100000;

// ─── Tool-Use Enforcement ────────────────────────────────────────────────────

/**
 * The report_finding tool forces the hunter to structurally commit to concrete
 * exploit evidence. It cannot produce a finding without filling required fields.
 * If no exploits are found, the model returns a text block instead of calling
 * the tool — we parse that as zero findings.
 */
const REPORT_FINDING_TOOL = {
  name: 'report_finding',
  description:
    'Report a confirmed security vulnerability with concrete exploit evidence. ' +
    'You MUST call this tool once for each distinct vulnerability you find. ' +
    'If you cannot fill all required fields with concrete values, you do not have ' +
    'an exploit — do NOT call this tool for hypotheses.',
  input_schema: {
    type: 'object' as const,
    required: ['id', 'type', 'severity', 'location', 'evidence', 'brokenAssumption'],
    properties: {
      id: {
        type: 'string',
        description: 'Unique finding ID (e.g., STAUTH-001, REENT-001)',
      },
      type: {
        type: 'string',
        description: 'Vulnerability type slug (e.g., missing-signer-check, reentrancy-classic)',
      },
      severity: {
        type: 'string',
        enum: ['critical', 'high', 'medium', 'low', 'info'],
        description: 'Severity level',
      },
      location: {
        type: 'object',
        required: ['file', 'function'],
        properties: {
          file: { type: 'string', description: 'File path containing the vulnerable code' },
          line: { type: 'number', description: 'Line number of the entry point' },
          lines: { type: 'array', items: { type: 'number' }, description: 'Multiple relevant line numbers' },
          function: { type: 'string', description: 'Function name the attacker calls first' },
          instruction: { type: 'string', description: 'Solana instruction name if applicable' },
          account: { type: 'string', description: 'Solana account name if applicable' },
        },
      },
      evidence: {
        type: 'object',
        required: ['entry_point', 'sequence', 'state_changes', 'impact_type', 'impact_detail', 'vulnerability_specification'],
        properties: {
          entry_point: {
            type: 'string',
            description: 'Fully-qualified entry: file:line:function',
          },
          sequence: {
            type: 'array',
            items: {
              type: 'object',
              required: ['call', 'params', 'state_after'],
              properties: {
                call: { type: 'string', description: 'Function being called' },
                params: {
                  type: 'object',
                  description: 'Concrete parameter values — no placeholders',
                  additionalProperties: true,
                },
                state_after: { type: 'string', description: 'Contract state after this call' },
              },
            },
            description: 'Ordered transaction/call sequence with concrete values',
          },
          state_changes: {
            type: 'array',
            items: { type: 'string' },
            description: 'One-line descriptions of each state change',
          },
          impact_type: {
            type: 'string',
            enum: ['financial', 'dos', 'griefing', 'auth_bypass', 'censorship', 'governance'],
          },
          impact_detail: {
            type: 'string',
            description: 'One sentence describing concrete harm',
          },
          profit: {
            type: 'string',
            description: "Attacker's net gain. Required when impact_type=financial. Use 'N/A' otherwise.",
          },
          cost: {
            type: 'string',
            description: "Attacker cost (capital, gas, setup). Use 'negligible' if trivial.",
          },
          vulnerability_specification: {
            type: 'object',
            required: ['invariant_under_test', 'pre_state', 'post_state'],
            properties: {
              invariant_under_test: {
                type: 'string',
                description: 'The exact code expression or property that the exploit violates. Must be evaluable as true/false.',
              },
              pre_state: {
                type: 'string',
                description: 'Concrete variable values BEFORE the attack. Use actual numbers.',
              },
              post_state: {
                type: 'string',
                description: 'Concrete variable values AFTER the attack, showing the invariant is broken with computation.',
              },
            },
            description: 'State transition specification proving the exploit — invariant, pre-state, post-state with concrete values.',
          },
        },
        additionalProperties: true,
      },
      brokenAssumption: {
        type: 'string',
        description:
          'The specific invariant or trust assumption the exploit violates. ' +
          'Quote from protocol invariants or trust model when possible.',
      },
      exploit_path: {
        type: 'object',
        description: 'Structured taint propagation path (SmartState model). REQUIRED for medium+ severity findings.',
        properties: {
          entry_point: { type: 'string', description: 'Fully qualified: file:line:Contract.function' },
          data_flow: {
            type: 'array',
            items: {
              type: 'object',
              required: ['step', 'function_signature', 'location', 'attacker_control', 'state_change'],
              properties: {
                step: { type: 'number' },
                function_signature: { type: 'string', description: 'Contract.function(type1,type2)' },
                location: { type: 'string', description: 'file:line' },
                attacker_control: { type: 'string', enum: ['full', 'partial', 'none'] },
                tainted_variables: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      name: { type: 'string' },
                      taint_source: { type: 'string', enum: ['direct_input', 'computed_from_tainted', 'oracle_dependent', 'state_dependent'] },
                    },
                  },
                },
                state_change: { type: 'string' },
              },
            },
          },
          sink_reached: { type: 'boolean', description: 'Did tainted data reach the vulnerable sink?' },
          sink_operation: { type: 'string', description: 'The exact vulnerable operation with concrete values' },
          attacker_control_at_sink: { type: 'string', enum: ['full', 'partial', 'none'] },
          path_broken_at: { type: 'string', description: 'null if sink_reached, else location:reason' },
          economic_model: {
            type: 'object',
            description: 'Required for financial exploits. Clockwork Finance EV model.',
            properties: {
              capital_required: { type: 'string' },
              extracted_value: { type: 'string' },
              cost: { type: 'string' },
              net_profit: { type: 'string' },
            },
          },
        },
      },
    },
  },
};

// ─── Post-Validation: Concreteness Enforcement ─────────────────────────────

/**
 * Placeholder patterns that indicate the model hedged instead of constructing
 * a real exploit. If ANY of these appear in evidence string values, the finding
 * is rejected. These are case-insensitive.
 */
const PLACEHOLDER_PATTERNS = [
  // Vague quantities — reject only when the whole value is a placeholder
  /\bsome amount\b/i,
  /\bany amount\b/i,
  /\bsome value\b/i,
  /\bany value\b/i,
  /\bsome address\b/i,
  /\bany address\b/i,
  /\bsome user\b/i,
  /\bsome token\b/i,
  /\bX amount\b/i,
  /\bN tokens?\b/i,
  /\bsome function\b/i,
  // Hedging language — these indicate the model didn't actually construct the exploit
  /\bcould potentially\b/i,
  /\bmay be vulnerable\b/i,
  /\bmight allow\b/i,
  /\btheoretically\b/i,
  /\bcould lead to\b/i,
  /\bmay result in\b/i,
  // Explicit placeholder markers
  /\b(?:amount|value|param|arg)\s*[:=]\s*["']?(?:X|N|Y|Z|TBD|TODO|some|any|xxx)["']?\b/i,
  /\bplaceholder\b/i,
  /\bexample\s+value\b/i,
  /\bunknown\s+(?:amount|value|address)\b/i,
];

/**
 * Validates that a finding's evidence contains concrete values, not placeholders,
 * and (optionally) performs structural validation against the call graph and file list.
 * Returns { valid: true } or { valid: false, reason: string }, plus optional warnings.
 */
function validateFindingConcreteness(
  finding: HunterFinding,
  context?: { callGraph?: CallGraph; fileList?: string[] }
): { valid: boolean; reason?: string; warnings?: string[] } {
  const evidence = finding.evidence;
  const warnings: string[] = [];

  if (!evidence) return { valid: false, reason: 'no evidence object' };

  // Check entry_point exists and isn't vague
  if (!evidence.entry_point || typeof evidence.entry_point !== 'string' || evidence.entry_point.length < 5) {
    return { valid: false, reason: 'missing or vague entry_point' };
  }

  // Check sequence has at least one step with real params
  if (!Array.isArray(evidence.sequence) || evidence.sequence.length === 0) {
    return { valid: false, reason: 'empty or missing sequence' };
  }
  for (const step of evidence.sequence) {
    if (!step.call || typeof step.call !== 'string') {
      return { valid: false, reason: 'sequence step missing call name' };
    }
    if (!step.params || typeof step.params !== 'object' || Object.keys(step.params).length === 0) {
      return { valid: false, reason: `sequence step "${step.call}" has empty params — concrete values required` };
    }
  }

  // Check impact_type is present
  if (!evidence.impact_type) {
    return { valid: false, reason: 'missing impact_type' };
  }

  // Check brokenAssumption is not empty/generic
  if (!finding.brokenAssumption || finding.brokenAssumption.length < 10) {
    return { valid: false, reason: 'brokenAssumption too short or missing' };
  }

  // Deep-scan all string values in evidence for placeholder patterns
  const stringsToCheck: string[] = [];
  function collectStrings(obj: unknown, depth: number): void {
    if (depth > 10) return;
    if (typeof obj === 'string') {
      stringsToCheck.push(obj);
    } else if (Array.isArray(obj)) {
      for (const item of obj) collectStrings(item, depth + 1);
    } else if (obj && typeof obj === 'object') {
      for (const val of Object.values(obj as Record<string, unknown>)) {
        collectStrings(val, depth + 1);
      }
    }
  }
  collectStrings(evidence, 0);
  collectStrings(finding.brokenAssumption, 0);

  for (const str of stringsToCheck) {
    for (const pattern of PLACEHOLDER_PATTERNS) {
      if (pattern.test(str)) {
        return { valid: false, reason: `placeholder language detected: "${str.slice(0, 80)}" matches ${pattern}` };
      }
    }
  }

  // ─── Structural Validation (if context provided) ─────────────────────────────

  // 1. File existence check
  if (context?.fileList && finding.location.file) {
    const fileExists = context.fileList.some(f => f.endsWith(finding.location.file));
    if (!fileExists) {
      return { valid: false, reason: `finding references file not in scope: ${finding.location.file}` };
    }
  }

  // 2. Function existence in call graph
  if (context?.callGraph?.functions && finding.location.function) {
    const funcExists = context.callGraph.functions.some(
      f => f.name.toLowerCase() === finding.location.function!.toLowerCase()
    );
    if (!funcExists) {
      warnings.push(`function not found in call graph: ${finding.location.function}`);
    }
  }

  // 3. Sequence step call verification (soft check against call graph edges)
  if (context?.callGraph?.edges && Array.isArray(evidence.sequence)) {
    const calleeNames = new Set(context.callGraph.edges.map(e => e.callee));
    const funcNames = new Set(context.callGraph.functions?.map(f => f.name) ?? []);

    for (const step of evidence.sequence) {
      if (step.call && !calleeNames.has(step.call) && !funcNames.has(step.call)) {
        warnings.push(`sequence call "${step.call}" not found in call graph`);
      }
    }
  }

  // 4. Impact quantification for financial findings
  if (evidence.impact_type === 'financial') {
    if (!evidence.profit || evidence.profit === 'N/A' || evidence.profit === '') {
      return { valid: false, reason: 'financial impact requires profit quantification' };
    }

    // Check impact_detail contains a number or state variable reference
    const impactDetail = evidence.impact_detail || '';
    const hasNumber = /\d+/.test(impactDetail);
    const stateVarPattern = /(?:state|balance|amount|token|account)\w*/i;
    const hasStateVar = stateVarPattern.test(impactDetail);

    if (!hasNumber && !hasStateVar) {
      warnings.push('financial impact_detail lacks quantification or state variable references');
    }
  }

  // 5. brokenAssumption specificity check
  if (finding.brokenAssumption) {
    // Look for code element patterns: function_name(), self.field, variable_name, file paths
    const codePatterns = [
      /\w+\(\)/,           // function calls
      /self\.\w+|this\.\w+/, // object field access
      /\$\w+/,              // variable references
      /[A-Za-z_]\w*\.[A-Za-z_]\w*/, // field access
      /\/[\w\/-]+\.\w+/,   // file paths
    ];

    const hasCodeElement = codePatterns.some(p => p.test(finding.brokenAssumption));

    // Also check against call graph function/state names if available
    let hasKnownElement = hasCodeElement;
    if (context?.callGraph) {
      const funcNames = context.callGraph.functions?.map(f => f.name) ?? [];
      const stateNames = context.callGraph.stateAccesses?.map(s => s.state) ?? [];
      const knownNames = new Set([...funcNames, ...stateNames]);

      for (const name of knownNames) {
        if (finding.brokenAssumption.includes(name)) {
          hasKnownElement = true;
          break;
        }
      }
    }

    if (!hasKnownElement) {
      return { valid: false, reason: 'brokenAssumption lacks concrete code references' };
    }
  }

  // 6. Check vulnerability specification has concrete values
  if (evidence.vulnerability_specification) {
    const spec = evidence.vulnerability_specification as Record<string, string>;
    if (!spec.invariant_under_test || spec.invariant_under_test.length < 10) {
      return { valid: false, reason: 'vulnerability_specification.invariant_under_test is missing or too short' };
    }
    if (!spec.pre_state || spec.pre_state.length < 10) {
      return { valid: false, reason: 'vulnerability_specification.pre_state is missing or too vague' };
    }
    if (!spec.post_state || spec.post_state.length < 10) {
      return { valid: false, reason: 'vulnerability_specification.post_state is missing or too vague' };
    }
  }

  return { valid: true, warnings: warnings.length > 0 ? warnings : undefined };
}

// ─── JSON Repair ─────────────────────────────────────────────────────────────

/**
 * Attempt to extract and repair malformed JSON from LLM output.
 * Handles: unterminated strings, trailing commas, missing brackets,
 * truncated responses mid-string.
 */
function extractAndRepairJSON(text: string): string {
  // Extract JSON object from text (may have surrounding prose)
  const startIdx = text.indexOf('{');
  if (startIdx === -1) throw new Error('No JSON object found in response');

  // Use jsonrepair library - handles all edge cases
  return jsonrepair(text.slice(startIdx));
}
const CHARS_PER_TOKEN = 4;

// Normalize a finding type to a canonical form for dedup.
// Lowercase + underscore-separated.  Keeps chain prefix to avoid cross-chain
// collision (e.g., stellar-account-validation vs solana account-validation).
function normalizeType(type: string): string {
  return type.toLowerCase().replace(/-/g, '_');
}

// Deduplicate findings by type + file + approximate location
// Uses generic path normalization and 10-line grouping window.
function deduplicateFindings(findings: HunterFinding[]): HunterFinding[] {
  const seen = new Map<string, HunterFinding>();

  for (const finding of findings) {
    const file = normalizePath(finding.location?.file || 'unknown');
    const line = finding.location?.line || finding.location?.lines?.[0] || 0;
    const lineRange = Math.floor(line / 10) * 10;
    const type = normalizeType(finding.type);
    const key = `${type}:${file}:${lineRange}`;

    // Keep the finding with higher confidence or more detail
    const existing = seen.get(key);
    if (!existing || (finding.evidence && Object.keys(finding.evidence).length > Object.keys(existing.evidence || {}).length)) {
      seen.set(key, finding);
    }
  }

  return Array.from(seen.values());
}

/**
 * Build an XML context block from working memory for hunter retry runs.
 * This gives hunters information about what was already tried, what was
 * rejected and WHY, so they can look for bypasses or different attack paths.
 * FUTURE: Used for hunter retry loops when validator feedback is integrated.
 */
// Build legacy retry context (kept for reference, renderForHunterRetry in WorkingMemory class is preferred)
// @ts-expect-error Kept for legacy compatibility, use WorkingMemory.renderForHunterRetry() instead
function buildRetryContext(memory: WorkingMemory): string {
  if (memory.rejectedFindings.length === 0 && memory.confirmedFindings.length === 0) return '';

  const parts: string[] = [];

  if (memory.rejectedFindings.length > 0) {
    const rejections = memory.rejectedFindings.map(r => {
      return `    <rejected_finding id="${r.finding.id}" type="${r.finding.type}" file="${r.finding.location?.file || ''}" verdict="${r.validatorVerdict}">
      <reason>${r.rejectionReason}</reason>
    </rejected_finding>`;
    }).join('\n');

    parts.push(`  <rejected_hypotheses>
    <!-- These attack paths were ALREADY TESTED and REJECTED by the validator.
         DO NOT re-report the same finding. Instead:
         1. If blocked by a guard/mechanism: find a code path that BYPASSES it
         2. If the logic was wrong: find a DIFFERENT vulnerability in the same code
         3. Use the mitigations cited to understand what defenses exist -->
${rejections}
  </rejected_hypotheses>`);
  }

  if (memory.confirmedFindings.length > 0) {
    const confirmed = memory.confirmedFindings.map(c =>
      `    <confirmed id="${c.finding.id}" type="${c.finding.type}" file="${c.finding.location?.file || ''}" function="${c.finding.location?.function || ''}"/>`
    ).join('\n');

    parts.push(`  <confirmed_findings>
    <!-- These vulnerabilities are ALREADY CONFIRMED. Do NOT re-report them.
         Look for DIFFERENT vulnerabilities or paths that COMPOSE with these. -->
${confirmed}
  </confirmed_findings>`);
  }

  return `<working_memory>
${parts.join('\n')}
</working_memory>`;
}

type HunterType =
  // Solana hunters
  | 'account-validation'
  | 'account-validation-advanced'
  | 'access-control'
  | 'oracle-manipulation'
  | 'cpi-security'
  // EVM hunters
  | 'reentrancy'
  | 'flash-loan'
  | 'proxy-upgrade'
  | 'token-behavior'
  // Stellar hunters
  | 'stellar-auth'
  | 'stellar-storage'
  | 'stellar-unsafe-ops'
  // Adversarial hunter (Opus-tier, runs after pattern hunters)
  | 'adversarial'
  // Meta-hunter (runs after pattern hunters)
  | 'path-hunter';

interface DeploymentMapEntry {
  name: string;
  deployScript?: string;
  evidence?: string;
  reason?: string;
}

interface DeploymentMap {
  deployedContracts: DeploymentMapEntry[];
  wiring: Array<{ setter: string; target: string; evidence: string }>;
  deadCode: DeploymentMapEntry[];
  unverified: DeploymentMapEntry[];
}

interface BountyContext {
  platform: 'immunefi' | 'code4rena' | 'sherlock' | 'hackerone' | 'other';
  scopeAssets?: string[];
  exclusions?: string[];
}

interface ReconResult {
  chain: 'solana' | 'evm' | 'stellar';
  framework: 'anchor' | 'pinocchio' | 'foundry' | 'hardhat' | 'soroban' | 'unknown';
  language: 'rust' | 'solidity' | 'vyper';
  protocolContext?: {
    type: string | null;
    architecture: string | null;
    trustAssumptions: string[] | null;
    valueLocations: string[] | null;
    valueMoves: string[] | null;
  } | null;
  scope: {
    inScope: string[];
    outOfScope: string[];
    scopeFile: string | null;
  };
  deploymentMap?: DeploymentMap;
  invariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  fileSelection: {
    priority1: Array<{ path: string; reason: string; deployStatus?: string }>;
    priority2: Array<{ path: string; reason: string; deployStatus?: string }>;
    skip: Array<{ path: string; reason: string }>;
  };
  programs: Array<{ name: string; entryPoints: string[] }>;
  hunters: HunterType[];
}

interface HunterFinding {
  id: string;
  type: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  location: {
    file: string;
    line?: number;
    lines?: number[];
    function?: string;
    instruction?: string;
    account?: string;
  };
  evidence: Record<string, any>;
  brokenAssumption: string;
  /** Structured exploit path (SmartState taint model). Optional from hunters, mandatory from validator for confirmed. */
  exploit_path?: {
    entry_point: string;
    data_flow: Array<{
      step: number;
      function_signature: string;
      location: string;
      attacker_control: 'full' | 'partial' | 'none';
      tainted_variables?: Array<{ name: string; taint_source: string }>;
      state_change: string;
    }>;
    sink_reached: boolean;
    sink_operation: string;
    attacker_control_at_sink?: 'full' | 'partial' | 'none';
    path_broken_at?: string | null;
    economic_model?: {
      capital_required: string;
      extracted_value: string;
      cost: string;
      net_profit: string;
    } | null;
  };
}

interface ValidatorResult {
  findingId: string;
  verdict: 'confirmed' | 'false-positive' | 'design-decision' | 'needs-context';
  validatedSeverity?: 'critical' | 'high' | 'medium' | 'low' | 'informational' | null;
  confidence: number;
  checklistResults?: {
    accessControl: string;
    inputControl: string;
    crossCodebaseConstraints: string;
    exploitConstruction: string;
    consistencyCheck: string;
    deploymentAndBountyScope?: string;
  };
  exploitScenario: string[] | null;
  mitigationsChecked: Array<{ check: string; result: string; location?: string | null }>;
  prerequisites: string | null;
  economicFeasibility: string | null;
  impactAssessment: string | null;
  recommendation: string | null;
  notes: string | null;
  /** If set, this finding was dismissed solely because it matched a
   *  protocol_context.not_a_bug entry. The text is the matching rule so a
   *  human can audit the library's exclusions. */
  libraryExclusionApplied?: string | null;
  /** If set, this finding was rejected because it falls under a bounty
   *  program exclusion rule (e.g., admin-dependent on Immunefi). */
  bountyExclusionApplied?: string | null;
  /** Deployment status from recon's deploymentMap. */
  deploymentStatus?: 'deployed' | 'dead-code' | 'unverified' | null;
}

// ─── Working Memory (Knowdit-inspired iterative refinement) ──────────────

interface TestedHypothesis {
  semantic: string;          // semantic ID
  pattern: string;           // vulnerability pattern ID
  result: 'confirmed' | 'blocked' | 'no-path' | 'rejected';
  blockingMechanism?: string;  // e.g., "nonReentrant at line 47"
  rejectionReason?: string;    // validator's rejection reason
}

interface RejectedFinding {
  finding: HunterFinding;
  hunter: HunterType;
  rejectionReason: string;
  validatorVerdict: string;
  mitigationsCited: Array<{ check: string; result: string; location?: string | null }>;
}

class WorkingMemory {
  testedHypotheses: TestedHypothesis[] = [];
  rejectedFindings: RejectedFinding[] = [];
  confirmedFindings: Array<{ finding: HunterFinding; hunter: HunterType }> = [];
  /** Hypotheses that were present in the graph but the available hypotheses reference */
  private _hypotheses: VulnerabilityHypothesis[] = [];

  /** Bind the full hypothesis list so we can map findings back to hypotheses. */
  setHypotheses(h: VulnerabilityHypothesis[]): void {
    this._hypotheses = h;
  }

  /** Record a tested hypothesis outcome (blocked, confirmed, rejected, no-path). */
  recordHypothesis(h: TestedHypothesis): void {
    this.testedHypotheses.push(h);
  }

  /**
   * Record deterministically-blocked hypotheses from pre-filtering.
   * These are hypotheses where a blocker regex matched the codebase,
   * so we never sent them to hunters at all.
   */
  recordBlockedHypotheses(blocked: Array<{ hypothesis: VulnerabilityHypothesis; blockingMechanism: string }>): void {
    for (const b of blocked) {
      this.testedHypotheses.push({
        semantic: b.hypothesis.semanticId,
        pattern: b.hypothesis.patternId,
        result: 'blocked',
        blockingMechanism: b.blockingMechanism,
      });
    }
  }

  /** Record a rejected finding from the validator, and map it back to hypothesis if possible. */
  recordRejection(
    finding: HunterFinding,
    hunter: HunterType,
    validation: ValidatorResult,
  ): void {
    const rejectionReason = this.extractRejectionReason(validation);
    this.rejectedFindings.push({
      finding,
      hunter,
      rejectionReason,
      validatorVerdict: validation.verdict,
      mitigationsCited: validation.mitigationsChecked || [],
    });

    // Map back to hypothesis: if the finding's type/brokenAssumption matches a pattern, record it.
    const matchedHypothesis = this.matchFindingToHypothesis(finding, validation);
    if (matchedHypothesis) {
      const blockingMech = (validation.mitigationsChecked || [])
        .filter(m => /present|found|enforced|exists/i.test(m.result))
        .map(m => m.check)
        .join(', ');

      this.recordHypothesis({
        semantic: matchedHypothesis.semanticId,
        pattern: matchedHypothesis.patternId,
        result: validation.libraryExclusionApplied ? 'blocked' : 'rejected',
        blockingMechanism: blockingMech || undefined,
        rejectionReason,
      });
    }
  }

  /** Record a confirmed finding from the validator, and map it back to hypothesis if possible. */
  recordConfirmation(finding: HunterFinding, hunter: HunterType): void {
    this.confirmedFindings.push({ finding, hunter });

    const matchedHypothesis = this.matchFindingToHypothesis(finding);
    if (matchedHypothesis) {
      this.recordHypothesis({
        semantic: matchedHypothesis.semanticId,
        pattern: matchedHypothesis.patternId,
        result: 'confirmed',
      });
    }
  }

  /**
   * Attempt to map a finding back to a hypothesis by matching finding type/brokenAssumption
   * against pattern displayName/brokenInvariant.
   */
  private matchFindingToHypothesis(
    finding: HunterFinding,
    _validation?: ValidatorResult,
  ): VulnerabilityHypothesis | undefined {
    const findingType = (finding.type || '').toLowerCase();
    const findingAssumption = (finding.brokenAssumption || '').toLowerCase();

    // Try exact pattern ID match first (finding type often corresponds to pattern ID)
    const exactMatch = this._hypotheses.find(h =>
      findingType.includes(h.patternId.replace(/-/g, ' ')) ||
      findingType.includes(h.patternId.replace(/-/g, '_'))
    );
    if (exactMatch) return exactMatch;

    // Try fuzzy match against pattern display name or brokenInvariant keywords
    return this._hypotheses.find(h => {
      const patternName = h.pattern.displayName.toLowerCase();
      const invariant = h.pattern.brokenInvariant.toLowerCase();
      return findingType.includes(patternName.split(' ')[0]) ||
             findingAssumption.includes(invariant.slice(0, 40));
    });
  }

  /** Extract a concise rejection reason from a validator result */
  private extractRejectionReason(v: ValidatorResult): string {
    const parts: string[] = [];
    if (v.verdict === 'false-positive') {
      const mitigations = (v.mitigationsChecked || [])
        .filter(m => /present|found|enforced|exists/i.test(m.result))
        .map(m => `${m.check}: ${m.result}${m.location ? ` (${m.location})` : ''}`);
      if (mitigations.length > 0) parts.push(`Mitigations found: ${mitigations.join('; ')}`);
    }
    if (v.verdict === 'design-decision') {
      parts.push(`Design decision: ${v.notes || v.impactAssessment || 'intentional pattern'}`);
    }
    if (v.checklistResults?.exploitConstruction) {
      parts.push(`Exploit: ${v.checklistResults.exploitConstruction}`);
    }
    if (v.libraryExclusionApplied) {
      parts.push(`Library exclusion: ${v.libraryExclusionApplied}`);
    }
    return parts.join('. ') || `Verdict: ${v.verdict}`;
  }

  /**
   * Render working memory for hunter context — includes rejected findings,
   * blocked hypotheses, and confirmed findings (so hunters don't re-report).
   * Used both during initial multi-run and during retry.
   */
  renderForHunterContext(): string {
    if (this.rejectedFindings.length === 0 &&
        this.testedHypotheses.length === 0 &&
        this.confirmedFindings.length === 0) return '';

    const parts: string[] = ['<working_memory>'];

    // Confirmed findings — don't re-report these
    if (this.confirmedFindings.length > 0) {
      parts.push('  <confirmed_findings>');
      parts.push('    <!-- Already confirmed by validator. Do NOT re-report these. -->');
      for (const cf of this.confirmedFindings.slice(-10)) {
        parts.push(`    <confirmed id="${cf.finding.id}" type="${cf.finding.type}" file="${cf.finding.location.file}"/>`);
      }
      parts.push('  </confirmed_findings>');
    }

    // Rejected findings — use rejection reasons to find different paths
    if (this.rejectedFindings.length > 0) {
      parts.push('  <rejected_findings>');
      parts.push('    <!-- REJECTED by the validator. Do NOT re-report these.');
      parts.push('         Use the rejection reasons to find DIFFERENT attack paths or');
      parts.push('         find ways to BYPASS the cited mitigations. -->');
      for (const rf of this.rejectedFindings.slice(-10)) {
        parts.push(`    <rejected id="${rf.finding.id}" type="${rf.finding.type}" verdict="${rf.validatorVerdict}">`);
        parts.push(`      <file>${rf.finding.location.file}</file>`);
        parts.push(`      <function>${rf.finding.location.function || 'unknown'}</function>`);
        parts.push(`      <reason>${rf.rejectionReason}</reason>`);
        for (const m of rf.mitigationsCited.slice(0, 3)) {
          parts.push(`      <mitigation check="${m.check}" location="${m.location || 'unknown'}">${m.result}</mitigation>`);
        }
        parts.push(`    </rejected>`);
      }
      parts.push('  </rejected_findings>');
    }

    // Blocked hypotheses — mitigation present, don't try these patterns
    const blockedHyps = this.testedHypotheses.filter(h => h.result === 'blocked');
    if (blockedHyps.length > 0) {
      parts.push('  <blocked_hypotheses>');
      parts.push('    <!-- These attack patterns have CONFIRMED mitigations in the code. -->');
      for (const h of blockedHyps) {
        parts.push(`    <blocked semantic="${h.semantic}" pattern="${h.pattern}">`);
        parts.push(`      <blocking_mechanism>${h.blockingMechanism || 'unknown'}</blocking_mechanism>`);
        parts.push(`    </blocked>`);
      }
      parts.push('  </blocked_hypotheses>');
    }

    parts.push('</working_memory>');
    return parts.join('\n');
  }

  /** @deprecated Use renderForHunterContext() instead */
  renderForHunterRetry(): string {
    return this.renderForHunterContext();
  }
}

interface AuditReport {
  repo: string;
  timestamp: string;
  recon: ReconResult;
  protocolMatch?: {
    id: string;
    displayName: string;
    type: string;
    confidence: number;
    matchReason: string;
    notABugCount: number;
    overflowChecksEnabled: boolean | null;
  };
  findings: Array<{
    hunter: HunterType;
    finding: HunterFinding;
    validation: ValidatorResult;
  }>;
  summary: {
    confirmed: number;
    falsePositives: number;
    designDecisions: number;
    needsContext: number;
    libraryExclusions: number;
  };
  /** Context expansion stats (Feature 4) */
  contextExpansion?: {
    ring2Files: number;
    ring3Files: number;
    stateDependencies: number;
    unresolvedDependencies: number;
  };
  /** Consistency check results (Feature 3) */
  consistencyWarnings?: Array<{
    fingerprintHash: string;
    description: string;
    flaggedFunctions: string[];
    unflaggedFunctions: string[];
  }>;
  /** PoC generation results (Feature 5) — only present when --poc is enabled */
  pocResults?: Array<{
    findingId: string;
    success: boolean;
    testPath?: string;
    failureReason?: string;
    failureCategory?: string;
    balanceDeltas?: Array<{
      token: string;
      symbol: string;
      delta: string;
    }>;
  }>;
}

// Progress logging to stderr
function log(msg: string) {
  process.stderr.write(msg + '\n');
}

// Rate limit delay.  Skipped when running with a mock client.
let _skipDelay = false;
async function delay(ms: number = DELAY_MS) {
  if (_skipDelay) return;
  log(`  [RATE LIMIT] Waiting ${ms / 1000}s...`);
  await new Promise(r => setTimeout(r, ms));
}

// Retry wrapper with exponential backoff for 429 errors
const MAX_RETRIES = 5;
const INITIAL_BACKOFF_MS = 30000; // 30s initial backoff

async function withRetry<T>(
  fn: () => Promise<T>,
  context: string
): Promise<T> {
  let lastError: Error | null = null;
  for (let attempt = 0; attempt < MAX_RETRIES; attempt++) {
    try {
      return await fn();
    } catch (e: any) {
      const is429 = e?.status === 429 || e?.message?.includes('429') || e?.error?.type === 'rate_limit_error';
      if (!is429) throw e;

      lastError = e;
      const backoffMs = INITIAL_BACKOFF_MS * Math.pow(2, attempt);
      log(`[${context}] Rate limited (attempt ${attempt + 1}/${MAX_RETRIES}), waiting ${backoffMs / 1000}s...`);
      await new Promise(r => setTimeout(r, backoffMs));
    }
  }
  throw lastError || new Error(`${context}: Max retries exceeded`);
}

// Load prompt files.
// When running compiled JS from dist/src/, resolve back to the source tree.
async function loadPrompt(name: string): Promise<string> {
  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\b/, '/src');
  }
  const promptPath = resolve(baseDir, `prompts/${name}.md`);
  return readFile(promptPath, 'utf-8');
}

// Recursively get all files
async function getAllFiles(dir: string, base: string = dir): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const files: string[] = [];

  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (['node_modules', 'target', '.git', 'build'].includes(entry.name)) continue;
      files.push(...await getAllFiles(fullPath, base));
    } else {
      files.push(relative(base, fullPath));
    }
  }
  return files;
}

// File content type
interface FileContent {
  path: string;
  content: string;
  chars: number;
}

// Phase 1: Recon
async function runRecon(repoPath: string, client: AnthropicLike): Promise<ReconResult> {
  log('\n[RECON] Scanning repository...');

  const reconPrompt = await loadPrompt('recon');
  const allFiles = await getAllFiles(repoPath);

  let contextFiles = '';
  const configFiles = ['Cargo.toml', 'package.json', 'foundry.toml', 'hardhat.config.ts', 'hardhat.config.js'];

  for (const configFile of configFiles) {
    const configPath = join(repoPath, configFile);
    if (existsSync(configPath)) {
      const content = await readFile(configPath, 'utf-8');
      contextFiles += `\n### ${configFile}\n\`\`\`\n${content}\n\`\`\`\n`;
    }
  }

  const sourceFiles = allFiles.filter(f =>
    f.endsWith('.rs') || f.endsWith('.sol') || f.endsWith('.vy')
  ).slice(0, 5);

  for (const srcFile of sourceFiles) {
    try {
      const content = await readFile(join(repoPath, srcFile), 'utf-8');
      const preview = content.slice(0, 2000);
      contextFiles += `\n### ${srcFile} (preview)\n\`\`\`\n${preview}\n\`\`\`\n`;
    } catch {}
  }

  const userMessage = `## Repository Structure

Files found:
${allFiles.map(f => `- ${f}`).join('\n')}

## Configuration & Source Files
${contextFiles}

Analyze this repository and return the recon JSON.`;

  const response = await withRetry(
    () => client.messages.create({
      model: MODELS.recon,
      max_tokens: 4096,
      system: reconPrompt,
      messages: [{ role: 'user', content: userMessage }]
    }),
    'RECON'
  );

  const content = response.content[0];
  if (content.type !== 'text' || !content.text) throw new Error('No text response from recon');

  let text = content.text.trim();
  if (text.startsWith('```')) {
    const lines = text.split('\n');
    lines.shift();
    while (lines.length && lines[lines.length - 1].trim().startsWith('```')) lines.pop();
    text = lines.join('\n');
  }

  let recon: ReconResult;
  try {
    recon = JSON.parse(text) as ReconResult;
  } catch (e: any) {
    log(`[RECON] JSON parse failed: ${e.message}, attempting repair...`);
    const repaired = extractAndRepairJSON(text);
    recon = JSON.parse(repaired) as ReconResult;
    log(`[RECON] JSON repair succeeded`);
  }

  // Ensure required fields have defaults after potential truncation repair
  recon.hunters = recon.hunters || ['value', 'auth', 'dos'];
  recon.programs = recon.programs || [];
  recon.scope = recon.scope || { inScope: [], outOfScope: [], scopeFile: null };
  recon.fileSelection = recon.fileSelection || { priority1: [], priority2: [], skip: [] };

  log(`[RECON] Detected: ${recon.chain}/${recon.framework} (${recon.language})`);
  log(`[RECON] Selected ${recon.fileSelection.priority1.length + recon.fileSelection.priority2.length} files`);
  log(`[RECON] Hunters: ${recon.hunters.join(', ')}`);

  return recon;
}

// Phase 2: Hunt (single run)
async function runHunterOnce(
  hunterType: HunterType,
  batches: FileContent[][],
  recon: ReconResult,
  hunterPrompt: string,
  runNumber: number,
  client: AnthropicLike,
  protocolMatch: ProtocolMatch,
  callGraph?: CallGraph,
  fileList?: string[],
  hypotheses?: VulnerabilityHypothesis[],
  workingMemoryContext?: string,
  stateDependencies?: StateDependency[],
  unresolvedDependencies?: UnresolvedDependency[],
): Promise<{ accepted: HunterFinding[]; rejected: Array<{ finding: HunterFinding; reason: string }> }> {
  const acceptedFindings: HunterFinding[] = [];
  const rejectedFindings: Array<{ finding: HunterFinding; reason: string }> = [];

  // Build the XML-tagged context preamble once per run — it's the same
  // across all batches for this hunter.
  // Feature 1: chain + attacker model; Feature 4: state dependencies
  const preamble = buildHunterPreamble(
    hunterType, protocolMatch, hypotheses, recon.invariants,
    recon.chain, stateDependencies, unresolvedDependencies,
  );

  for (let i = 0; i < batches.length; i++) {
    const batch = batches[i];
    if (batches.length > 1) log(`    [run ${runNumber}] Processing batch ${i + 1}/${batches.length}...`);

    let codeContent = '';
    for (const file of batch) {
      codeContent += `\n### ${file.path}\n\`\`\`${recon.language}\n${file.content}\n\`\`\`\n`;
    }

    const userMessage = `${preamble}

## Context

- Chain: ${recon.chain}
- Framework: ${recon.framework}
- Programs: ${recon.programs.map(p => p.name).join(', ')}
- Entry points: ${recon.programs.flatMap(p => p.entryPoints).join(', ')}

${workingMemoryContext ? `\n## Previous Attempts (Validator Feedback)\n\n${workingMemoryContext}\n` : ''}

## Code to Audit

${codeContent}

Analyze this ${recon.language}/${recon.framework} code following the <mindset> procedure above.
For each confirmed exploit, call the report_finding tool with concrete evidence.
If no exploits are constructible, respond with text explaining why.`;

    // Use Opus for adversarial hunter, Sonnet for all others
    const hunterModel = hunterType === 'adversarial' ? MODELS.hunter_adversarial : MODELS.hunter;

    const response = await withRetry(
      () => client.messages.create({
        model: hunterModel,
        max_tokens: 8192,
        system: hunterPrompt,
        messages: [{ role: 'user', content: userMessage }],
        tools: [REPORT_FINDING_TOOL],
        tool_choice: { type: 'auto' },
      }),
      `HUNTER:${hunterType}`
    );

    // Parse tool-use responses: each report_finding call is one finding
    for (const block of response.content) {
      if (block.type === 'tool_use' && block.name === 'report_finding' && block.input) {
        try {
          const raw = block.input as Record<string, any>;
          const finding: HunterFinding = {
            id: raw.id || `${hunterType}-${acceptedFindings.length + rejectedFindings.length + 1}`,
            type: raw.type || hunterType,
            severity: raw.severity || 'medium',
            location: raw.location || { file: 'unknown' },
            evidence: raw.evidence || {},
            brokenAssumption: raw.brokenAssumption || '',
            exploit_path: raw.exploit_path || undefined,
          };
          // Reject findings without real location data
          if (!finding.location.file || finding.location.file === 'unknown') {
            const reason = 'No file location';
            log(`    [run ${runNumber}] Rejected: ${finding.id} — ${reason}`);
            rejectedFindings.push({ finding, reason });
          } else {
            // Enforce concreteness — reject placeholder/hedging language
            const validation = validateFindingConcreteness(finding, { callGraph, fileList });
            if (validation.valid) {
              acceptedFindings.push(finding);
              if (validation.warnings) {
                for (const w of validation.warnings) {
                  log(`    [run ${runNumber}] Warning for ${finding.id}: ${w}`);
                }
              }
            } else {
              log(`    [run ${runNumber}] Rejected ${finding.id}: ${validation.reason}`);
              rejectedFindings.push({ finding, reason: validation.reason || 'concreteness check failed' });
            }
          }
        } catch (e) {
          log(`    [run ${runNumber}] Tool-use parse error in batch ${i + 1}`);
        }
      }
    }

    // Fallback: if no tool_use blocks, try parsing text response as JSON (backward compat)
    if (!response.content.some(b => b.type === 'tool_use')) {
      const textBlock = response.content.find(b => b.type === 'text' && b.text);
      if (textBlock?.text) {
        let text = textBlock.text.trim();
        if (text.startsWith('```')) {
          const lines = text.split('\n');
          lines.shift();
          while (lines.length && lines[lines.length - 1].trim().startsWith('```')) lines.pop();
          text = lines.join('\n');
        }
        if (text.startsWith('[') || text.startsWith('{')) {
          try {
            let parsed: HunterFinding[];
            try {
              parsed = JSON.parse(text) as HunterFinding[];
            } catch {
              const repaired = extractAndRepairJSON(text);
              const obj = JSON.parse(repaired);
              parsed = Array.isArray(obj) ? obj : (obj.findings || [obj]);
            }
            const realFindings = parsed.filter(f => !(f as any).status && f.id && f.location);
            acceptedFindings.push(...realFindings);
          } catch (e) {
            log(`    [run ${runNumber}] JSON fallback parse error in batch ${i + 1}`);
          }
        }
      }
    }

    // Rate limit delay between batches
    if (i < batches.length - 1) {
      await delay();
    }
  }

  return { accepted: acceptedFindings, rejected: rejectedFindings };
}

// Phase 2: Hunt (multi-run with aggregation)
async function runHunter(
  hunterType: HunterType,
  batches: FileContent[][],
  recon: ReconResult,
  client: AnthropicLike,
  protocolMatch: ProtocolMatch,
  callGraph?: CallGraph,
  fileList?: string[],
  hypotheses?: VulnerabilityHypothesis[],
  workingMemoryContext?: string,
  stateDependencies?: StateDependency[],
  unresolvedDependencies?: UnresolvedDependency[],
): Promise<{ accepted: HunterFinding[]; rejected: Array<{ finding: HunterFinding; reason: string }> }> {
  log(`\n[HUNTER:${hunterType}] Starting (${batches.length} batch${batches.length > 1 ? 'es' : ''}, ${HUNTER_RUNS} runs)...`);

  // Map chain to folder name
  const chainFolder = recon.chain === 'stellar' ? 'soroban' : recon.chain;

  // Load hunter prompt — adversarial hunter uses a chain-agnostic prompt like path-hunter
  const promptName = hunterType === 'adversarial'
    ? 'hunters/adversarial'
    : `hunters/${chainFolder}/${hunterType}`;

  const hunterPrompt = await loadPrompt(promptName);
  const allAcceptedFindings: HunterFinding[] = [];
  const allRejectedFindings: Array<{ finding: HunterFinding; reason: string }> = [];

  // Run multiple times to mitigate LLM non-determinism
  for (let run = 1; run <= HUNTER_RUNS; run++) {
    log(`  [HUNTER:${hunterType}] Run ${run}/${HUNTER_RUNS}...`);

    const runResult = await runHunterOnce(hunterType, batches, recon, hunterPrompt, run, client, protocolMatch, callGraph, fileList, hypotheses, workingMemoryContext, stateDependencies, unresolvedDependencies);
    log(`    [run ${run}] Found ${runResult.accepted.length} findings (${runResult.rejected.length} rejected by concreteness check)`);
    allAcceptedFindings.push(...runResult.accepted);
    allRejectedFindings.push(...runResult.rejected);

    // Rate limit delay between runs
    if (run < HUNTER_RUNS) {
      await delay();
    }
  }

  // Deduplicate accepted findings across runs
  const dedupedFindings = deduplicateFindings(allAcceptedFindings);
  log(`[HUNTER:${hunterType}] Total: ${allAcceptedFindings.length} raw → ${dedupedFindings.length} unique`);

  // Log each unique finding
  for (const f of dedupedFindings) {
    log(`    → ${f.id}: ${f.type} (${f.location?.file || 'unknown'})`);
  }

  return { accepted: dedupedFindings, rejected: allRejectedFindings };
}

// Phase 2b: Path Hunter (meta-hunter, runs after pattern hunters)
async function runPathHunter(
  batches: FileContent[][],
  recon: ReconResult,
  client: AnthropicLike,
  protocolMatch: ProtocolMatch,
  callGraph: CallGraph,
  priorFindings: HunterFinding[],
  hypotheses?: VulnerabilityHypothesis[],
  rejectedFindings?: Array<{ finding: HunterFinding; reason: string }>,
  stateDependencies?: StateDependency[],
  unresolvedDependencies?: UnresolvedDependency[],
): Promise<HunterFinding[]> {
  log(`\n[HUNTER:path-hunter] Starting cross-function analysis (${HUNTER_RUNS} runs)...`);

  const pathPrompt = await loadPrompt('hunters/path-hunter');

  // Extract value locations from recon's protocolContext
  const valueLocations = recon.protocolContext?.valueLocations || [];

  // Build prior findings summary for the path hunter
  const priorFindingSummary = priorFindings.map(f => ({
    id: f.id,
    type: f.type,
    location: { file: f.location.file, function: f.location.function },
  }));

  // Build the path hunter preamble (includes call graph, value locations, prior findings)
  const preamble = buildPathHunterPreamble(
    protocolMatch,
    callGraph,
    valueLocations,
    priorFindingSummary,
    hypotheses,
    recon.invariants,
    recon.chain,
    stateDependencies,
    unresolvedDependencies,
  );

  // Build rejected findings context for path hunter
  let rejectedContext = '';
  if (rejectedFindings && rejectedFindings.length > 0) {
    const rejectedItems = rejectedFindings.slice(0, 10).map(rf =>
      `  <rejected id="${rf.finding.id}" type="${rf.finding.type}" file="${rf.finding.location?.file || ''}" function="${rf.finding.location?.function || ''}">
    <reason>${rf.reason.slice(0, 300)}</reason>
  </rejected>`
    ).join('\n');
    rejectedContext = `\n\n<rejected_findings>
  <!-- These findings were REJECTED by the concreteness validator.
       The reasons tell you what defenses or blockages exist.
       Look for paths that BYPASS these defenses, or find different
       vulnerability classes that are not blocked. -->
${rejectedItems}
</rejected_findings>`;
  }

  const allFindings: HunterFinding[] = [];

  for (let run = 1; run <= HUNTER_RUNS; run++) {
    log(`  [HUNTER:path-hunter] Run ${run}/${HUNTER_RUNS}...`);

    const runFindings: HunterFinding[] = [];

    for (let i = 0; i < batches.length; i++) {
      const batch = batches[i];
      if (batches.length > 1) log(`    [run ${run}] Processing batch ${i + 1}/${batches.length}...`);

      let codeContent = '';
      for (const file of batch) {
        codeContent += `\n### ${file.path}\n\`\`\`${recon.language}\n${file.content}\n\`\`\`\n`;
      }

      const userMessage = `${preamble}

## Context

- Chain: ${recon.chain}
- Framework: ${recon.framework}
- Programs: ${recon.programs.map(p => p.name).join(', ')}
- Entry points: ${recon.programs.flatMap(p => p.entryPoints).join(', ')}

## Code to Audit

${codeContent}

Trace cross-function attack paths using the <call_graph> and <state_dependencies> above.
For each confirmed multi-step exploit, call the report_finding tool with concrete evidence.
If no multi-step exploits are constructible, respond with text explaining what paths you checked and why they don't work.${rejectedContext}`;

      const response = await withRetry(
        () => client.messages.create({
          model: MODELS.hunter,
          max_tokens: 8192,
          system: pathPrompt,
          messages: [{ role: 'user', content: userMessage }],
          tools: [REPORT_FINDING_TOOL],
          tool_choice: { type: 'auto' },
        }),
        'HUNTER:path-hunter'
      );

      // Parse tool-use responses
      for (const block of response.content) {
        if (block.type === 'tool_use' && block.name === 'report_finding' && block.input) {
          try {
            const raw = block.input as Record<string, any>;
            const finding: HunterFinding = {
              id: raw.id || `PATH-${runFindings.length + 1}`,
              type: raw.type || 'cross-function-path',
              severity: raw.severity || 'medium',
              location: raw.location || { file: 'unknown' },
              evidence: raw.evidence || {},
              brokenAssumption: raw.brokenAssumption || '',
            };
            if (!finding.location.file || finding.location.file === 'unknown') {
              log(`    [run ${run}] Rejected: ${finding.id} — no file location`);
            } else {
              const fileList = batches.flatMap(b => b.map(f => f.path));
              const concreteCheck = validateFindingConcreteness(finding, { callGraph, fileList });
              if (concreteCheck.valid) {
                runFindings.push(finding);
                if (concreteCheck.warnings) {
                  for (const w of concreteCheck.warnings) {
                    log(`    [run ${run}] Warning for ${finding.id}: ${w}`);
                  }
                }
              } else {
                log(`    [run ${run}] Rejected ${finding.id}: ${concreteCheck.reason}`);
              }
            }
          } catch (e) {
            log(`    [run ${run}] Tool-use parse error in batch ${i + 1}`);
          }
        }
      }

      if (i < batches.length - 1) await delay();
    }

    log(`    [run ${run}] Found ${runFindings.length} findings`);
    allFindings.push(...runFindings);

    if (run < HUNTER_RUNS) await delay();
  }

  const dedupedFindings = deduplicateFindings(allFindings);
  log(`[HUNTER:path-hunter] Total: ${allFindings.length} raw → ${dedupedFindings.length} unique`);
  for (const f of dedupedFindings) {
    log(`    → ${f.id}: ${f.type} (${f.location?.file || 'unknown'})`);
  }

  return dedupedFindings;
}

// Phase 3: Validate (single run)
async function runValidatorOnce(
  finding: HunterFinding,
  hunterType: HunterType,
  allFiles: FileContent[],
  recon: ReconResult,
  validatorPrompt: string,
  client: AnthropicLike,
  protocolMatch: ProtocolMatch,
  callGraph?: CallGraph,
  bountyContext?: BountyContext | null,
): Promise<ValidatorResult> {
  // Get relevant files for this finding's validation
  const relevantFiles: FileContent[] = [];
  const findingFile = allFiles.find(f => f.path === finding.location.file || f.path.endsWith(finding.location.file));
  if (findingFile) relevantFiles.push(findingFile);

  // Add state files and lib.rs
  for (const file of allFiles) {
    if ((file.path.includes('state') || file.path.endsWith('lib.rs')) && !relevantFiles.includes(file)) {
      relevantFiles.push(file);
    }
  }

  // Config-file injection: type definitions, Cargo.toml, error files
  for (const file of allFiles) {
    if (relevantFiles.includes(file)) continue;
    if (file.path.endsWith('types.rs') || file.path.endsWith('types.ts') || file.path.endsWith('types.sol')) {
      relevantFiles.push(file);
    }
    if (file.path.endsWith('Cargo.toml')) {
      relevantFiles.push(file);
    }
    if (file.path.endsWith('errors.rs') || file.path.endsWith('errors.ts')) {
      relevantFiles.push(file);
    }
  }

  let codeContent = '';
  for (const file of relevantFiles) {
    codeContent += `\n### ${file.path}\n\`\`\`${recon.language}\n${file.content}\n\`\`\`\n`;
  }

  // Prepend the compact protocol context for the validator. The not_a_bug
  // list is load-bearing here — the validator must set libraryExclusionApplied
  // when dismissing a finding that matches a not_a_bug rule.
  const validatorContext = buildValidatorContextBlock(protocolMatch);

  // Build compact call graph for validator
  let callGraphBlock = '';
  if (callGraph && callGraph.edges.length > 0) {
    const relevantEdges = callGraph.edges
      .filter(e => e.caller.file === finding.location.file || e.callee.includes(finding.location.function || ''))
      .slice(0, 50);
    if (relevantEdges.length > 0) {
      callGraphBlock = `\n## Call Graph (relevant edges)\n\n<call_graph>\n${relevantEdges.map(e => `  <edge caller="${e.caller.function}" callee="${e.callee}" type="${e.type}" file="${e.caller.file}" line="${e.caller.line}"/>`).join('\n')}\n</call_graph>\n`;
    }
  }

  // Build optional deployment map and bounty context blocks
  const deploymentBlock = recon.deploymentMap ? buildDeploymentMapBlock(recon.deploymentMap) : '';
  const bountyBlock = bountyContext ? buildBountyContextBlock(bountyContext) : '';

  const userMessage = `${validatorContext}
${deploymentBlock ? `\n${deploymentBlock}\n` : ''}${bountyBlock ? `\n${bountyBlock}\n` : ''}
## Finding to Validate

\`\`\`json
${JSON.stringify(finding, null, 2)}
\`\`\`
${callGraphBlock}

## Relevant Code

${codeContent}

## Context

- Chain: ${recon.chain}
- Framework: ${recon.framework}
- Hunter: ${hunterType}

Analyze this finding and determine the verdict. Apply the <protocol_context> above — in particular, if the finding matches any <not_a_bug> item you MUST return verdict=false-positive and set libraryExclusionApplied to the exact matching rule text.${recon.deploymentMap ? ' Check <deployment_map> — findings against <dead_code> contracts are false positives.' : ''}${bountyContext ? ' Apply <bounty_context> exclusion rules — admin-dependent findings are OUT OF SCOPE for the bounty.' : ''} Return ONLY valid JSON.`;

  const response = await withRetry(
    () => client.messages.create({
      model: MODELS.validator,
      max_tokens: 2048,
      system: validatorPrompt,
      messages: [{ role: 'user', content: userMessage }]
    }),
    'VALIDATOR'
  );

  const content = response.content[0];
  if (content.type !== 'text' || !content.text) throw new Error('No text response');

  let text = content.text.trim();
  if (text.startsWith('```')) {
    const lines = text.split('\n');
    lines.shift();
    while (lines.length && lines[lines.length - 1].trim().startsWith('```')) lines.pop();
    text = lines.join('\n');
  }

  return JSON.parse(text) as ValidatorResult;
}

// Phase 3: Validate with majority vote
async function runValidator(
  finding: HunterFinding,
  hunterType: HunterType,
  allFiles: FileContent[],
  recon: ReconResult,
  client: AnthropicLike,
  protocolMatch: ProtocolMatch,
  callGraph?: CallGraph,
  bountyContext?: BountyContext | null,
): Promise<ValidatorResult> {
  log(`  [VALIDATOR] ${finding.id}: ${finding.type}...`);

  const validatorPrompt = await loadPrompt('validator');

  if (VALIDATOR_RUNS <= 1) {
    // Single run (legacy behavior)
    const result = await runValidatorOnce(finding, hunterType, allFiles, recon, validatorPrompt, client, protocolMatch, callGraph, bountyContext);
    log(`  [VALIDATOR] → ${result.verdict} (${result.confidence})`);
    return result;
  }

  // Smart multi-run: only do additional runs if first run is uncertain or confirmed
  const results: ValidatorResult[] = [];

  // Always run first validation
  try {
    const result = await runValidatorOnce(finding, hunterType, allFiles, recon, validatorPrompt, client, protocolMatch, callGraph, bountyContext);
    results.push(result);
    log(`    [run 1] → ${result.verdict} (${result.confidence})`);

    // Skip additional runs if first run is confident AND not a confirmed vulnerability
    const needsMoreRuns = result.confidence < 0.9 || result.verdict === 'confirmed' || result.verdict === 'needs-context';

    if (needsMoreRuns && VALIDATOR_RUNS > 1) {
      for (let run = 2; run <= VALIDATOR_RUNS; run++) {
        await delay();
        try {
          const additionalResult = await runValidatorOnce(finding, hunterType, allFiles, recon, validatorPrompt, client, protocolMatch, callGraph, bountyContext);
          results.push(additionalResult);
          log(`    [run ${run}] → ${additionalResult.verdict} (${additionalResult.confidence})`);
        } catch (e: any) {
          log(`    [run ${run}] Error: ${e.message}`);
        }
      }
    } else if (VALIDATOR_RUNS > 1) {
      log(`    [skipping runs 2-${VALIDATOR_RUNS}] — confident ${result.verdict}`);
    }
  } catch (e: any) {
    log(`    [run 1] Error: ${e.message}`);
    // If first run fails, try remaining runs
    for (let run = 2; run <= VALIDATOR_RUNS; run++) {
      await delay();
      try {
        const result = await runValidatorOnce(finding, hunterType, allFiles, recon, validatorPrompt, client, protocolMatch, callGraph);
        results.push(result);
        log(`    [run ${run}] → ${result.verdict} (${result.confidence})`);
      } catch (e: any) {
        log(`    [run ${run}] Error: ${e.message}`);
      }
    }
  }

  if (results.length === 0) throw new Error('All validator runs failed');

  // ── Evidence-based consensus (not just string voting) ──

  // 1. Extract mitigations from each run for cross-validation
  const allMitigations = results.map(r => r.mitigationsChecked || []);

  // 2. Detect mitigation conflicts: if Run A says "guard present" and Run B says
  //    "guard absent" for the same check, that's a conflict requiring manual review
  const mitigationConflicts: string[] = [];
  const mitigationsByCheck = new Map<string, { results: string[]; locations: string[] }>();

  for (const runMitigations of allMitigations) {
    for (const m of runMitigations) {
      const existing = mitigationsByCheck.get(m.check);
      if (existing) {
        existing.results.push(m.result);
        existing.locations.push(m.location || 'unknown');
      } else {
        mitigationsByCheck.set(m.check, {
          results: [m.result],
          locations: [m.location || 'unknown'],
        });
      }
    }
  }

  for (const [check, data] of mitigationsByCheck) {
    // Detect if some runs say "present"/"found" and others say "not present"/"absent"
    const positive = data.results.filter(r =>
      /present|found|enforced|exists|safe|protected|verified|validated|confirmed|bounded|checked/i.test(r) &&
      !/not present|not found|not enforced|unverified|unvalidated|not confirmed|not bounded|not checked/i.test(r)
    );
    const negative = data.results.filter(r =>
      /not present|not found|not enforced|absent|missing|none|unverified|unvalidated|not confirmed|not bounded|not checked/i.test(r)
    );
    if (positive.length > 0 && negative.length > 0) {
      mitigationConflicts.push(
        `"${check}": ${positive.length} run(s) say present, ${negative.length} say absent`
      );
    }
  }

  // 3. Confidence-weighted verdict scoring
  const verdictScores = new Map<string, { weight: number; count: number }>();
  for (const r of results) {
    const existing = verdictScores.get(r.verdict);
    if (existing) {
      existing.weight += r.confidence;
      existing.count += 1;
    } else {
      verdictScores.set(r.verdict, { weight: r.confidence, count: 1 });
    }
  }

  // Pick verdict with highest confidence-weighted score
  let bestVerdict = results[0].verdict;
  let bestWeight = 0;
  for (const [verdict, scores] of verdictScores) {
    if (scores.weight > bestWeight) {
      bestVerdict = verdict as ValidatorResult['verdict'];
      bestWeight = scores.weight;
    }
  }

  // 4. Check for split verdicts (no clear majority)
  const verdictCount = verdictScores.get(bestVerdict)!.count;
  const isSplit = verdictCount <= results.length / 2; // e.g., 1 out of 3
  const isUnanimous = verdictCount === results.length;

  // 5. Synthesize: merge mitigations from all runs into the best result
  const bestResults = results
    .filter(r => r.verdict === bestVerdict)
    .sort((a, b) => b.confidence - a.confidence);
  const finalResult = { ...bestResults[0] };

  // Merge mitigations: deduplicate by check name, keep the one with a location
  const mergedMitigations = new Map<string, { check: string; result: string; location?: string | null }>();
  for (const r of results) {
    for (const m of (r.mitigationsChecked || [])) {
      const existing = mergedMitigations.get(m.check);
      if (!existing || (m.location && !existing.location)) {
        mergedMitigations.set(m.check, m);
      }
    }
  }
  finalResult.mitigationsChecked = [...mergedMitigations.values()];

  // Preserve libraryExclusionApplied from ANY run that set it — the validator
  // prompt guarantees it's set when not_a_bug triggers false-positive, so
  // even a minority run surfaces the exclusion for the report.
  const exclusionRun = results.find(r => r.libraryExclusionApplied);
  if (exclusionRun) {
    finalResult.libraryExclusionApplied = exclusionRun.libraryExclusionApplied;
  }

  // 6. Detect severity conflicts among same-verdict runs (any verdict, not just confirmed)
  const severityConflict = (() => {
    const sameVerdictRuns = results.filter(r => r.verdict === bestVerdict && r.validatedSeverity);
    if (sameVerdictRuns.length < 2) return null;
    const severities = new Set(sameVerdictRuns.map(r => r.validatedSeverity));
    if (severities.size > 1) {
      return `Severity disagreement among ${bestVerdict} runs: ${[...severities].join(' vs ')}`;
    }
    return null;
  })();

  // 7. If there are mitigation conflicts, split verdict, or severity conflict → flag for manual review
  const hasConflict = mitigationConflicts.length > 0 || isSplit || severityConflict;
  if (hasConflict) {
    const conflictNote = mitigationConflicts.length > 0
      ? `Mitigation conflicts: ${mitigationConflicts.join('; ')}. `
      : '';
    const splitNote = isSplit
      ? `Split verdict (no majority). `
      : '';
    const sevNote = severityConflict
      ? `${severityConflict}. `
      : '';
    finalResult.notes = [
      finalResult.notes || '',
      `[VALIDATOR CONSENSUS WARNING] ${splitNote}${conflictNote}${sevNote}Manual review recommended.`
    ].filter(Boolean).join(' ');

    // Cap confidence on conflicted findings
    finalResult.confidence = Math.min(finalResult.confidence, 0.6);
    log(`  [VALIDATOR] ⚠ ${splitNote}${conflictNote}${sevNote}`);
  }

  // Log the weighted vote with average confidence
  const avgConfidence = results.reduce((sum, r) => sum + r.confidence, 0) / results.length;
  const voteStr = [...verdictScores.entries()]
    .map(([v, s]) => `${v}:${s.count}(w=${s.weight.toFixed(2)})`)
    .join(', ');
  log(`  [VALIDATOR] → ${finalResult.verdict} (${finalResult.confidence}) [votes: ${voteStr}${isUnanimous ? ' unanimous' : ''}, avg=${avgConfidence.toFixed(2)}]`);

  return finalResult;
}

// Generate markdown report
function generateMarkdownReport(report: AuditReport): string {
  const lines: string[] = [];

  lines.push(`# Security Audit Report`);
  lines.push(``);
  lines.push(`**Repository:** \`${report.repo}\``);
  lines.push(`**Date:** ${new Date(report.timestamp).toLocaleDateString()}`);
  lines.push(`**Chain:** ${report.recon.chain} | **Framework:** ${report.recon.framework}`);
  if (report.protocolMatch) {
    lines.push(`**Protocol Match:** ${report.protocolMatch.displayName} (${report.protocolMatch.type}, confidence ${report.protocolMatch.confidence.toFixed(2)})`);
  }
  lines.push(``);
  lines.push(`## Summary`);
  lines.push(``);
  lines.push(`| Category | Count |`);
  lines.push(`|----------|-------|`);
  lines.push(`| Confirmed Vulnerabilities | ${report.summary.confirmed} |`);
  lines.push(`| Design Decisions | ${report.summary.designDecisions} |`);
  lines.push(`| False Positives (filtered) | ${report.summary.falsePositives} |`);
  lines.push(`| Needs Context | ${report.summary.needsContext} |`);
  lines.push(`| Library Exclusions (auditable) | ${report.summary.libraryExclusions} |`);
  lines.push(``);

  // Confirmed findings
  const confirmed = report.findings.filter(f => f.validation.verdict === 'confirmed');
  if (confirmed.length > 0) {
    lines.push(`## Confirmed Vulnerabilities`);
    lines.push(``);

    for (const { finding, validation } of confirmed) {
      lines.push(`### ${finding.id}: ${finding.type}`);
      lines.push(``);
      lines.push(`**Severity:** ${finding.severity.toUpperCase()}`);
      lines.push(`**Location:** \`${finding.location.file}:${finding.location.line || '?'}\``);
      lines.push(`**Confidence:** ${(validation.confidence * 100).toFixed(0)}%`);
      lines.push(``);
      lines.push(`**Description:** ${finding.brokenAssumption}`);
      lines.push(``);

      if (validation.exploitScenario) {
        lines.push(`**Exploit Scenario:**`);
        for (const step of validation.exploitScenario) {
          lines.push(`${step}`);
        }
        lines.push(``);
      }

      if (validation.recommendation) {
        lines.push(`**Recommendation:** ${validation.recommendation}`);
        lines.push(``);
      }

      lines.push(`---`);
      lines.push(``);
    }
  }

  // Library Exclusions — findings dismissed ONLY because they matched a
  // curated not_a_bug rule. Surfacing these lets a human audit the library.
  const libraryExclusions = report.findings.filter(
    f => f.validation.libraryExclusionApplied,
  );
  if (libraryExclusions.length > 0) {
    lines.push(`## Library Exclusions`);
    lines.push(``);
    lines.push(`The following findings were dismissed because they matched a curated \`not_a_bug\` rule from the protocol library. Review these if you suspect the library entry is wrong — a mis-curated exclusion can silently hide real bugs.`);
    lines.push(``);
    for (const { finding, validation } of libraryExclusions) {
      lines.push(`### ${finding.id}: ${finding.type}`);
      lines.push(``);
      lines.push(`**Location:** \`${finding.location.file}:${finding.location.line || '?'}\``);
      lines.push(`**Excluded by rule:** ${validation.libraryExclusionApplied}`);
      lines.push(``);
      lines.push(`**Hunter's broken assumption:** ${finding.brokenAssumption}`);
      lines.push(``);
    }
  }

  // Design decisions
  const designDecisions = report.findings.filter(f => f.validation.verdict === 'design-decision');
  if (designDecisions.length > 0) {
    lines.push(`## Design Decisions`);
    lines.push(``);
    lines.push(`The following patterns were flagged but are intentional design choices:`);
    lines.push(``);

    for (const { finding, validation } of designDecisions) {
      lines.push(`### ${finding.id}: ${finding.type}`);
      lines.push(``);
      lines.push(`**Location:** \`${finding.location.file}:${finding.location.line || '?'}\``);
      lines.push(``);
      lines.push(`**Rationale:** ${validation.notes || finding.brokenAssumption}`);
      lines.push(``);
    }
  }

  // Needs context
  const needsContext = report.findings.filter(f => f.validation.verdict === 'needs-context');
  if (needsContext.length > 0) {
    lines.push(`## Requires Manual Review`);
    lines.push(``);

    for (const { finding, validation } of needsContext) {
      lines.push(`- **${finding.id}** (${finding.location.file}): ${finding.type} - ${validation.notes || 'Insufficient context'}`);
    }
    lines.push(``);
  }

  lines.push(`---`);
  lines.push(`*Generated by Argus Security Scanner*`);

  return lines.join('\n');
}

// ─── Library Synthesis ──────────────────────────────────────────────────────
// When matchProtocol returns confidence < 0.3, the curated library has no entry
// for this target. Rather than running hunters with zero protocol context, we
// ask the LLM to draft a ProtocolEntry from the README and code structure.
// The draft is marked as synthetic and NOT added to the curated library.

/**
 * Load 2-3 curated protocol entries to use as few-shot examples in the
 * synthesis prompt. The model learns the structure, depth, and tone from
 * real entries rather than generating from a generic schema description.
 */
async function loadSynthesisExamples(): Promise<string> {
  const exampleFiles = ['layerzero-v2.json', 'lending-generic.json'];
  const examples: string[] = [];

  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\b/, '/src');
  }
  const protocolDir = resolve(baseDir, 'knowledge/protocols');

  for (const file of exampleFiles) {
    try {
      const raw = await readFile(join(protocolDir, file), 'utf-8');
      const entry = JSON.parse(raw);
      // Strip fingerprint (not needed for synthesis) and citations to save tokens
      const { fingerprint: _fp, _citations: _c, entryPoints: _e, ...rest } = entry;
      examples.push(`<example protocol="${entry.id}">\n${JSON.stringify(rest, null, 2)}\n</example>`);
    } catch {
      // Skip if file not found
    }
  }
  return examples.join('\n\n');
}

async function synthesizeProtocolEntry(
  readmeSnippet: string,
  dependencies: string[],
  topLevelDirs: string[],
  protocolHints: string[],
  client: AnthropicLike,
): Promise<ProtocolEntry | null> {
  try {
    const examples = await loadSynthesisExamples();

    const systemPrompt = `You are a blockchain security researcher analyzing a new protocol that is not in your curated library.

Below are REAL curated protocol entries from the library. Study them carefully — your output must match their structure, specificity, and depth. Pay attention to:
- How trustModel names specific actors and their powers (not vague "admin can do things")
- How invariants are concrete properties (not "be secure" but "A payload identified by (srcEid, sender, receiver, nonce) can never be delivered twice")
- How notABug entries explain WHY the pattern is by design (not just "X is intentional")
- How auditorHeuristics are phrased as actionable checks (not "is it secure?" but "For every lzReceive entry point: trace backwards to confirm nonce consumption is atomic with state change")

${examples}

Now produce a JSON object for the TARGET protocol with EXACTLY these fields:

{
  "id": "<kebab-case-id>-synthetic",
  "displayName": "<Human Name>",
  "type": "<one of: dex, lending, bridge, oracle, nft, dao, token, staking, vault, unknown>",
  "trustModel": "<2-3 sentences naming specific actors, trust assumptions, and compromise consequences — match the depth of the examples above>",
  "invariants": ["<each is a concrete property that MUST hold, phrased like the examples>"],
  "historicalExploitClasses": ["<exploit classes relevant to this protocol type>"],
  "notABug": ["<patterns that are BY DESIGN — each must explain WHY, like the examples>"],
  "auditorHeuristics": ["<actionable checks phrased as 'For every X: confirm Y', like the examples>"]
}

Rules:
- invariants: 3-8 items, each concrete and testable
- notABug: 0-5 items, only include if CONFIDENT — each must explain the design rationale
- auditorHeuristics: 3-6 items, phrased as "For every [entry point/function]: [specific check]"
- trustModel: name the actors, their powers, and what compromise of each means
- Return ONLY the JSON object, no markdown fences, no explanation`;

    const userMessage = `## README
${readmeSnippet || '(no README found)'}

## Dependencies
${dependencies.slice(0, 30).join(', ')}

## Directory Structure
${topLevelDirs.join(', ')}

## Detected Hints
${protocolHints.join(', ') || 'none'}

Produce the protocol entry JSON, matching the quality and specificity of the examples you were shown.`;

    const response = await withRetry(
      () => client.messages.create({
        model: MODELS.recon, // Use Haiku — this is a structured extraction, not deep reasoning
        max_tokens: 2048,
        system: systemPrompt,
        messages: [{ role: 'user', content: userMessage }],
      }),
      'PROFILE-SYNTH'
    );

    const content = response.content[0];
    if (content.type !== 'text' || !content.text) return null;

    let text = content.text.trim();
    if (text.startsWith('```')) {
      const lines = text.split('\n');
      lines.shift();
      while (lines.length && lines[lines.length - 1].trim().startsWith('```')) lines.pop();
      text = lines.join('\n');
    }

    const parsed = JSON.parse(text) as Record<string, any>;

    // Validate and coerce into ProtocolEntry shape
    const entry: ProtocolEntry = {
      id: String(parsed.id || 'unknown-synthetic'),
      displayName: `${String(parsed.displayName || 'Unknown')} [DRAFT — LLM-synthesized, not reviewed]`,
      type: String(parsed.type || 'unknown'),
      fingerprint: {},
      trustModel: String(parsed.trustModel || 'Unknown.'),
      invariants: Array.isArray(parsed.invariants) ? parsed.invariants.map(String) : [],
      historicalExploitClasses: Array.isArray(parsed.historicalExploitClasses)
        ? parsed.historicalExploitClasses.map(String)
        : [],
      notABug: Array.isArray(parsed.notABug) ? parsed.notABug.map(String) : [],
      auditorHeuristics: Array.isArray(parsed.auditorHeuristics)
        ? parsed.auditorHeuristics.map(String)
        : [],
    };

    // Ensure the id ends with -synthetic so it's clearly not curated
    if (!entry.id.endsWith('-synthetic')) {
      entry.id = `${entry.id}-synthetic`;
    }

    return entry;
  } catch (e: any) {
    log(`[SYNTHESIS] Failed to synthesize protocol entry: ${e.message}`);
    return null;
  }
}

// Main orchestrator
export async function audit(
  repoPath: string,
  outputPath?: string,
  options?: {
    client?: AnthropicLike;
    skipDelay?: boolean;
    bountyContext?: BountyContext;
    /** PoC generation options (Feature 5). If present, PoCs are generated for confirmed findings. */
    poc?: {
      rpcUrl: string;
      blockNumber: number;
      chainId: number;
      /** Contract addresses keyed by name (e.g., { vault: "0x...", token: "0x..." }) */
      addresses: Record<string, string>;
    };
  },
): Promise<AuditReport> {
  const client: AnthropicLike = options?.client ?? defaultClient;
  _skipDelay = options?.skipDelay ?? false;
  const bountyContext = options?.bountyContext ?? null;
  const startTime = Date.now();
  log(`\n${'='.repeat(60)}`);
  log(`ARGUS SECURITY AUDIT`);
  log(`Repository: ${repoPath}`);
  log(`${'='.repeat(60)}`);

  // Phase 1: Recon
  const recon = await runRecon(repoPath, client);

  // Rate limit after recon
  await delay();

  // Load all selected files (not batched yet)
  const allSelectedFiles = [...recon.fileSelection.priority1, ...recon.fileSelection.priority2];
  const loadedFiles: FileContent[] = [];
  let rawTotalChars = 0;

  for (const file of allSelectedFiles) {
    try {
      const content = await readFile(join(repoPath, file.path), 'utf-8');
      loadedFiles.push({ path: file.path, content, chars: content.length });
      rawTotalChars += content.length;
    } catch {
      log(`  Warning: Could not load ${file.path}`);
    }
  }

  log(`\n[FILES] Loaded ${loadedFiles.length} files (${rawTotalChars.toLocaleString()} chars)`);

  // Scope filter BEFORE batching — no wasted batch computation on excluded files
  const scopeResult = await filterScope(loadedFiles, repoPath, recon.chain);

  if (scopeResult.excluded.length > 0) {
    log(`[SCOPE FILTER] Excluded ${scopeResult.excluded.length} files:`);
    for (const ex of scopeResult.excluded) {
      log(`  ✗ ${ex.path} — ${ex.reason}`);
    }
  }

  const allFiles = scopeResult.kept;
  const totalChars = allFiles.reduce((sum, f) => sum + f.chars, 0);

  // Batch the filtered files
  const maxCharsPerBatch = MAX_TOKENS_PER_BATCH * CHARS_PER_TOKEN;
  const batches: FileContent[][] = [];
  if (totalChars <= maxCharsPerBatch) {
    batches.push(allFiles);
  } else {
    let currentBatch: FileContent[] = [];
    let currentChars = 0;
    for (const file of allFiles) {
      if (currentChars + file.chars > maxCharsPerBatch && currentBatch.length > 0) {
        batches.push(currentBatch);
        currentBatch = [];
        currentChars = 0;
      }
      currentBatch.push(file);
      currentChars += file.chars;
    }
    if (currentBatch.length > 0) batches.push(currentBatch);
  }

  log(`[FILES] After scope filter: ${allFiles.length} files (${totalChars.toLocaleString()} chars, ${batches.length} batch${batches.length > 1 ? 'es' : ''})`);

  // ─── Protocol Context Injection (Layer 1 + 2 + 3) ─────────────────────────
  // Deterministic grep-based fingerprint → curated protocol library match →
  // XML-tagged preamble injection. The match is built ONCE here and threaded
  // into every hunter and validator call so both sides share the same
  // not_a_bug list and trust model.
  log(`\n[CONTEXT] Extracting deterministic fingerprint...`);
  const deterministicCtx = await extractDeterministic(repoPath, allFiles);
  log(`[CONTEXT]   hints: ${deterministicCtx.protocolHints.join(', ') || 'none'}`);
  log(`[CONTEXT]   deps: ${deterministicCtx.dependencies.slice(0, 6).join(', ')}${deterministicCtx.dependencies.length > 6 ? '...' : ''}`);
  log(`[CONTEXT]   overflow-checks: ${deterministicCtx.buildFlags.overflowChecks}`);
  let protocolMatch = await matchProtocol(deterministicCtx);
  log(`[CONTEXT] Protocol match: ${protocolMatch.entry.id} (confidence=${protocolMatch.confidence.toFixed(2)})`);
  log(`[CONTEXT]   reason: ${protocolMatch.matchReason}`);
  log(`[CONTEXT]   not_a_bug rules: ${protocolMatch.entry.notABug.length}`);
  log(`[CONTEXT]   historical exploits loaded: ${protocolMatch.relevantExploits.length}`);

  // Library synthesis: if no curated entry matched well, ask LLM to draft one
  if (protocolMatch.confidence < 0.3) {
    log(`[SYNTHESIS] Low confidence match — synthesizing protocol entry from README + code...`);
    const syntheticEntry = await synthesizeProtocolEntry(
      deterministicCtx.readmeSnippet || '',
      deterministicCtx.dependencies,
      deterministicCtx.topLevelDirs,
      deterministicCtx.protocolHints,
      client,
    );
    if (syntheticEntry) {
      log(`[SYNTHESIS] Generated: ${syntheticEntry.id} (type=${syntheticEntry.type})`);
      log(`[SYNTHESIS]   invariants: ${syntheticEntry.invariants.length}`);
      log(`[SYNTHESIS]   notABug: ${syntheticEntry.notABug.length}`);
      log(`[SYNTHESIS]   heuristics: ${syntheticEntry.auditorHeuristics.length}`);
      // Replace the match entry with the synthetic one, preserving exploits
      protocolMatch = {
        ...protocolMatch,
        entry: syntheticEntry,
        confidence: 0.2, // Mark as low-confidence synthetic
        matchReason: `${protocolMatch.matchReason}. Augmented with LLM-synthesized protocol context (DRAFT).`,
      };
    } else {
      log(`[SYNTHESIS] Failed — proceeding with generic/unknown context`);
    }
    await delay();
  }

  // ─── Protocol-Aware Scope Correction ──────────────────────────────────
  // The recon LLM chooses file scope heuristically ("peripheral/ = not core"),
  // but the curated protocol profile knows EXACTLY which files are in-scope
  // (from aggressiveSearchAreas).  Force-add any profile-targeted files that
  // recon excluded.  This prevents the Stargate-class bug where recon drops
  // StargateStaking/Treasurer/MultiRewarder despite Immunefi listing them.
  if (protocolMatch.entry.aggressiveSearchAreas && protocolMatch.entry.aggressiveSearchAreas.length > 0) {
    const profileFiles = protocolMatch.entry.aggressiveSearchAreas.map(a => a.file);
    const loadedPaths = new Set(allFiles.map(f => f.path));
    const allRepoPaths = await getAllFiles(repoPath);
    let injectedCount = 0;

    for (const profileFile of profileFiles) {
      // Check if already loaded (exact match or suffix match for nested paths)
      const alreadyLoaded = [...loadedPaths].some(p =>
        p === profileFile || p.endsWith('/' + profileFile) || p.endsWith('\\' + profileFile)
      );
      if (alreadyLoaded) continue;

      // Find the file in the repo — match by filename suffix since profile uses
      // short names like "StargateStaking.sol" but repo has "peripheral/StargateStaking.sol"
      const candidates = allRepoPaths.filter(rp =>
        rp === profileFile || rp.endsWith('/' + profileFile) || rp.endsWith('\\' + profileFile)
      );

      for (const candidate of candidates) {
        if (loadedPaths.has(candidate)) continue;
        try {
          const content = await readFile(join(repoPath, candidate), 'utf-8');
          allFiles.push({ path: candidate, content, chars: content.length });
          loadedPaths.add(candidate);
          injectedCount++;
          log(`  + ${candidate} [profile-scope] — targeted by aggressiveSearchAreas`);
        } catch {
          log(`  Warning: Could not load profile-targeted file ${candidate}`);
        }
      }
    }

    if (injectedCount > 0) {
      log(`[SCOPE] Protocol profile injected ${injectedCount} files that recon excluded`);
      // Rebuild batches with the new files included
      const newTotalChars = allFiles.reduce((sum, f) => sum + f.chars, 0);
      batches.length = 0; // clear existing batches
      if (newTotalChars <= maxCharsPerBatch) {
        batches.push(allFiles);
      } else {
        let currentBatch: FileContent[] = [];
        let currentChars = 0;
        for (const file of allFiles) {
          if (currentChars + file.chars > maxCharsPerBatch && currentBatch.length > 0) {
            batches.push(currentBatch);
            currentBatch = [];
            currentChars = 0;
          }
          currentBatch.push(file);
          currentChars += file.chars;
        }
        if (currentBatch.length > 0) batches.push(currentBatch);
      }
      log(`[SCOPE] Rebatched: ${allFiles.length} files (${newTotalChars.toLocaleString()} chars, ${batches.length} batch${batches.length > 1 ? 'es' : ''})`);
    }
  }

  // ─── Context Expansion (SCALM/PriceSleuth model) ──────────────────────
  // Expand context around selected files using 3-ring hierarchical model.
  // Ring 2: direct call dependencies. Ring 3: cross-function state dependencies.
  log(`\n[CONTEXT] Expanding context via hierarchical dependency tracing...`);
  const expansion = await expandContext(
    allFiles,
    await getAllFiles(repoPath),
    repoPath,
    deterministicCtx.callGraph,
    recon.chain,
  );

  const ring2Count = expansion.rings.find(r => r.ring === 2)?.files.length || 0;
  const ring3Count = expansion.rings.find(r => r.ring === 3)?.files.length || 0;
  const externalWritable = expansion.stateDependencies.filter(d => d.writerIsExternal).length;
  log(`[CONTEXT] Ring 2 (direct deps): ${ring2Count} files`);
  log(`[CONTEXT] Ring 3 (state deps): ${ring3Count} files`);
  log(`[CONTEXT] State manipulation vectors: ${externalWritable} externally writable`);
  if (expansion.unresolvedDependencies.length > 0) {
    log(`[CONTEXT] Unresolved cross-contract deps: ${expansion.unresolvedDependencies.length}`);
    for (const ud of expansion.unresolvedDependencies.slice(0, 5)) {
      log(`  ? ${ud.callExpression} in ${ud.caller.function} — ${ud.assumption.slice(0, 80)}`);
    }
  }

  // Load additional files discovered by context expansion
  for (const af of expansion.additionalFiles) {
    if (!allFiles.some(f => f.path === af.path)) {
      try {
        const content = await readFile(join(repoPath, af.path), 'utf-8');
        allFiles.push({ path: af.path, content, chars: content.length });
        log(`  + ${af.path} [ring ${af.ring}] — ${af.reason}`);
      } catch {
        log(`  Warning: Could not load ${af.path}`);
      }
    }
  }

  // ─── Semantic Detection (Knowdit-inspired) ──────────────────────────────
  // Detect DeFi economic mechanisms in the code and generate vulnerability
  // hypotheses via the semantic-vulnerability graph.
  log(`\n[SEMANTICS] Detecting DeFi economic mechanisms...`);
  await initSemanticGraph();
  const detectedSemantics = detectSemantics(
    allFiles,
    deterministicCtx.protocolHints,
    deterministicCtx.readmeSnippet, // Actual README content for doc-signal matching
  );
  const allHypotheses = generateHypotheses(detectedSemantics);

  // Pre-filter: deterministically remove hypotheses whose blockers exist in the code.
  // This saves tokens and avoids relying on the LLM to check regex signals.
  const codeBlob = allFiles
    .filter(f => /\.(rs|sol|vy|ts|js|move)$/.test(f.path) && !/test|mock|fixture/i.test(f.path))
    .map(f => f.content)
    .join('\n');
  const { unblocked: unblockedHypotheses, blocked: blockedHypotheses } = filterBlockedHypotheses(allHypotheses, codeBlob);

  // Relevance filter: drop hypotheses whose causal link's relevance signals
  // don't match ANY loaded file.  If a link has relevanceSignals and NONE match
  // the loaded code (e.g., Solana PDA patterns in an EVM-only repo), sending
  // it to hunters wastes tokens and produces noise.
  const hypotheses = unblockedHypotheses.filter(h => {
    const signals = h.link.relevanceSignals;
    if (!signals || signals.length === 0) return true; // no guard = always relevant
    for (const sig of signals) {
      try {
        if (new RegExp(sig, 'i').test(codeBlob)) return true;
      } catch { /* skip malformed regex */ }
    }
    return false;
  });
  const irrelevantCount = unblockedHypotheses.length - hypotheses.length;

  if (detectedSemantics.length > 0) {
    log(`[SEMANTICS] Detected ${detectedSemantics.length} semantic(s):`);
    for (const s of detectedSemantics) {
      log(`  ${s.semantic.displayName} (confidence=${s.confidence.toFixed(2)}, signals=${s.matchedSignals.length}/${s.semantic.codeSignals.length})`);
      log(`    files: ${s.matchedFiles.slice(0, 3).join(', ')}${s.matchedFiles.length > 3 ? '...' : ''}`);
    }
    log(`[SEMANTICS] Generated ${allHypotheses.length} hypotheses → ${hypotheses.length} relevant, ${blockedHypotheses.length} blocked, ${irrelevantCount} irrelevant (no signal match in code)`);
    for (const h of hypotheses.slice(0, 5)) {
      log(`  ${h.pattern.displayName} via ${h.semanticName} (confidence=${h.confidence.toFixed(2)})`);
    }
    if (blockedHypotheses.length > 0) {
      log(`[SEMANTICS] Blocked hypotheses (mitigation present in code):`);
      for (const b of blockedHypotheses) {
        log(`  ✗ ${b.hypothesis.pattern.displayName} — blocked by ${b.blockingMechanism}`);
      }
    }
    if (irrelevantCount > 0) {
      const dropped = unblockedHypotheses.filter(h => !hypotheses.includes(h));
      log(`[SEMANTICS] Irrelevant hypotheses (pattern signals not found in loaded code):`);
      for (const h of dropped) {
        log(`  ✗ ${h.pattern.displayName} — no code signals match loaded files`);
      }
    }
  } else {
    log(`[SEMANTICS] No DeFi semantics detected in codebase`);
  }

  // Initialize working memory early — accumulates across ALL hunter runs (not just retry)
  const workingMemory = new WorkingMemory();
  workingMemory.setHypotheses(hypotheses);
  workingMemory.recordBlockedHypotheses(blockedHypotheses);

  // Phase 2: Run hunters sequentially with delays
  const allFindings: Array<{ hunter: HunterType; finding: HunterFinding }> = [];
  const hunterStats: Record<string, number> = {};
  let allConcretenessRejected: Array<{ finding: HunterFinding; reason: string }> = [];

  for (let i = 0; i < recon.hunters.length; i++) {
    const hunterType = recon.hunters[i];
    try {
      // Pass working memory context so each hunter knows what prior hunters found
      const wmContext = workingMemory.renderForHunterContext();
      const result = await runHunter(hunterType, batches, recon, client, protocolMatch, deterministicCtx.callGraph, allFiles.map(f => f.path), hypotheses, wmContext || undefined, expansion.stateDependencies, expansion.unresolvedDependencies);
      hunterStats[hunterType] = result.accepted.length;
      for (const finding of result.accepted) {
        allFindings.push({ hunter: hunterType, finding });
        // Record in working memory so next hunter knows what was found
        workingMemory.confirmedFindings.push({ finding, hunter: hunterType });
        log(`    → ${finding.id}: ${finding.type} (${finding.location.file})`);
      }
      // Collect rejected findings for path hunter feedback
      allConcretenessRejected.push(...result.rejected);
    } catch (e: any) {
      log(`[HUNTER:${hunterType}] Error: ${e.message}`);
      hunterStats[hunterType] = 0;
    }

    // Rate limit between hunters
    if (i < recon.hunters.length - 1) {
      await delay();
    }
  }

  log(`\n[HUNTERS] Pattern hunter summary:`);
  for (const [hunter, count] of Object.entries(hunterStats)) {
    log(`  ${hunter}: ${count} findings`);
  }
  log(`  Total: ${allFindings.length}`);

  // Phase 2b: Adversarial Hunter (Opus) — runs AFTER pattern hunters, receives
  // their findings + hypotheses as context. Reasons backward from profitable
  // outcomes instead of forward from code patterns.
  await delay();
  try {
    log(`\n[HUNTER:adversarial] Starting adversarial reasoning (Opus)...`);
    const adversarialWmContext = workingMemory.renderForHunterContext();
    const adversarialResult = await runHunter(
      'adversarial' as HunterType,
      batches,
      recon,
      client,
      protocolMatch,
      deterministicCtx.callGraph,
      allFiles.map(f => f.path),
      hypotheses,
      adversarialWmContext || undefined,
      expansion.stateDependencies,
      expansion.unresolvedDependencies,
    );
    hunterStats['adversarial'] = adversarialResult.accepted.length;
    for (const finding of adversarialResult.accepted) {
      allFindings.push({ hunter: 'adversarial' as HunterType, finding });
      workingMemory.confirmedFindings.push({ finding, hunter: 'adversarial' as HunterType });
      log(`    → ${finding.id}: ${finding.type} (${finding.location.file})`);
    }
    allConcretenessRejected.push(...adversarialResult.rejected);
    log(`[HUNTER:adversarial] Found ${adversarialResult.accepted.length} findings`);
  } catch (e: any) {
    log(`[HUNTER:adversarial] Error: ${e.message}`);
    hunterStats['adversarial'] = 0;
  }

  // Phase 2c: Path Hunter — runs AFTER all pattern + adversarial hunters, uses their findings
  // plus the call graph to find multi-step attack chains they couldn't see.
  // Also passes rejected findings so path hunter can look for bypasses.
  await delay();
  try {
    const pathFindings = await runPathHunter(
      batches,
      recon,
      client,
      protocolMatch,
      deterministicCtx.callGraph,
      allFindings.map(f => f.finding),
      hypotheses,
      allConcretenessRejected,
      expansion.stateDependencies,
      expansion.unresolvedDependencies,
    );
    hunterStats['path-hunter'] = pathFindings.length;
    for (const finding of pathFindings) {
      allFindings.push({ hunter: 'path-hunter' as HunterType, finding });
    }
    log(`\n[HUNTERS] After path hunter: ${allFindings.length} total findings`);
  } catch (e: any) {
    log(`[HUNTER:path-hunter] Error: ${e.message}`);
    hunterStats['path-hunter'] = 0;
  }

  // Fix 1 + Fix 2: Post-filter — deterministic safe_when enforcement + path resolution
  // Resolve file paths first (Fix 2), then check safe_when rules (Fix 1)
  const rawHunterFindings = allFindings.map(f => f.finding);
  const postFilter = postFilterFindings(rawHunterFindings, allFiles, recon.chain);

  log(`\n[POST-FILTER] ${postFilter.stats.total} findings → ${postFilter.stats.kept} kept, ${postFilter.stats.rejected} rejected`);
  if (postFilter.rejected.length > 0) {
    for (const r of postFilter.rejected) {
      log(`  ✗ ${r.finding.id}: ${r.finding.type} — ${r.reason} [rule: ${r.rule}]`);
    }
  }

  // Rebuild allFindings with only the kept findings (preserving hunter association).
  // Use composite key hunter:id to avoid collision when different hunters emit same ID.
  const keptKeys = new Set(
    allFindings
      .filter(af => postFilter.kept.includes(af.finding))
      .map(af => `${af.hunter}:${af.finding.id}`)
  );
  let filteredFindings = allFindings.filter(af => keptKeys.has(`${af.hunter}:${af.finding.id}`));

  // ─── Consistency Check (SrcVul/VulCoCo 2-tier) ──────────────────────────
  // Group functions by security fingerprint and identify inconsistencies
  // where structurally similar functions have different finding coverage.
  log(`\n[CONSISTENCY] Running cross-function consistency check...`);
  const consistencyResult = await checkConsistency(
    filteredFindings.map(f => ({
      id: f.finding.id,
      type: f.finding.type,
      severity: f.finding.severity,
      location: f.finding.location,
      brokenAssumption: f.finding.brokenAssumption,
      evidence: f.finding.evidence,
    })),
    deterministicCtx.callGraph,
    { files: allFiles },
  );

  log(`[CONSISTENCY] ${consistencyResult.groups.length} fingerprint groups, ${consistencyResult.inconsistencies.length} inconsistencies`);
  if (consistencyResult.inconsistencies.length > 0) {
    for (const inc of consistencyResult.inconsistencies.slice(0, 5)) {
      log(`  ⚠ Group ${inc.fingerprintHash.slice(0, 8)}: ${inc.flagged.length} flagged, ${inc.unflagged.length} unflagged — ${inc.description}`);
      for (const u of inc.unflagged.slice(0, 3)) {
        log(`    Missing: ${u.file}:${u.function}`);
      }
    }
  }

  // Phase 3: Validate each finding with delays
  const validatedFindings: AuditReport['findings'] = [];
  const summary = { confirmed: 0, falsePositives: 0, designDecisions: 0, needsContext: 0, libraryExclusions: 0 };

  // Working memory was initialized before Phase 2 and already contains hunter-phase data.
  // Now the validator phase records confirmed/rejected outcomes with hypothesis tracking.

  log(`\n[VALIDATION] Validating ${filteredFindings.length} findings (${postFilter.stats.rejected} pre-filtered)...`);

  for (let i = 0; i < filteredFindings.length; i++) {
    const { hunter, finding } = filteredFindings[i];
    try {
      const validation = await runValidator(finding, hunter, allFiles, recon, client, protocolMatch, deterministicCtx.callGraph, bountyContext);

      // Feature 2: Exploit path enforcement — confirmed findings require sink_reached
      if (validation.verdict === 'confirmed') {
        const ep = (validation as any).exploitPath;
        if (ep && !ep.sink_reached) {
          log(`  [VALIDATOR] ⚠ Confirmed but exploit path has sink_reached=false — downgrading to needs-context`);
          validation.verdict = 'needs-context';
          validation.notes = (validation.notes || '') + ' [Downgraded: confirmed requires exploitPath with sink_reached=true]';
        }
        // Economic viability check for financial findings
        if (ep?.economic_model?.net_profit) {
          const netProfit = ep.economic_model.net_profit;
          if (/^[-0$]|negligible|negative|zero|none/i.test(netProfit)) {
            log(`  [VALIDATOR] ⚠ Confirmed financial finding with non-positive net profit: "${netProfit}"`);
            validation.notes = (validation.notes || '') + ` [Economic viability warning: net_profit="${netProfit}"]`;
          }
        }
      }

      validatedFindings.push({ hunter, finding, validation });

      // Record validator verdicts — maps findings back to hypotheses automatically
      if (validation.verdict === 'confirmed') {
        workingMemory.recordConfirmation(finding, hunter);
      } else if (validation.verdict === 'false-positive' || validation.verdict === 'design-decision') {
        workingMemory.recordRejection(finding, hunter, validation);
      }

      switch (validation.verdict) {
        case 'confirmed': summary.confirmed++; break;
        case 'false-positive': summary.falsePositives++; break;
        case 'design-decision': summary.designDecisions++; break;
        case 'needs-context': summary.needsContext++; break;
      }
      if (validation.libraryExclusionApplied) summary.libraryExclusions++;
    } catch (e: any) {
      log(`  [VALIDATOR] Error: ${e.message}`);
    }

    // Rate limit between validators
    if (i < filteredFindings.length - 1) {
      await delay();
    }
  }

  // ─── Retry Phase: Re-run hunters with working memory feedback ─────────
  const rejectedCount = workingMemory.rejectedFindings.length;
  const confirmedCount = summary.confirmed;
  const wmContext = workingMemory.renderForHunterContext();

  // Retry whenever there are rejections — rejected findings contain bypass clues
  // that can lead hunters to real vulnerabilities they missed.
  if (rejectedCount > 0 && wmContext) {
    log(`\n[RETRY] ${rejectedCount} findings rejected, ${confirmedCount} confirmed. Running retry with working memory...`);

    // Re-run each hunter type that had rejections, ONE more time, with working memory
    const retryHunterTypes = [...new Set(workingMemory.rejectedFindings.map(rf => rf.hunter))];

    for (const hunterType of retryHunterTypes) {
      try {
        log(`  [RETRY:${hunterType}] Re-running with validator feedback...`);
        // path-hunter is chain-agnostic meta-hunter, use generic prompt
        const promptName = hunterType === 'path-hunter'
          ? 'hunters/path-hunter'
          : `hunters/${recon.chain === 'stellar' ? 'soroban' : recon.chain}/${hunterType}`;
        const hunterPrompt = await loadPrompt(promptName);

        const retryResult = await runHunterOnce(
          hunterType,
          batches,
          recon,
          hunterPrompt,
          -1, // Mark as retry run
          client,
          protocolMatch,
          deterministicCtx.callGraph,
          allFiles.map(f => f.path),
          hypotheses,
          wmContext, // Pass working memory context
          expansion.stateDependencies,
          expansion.unresolvedDependencies,
        );

        if (retryResult.accepted.length > 0) {
          log(`  [RETRY:${hunterType}] Found ${retryResult.accepted.length} new findings with validator feedback`);

          // Validate and add new retry findings
          for (const finding of retryResult.accepted) {
            try {
              const validation = await runValidator(finding, hunterType, allFiles, recon, client, protocolMatch, deterministicCtx.callGraph, bountyContext);
              validatedFindings.push({ hunter: hunterType, finding, validation });

              switch (validation.verdict) {
                case 'confirmed':
                  summary.confirmed++;
                  workingMemory.confirmedFindings.push({ finding, hunter: hunterType });
                  log(`    ✓ RETRY CONFIRMED: ${finding.id}`);
                  break;
                case 'false-positive': summary.falsePositives++; break;
                case 'design-decision': summary.designDecisions++; break;
                case 'needs-context': summary.needsContext++; break;
              }
              if (validation.libraryExclusionApplied) summary.libraryExclusions++;
            } catch (e: any) {
              log(`    [RETRY VALIDATOR] Error: ${e.message}`);
            }
            await delay();
          }
        } else {
          log(`  [RETRY:${hunterType}] No new findings in retry pass`);
        }
      } catch (e: any) {
        log(`  [RETRY:${hunterType}] Error: ${e.message}`);
      }

      await delay();
    }
  }

  // ─── Phase 4 (optional): PoC Generation (Feature 5) ─────────────────
  let pocResults: PoCResult[] | undefined;

  if (options?.poc) {
    log(`\n${'='.repeat(60)}`);
    log('PHASE 4: DYNAMIC PoC GENERATION');
    log(`${'='.repeat(60)}`);

    const forgeVersion = detectFoundry();
    if (!forgeVersion) {
      log('[PoC] Foundry (forge) not found. Skipping PoC generation.');
      log('[PoC] Install: curl -L https://foundry.paradigm.xyz | bash && foundryup');
    } else {
      log(`[PoC] Foundry detected: ${forgeVersion}`);

      // Collect confirmed findings with exploit paths.
      // Cast through unknown because HunterFinding's exploit_path has optional
      // sub-fields while PoCFinding expects them required. The filter guarantees
      // exploit_path exists; any missing sub-fields are handled gracefully by
      // the PoC generator (template uses defaults for undefined values).
      const pocCandidates = validatedFindings
        .filter(f => f.validation.verdict === 'confirmed' && f.finding.exploit_path)
        .map(f => ({
          id: f.finding.id,
          type: f.finding.type,
          severity: f.finding.severity,
          location: f.finding.location,
          evidence: f.finding.evidence,
          brokenAssumption: f.finding.brokenAssumption,
          exploit_path: f.finding.exploit_path!,
        }) as unknown as PoCFinding);

      log(`[PoC] ${pocCandidates.length} confirmed findings with exploit paths`);

      if (pocCandidates.length > 0) {
        const pocConfig: PoCConfig = {
          rpcUrl: options.poc.rpcUrl,
          blockNumber: options.poc.blockNumber,
          chainId: options.poc.chainId,
          workDir: join(repoPath, '.argus-poc'),
          addresses: options.poc.addresses,
          maxIterations: 3,
          forgeTimeout: 120_000,
        };

        pocResults = await generateAllPoCs(pocCandidates, pocConfig, client);

        const successful = pocResults.filter(r => r.success);
        log(`[PoC] ${successful.length}/${pocResults.length} PoCs generated successfully`);

        // Log failure breakdown (ReX taxonomy)
        const failureCategories = pocResults
          .filter(r => !r.success)
          .reduce((acc, r) => {
            const cat = r.failureCategory || 'unknown';
            acc[cat] = (acc[cat] || 0) + 1;
            return acc;
          }, {} as Record<string, number>);

        if (Object.keys(failureCategories).length > 0) {
          log(`[PoC] Failure breakdown: ${Object.entries(failureCategories).map(([k, v]) => `${k}=${v}`).join(', ')}`);
        }
      }
    }
  }

  const duration = ((Date.now() - startTime) / 1000).toFixed(1);

  log(`\n${'='.repeat(60)}`);
  log('AUDIT COMPLETE');
  log(`${'='.repeat(60)}`);
  log(`Duration: ${duration}s`);
  log(`Scope filtered: ${scopeResult.excluded.length} files removed`);
  log(`Raw findings: ${allFindings.length} → Post-filtered: ${postFilter.stats.rejected} rejected → Validated: ${filteredFindings.length}`);
  log(`  Confirmed: ${summary.confirmed}`);
  log(`  Design Decisions: ${summary.designDecisions}`);
  log(`  False Positives: ${summary.falsePositives}`);
  log(`  Needs Context: ${summary.needsContext}`);

  const report: AuditReport = {
    repo: repoPath,
    timestamp: new Date().toISOString(),
    recon,
    protocolMatch: {
      id: protocolMatch.entry.id,
      displayName: protocolMatch.entry.displayName,
      type: protocolMatch.entry.type,
      confidence: protocolMatch.confidence,
      matchReason: protocolMatch.matchReason,
      notABugCount: protocolMatch.entry.notABug.length,
      overflowChecksEnabled: protocolMatch.overflowChecksEnabled,
    },
    findings: validatedFindings,
    summary,
    contextExpansion: {
      ring2Files: expansion.rings.find(r => r.ring === 2)?.files.length || 0,
      ring3Files: expansion.rings.find(r => r.ring === 3)?.files.length || 0,
      stateDependencies: expansion.stateDependencies.length,
      unresolvedDependencies: expansion.unresolvedDependencies.length,
    },
    consistencyWarnings: consistencyResult.inconsistencies.map(inc => ({
      fingerprintHash: inc.fingerprintHash,
      description: inc.description,
      flaggedFunctions: inc.flagged.map(f => `${f.file}:${f.function}`),
      unflaggedFunctions: inc.unflagged.map(f => `${f.file}:${f.function}`),
    })),
    pocResults: pocResults?.map(r => ({
      findingId: r.findingId,
      success: r.success,
      testPath: r.testPath,
      failureReason: r.failureReason,
      failureCategory: r.failureCategory,
      balanceDeltas: r.execution?.balanceDeltas.map(d => ({
        token: d.token,
        symbol: d.symbol,
        delta: d.delta,
      })),
    })),
  };

  // Also create debug report with raw findings + filter stats
  const debugReport = {
    ...report,
    rawFindings: allFindings.map(f => ({ hunter: f.hunter, finding: f.finding })),
    filesLoaded: allFiles.map(f => f.path),
    scopeFilter: {
      excluded: scopeResult.excluded,
      stats: scopeResult.stats,
    },
    postFilter: {
      rejected: postFilter.rejected.map(r => ({
        findingId: r.finding.id,
        type: r.finding.type,
        file: r.finding.location?.file,
        reason: r.reason,
        rule: r.rule,
      })),
      stats: postFilter.stats,
    },
  };

  // Generate markdown
  const markdown = generateMarkdownReport(report);

  // Output
  if (outputPath) {
    await writeFile(outputPath, markdown, 'utf-8');
    // Also save JSON for debugging
    const jsonPath = outputPath.replace(/\.\w+$/, '.json');
    await writeFile(jsonPath, JSON.stringify(debugReport, null, 2), 'utf-8');
    log(`\nReport saved to: ${outputPath}`);
    log(`Debug JSON saved to: ${jsonPath}`);
  } else {
    // Write to stdout
    console.log(markdown);
  }

  return report;
}

// CLI
async function main() {
  const args = process.argv.slice(2);
  let repoPath: string | undefined;
  let outputPath: string | undefined;
  let pocEnabled = false;
  let rpcUrl: string | undefined;
  let forkBlock: number | undefined;
  let chainId: number | undefined;
  let addressesPath: string | undefined;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--output' || args[i] === '-o') {
      outputPath = args[++i];
    } else if (args[i] === '--poc') {
      pocEnabled = true;
    } else if (args[i] === '--rpc-url') {
      rpcUrl = args[++i];
    } else if (args[i] === '--fork-block') {
      forkBlock = parseInt(args[++i], 10);
    } else if (args[i] === '--chain-id') {
      chainId = parseInt(args[++i], 10);
    } else if (args[i] === '--addresses') {
      addressesPath = args[++i];
    } else if (!args[i].startsWith('-')) {
      repoPath = args[i];
    }
  }

  if (!repoPath) {
    log('Usage: argus <repo-path> [--output <file>] [--poc --rpc-url <url> --fork-block <n> --chain-id <n> --addresses <json>]');
    log('');
    log('Examples:');
    log('  argus ./my-contract                              # Audit only');
    log('  argus ./my-contract -o report.md                 # Audit with file output');
    log('  argus ./my-contract --poc \\');
    log('    --rpc-url https://eth-mainnet.g.alchemy.com/v2/KEY \\');
    log('    --fork-block 19000000 \\');
    log('    --chain-id 1 \\');
    log('    --addresses ./addresses.json                   # Audit + PoC generation');
    log('');
    log('PoC flags (all required when --poc is set):');
    log('  --rpc-url      Ethereum JSON-RPC URL for forking');
    log('  --fork-block   Block number to fork at (no default — must be explicit)');
    log('  --chain-id     Chain ID (1=mainnet, 42161=Arbitrum, 10=Optimism)');
    log('  --addresses    Path to JSON file mapping contract names to addresses');
    log('                 Format: { "vault": "0x...", "token": "0x...", ... }');
    process.exit(1);
  }

  const absolutePath = resolve(repoPath);
  if (!existsSync(absolutePath)) {
    log(`Error: Path does not exist: ${absolutePath}`);
    process.exit(1);
  }

  // Build PoC options if enabled
  let pocOptions: { rpcUrl: string; blockNumber: number; chainId: number; addresses: Record<string, string> } | undefined;
  if (pocEnabled) {
    if (!rpcUrl || !forkBlock || !chainId) {
      log('Error: --poc requires --rpc-url, --fork-block, and --chain-id');
      process.exit(1);
    }

    let addresses: Record<string, string> = {};
    if (addressesPath) {
      try {
        const raw = readFileSync(resolve(addressesPath), 'utf-8');
        addresses = JSON.parse(raw);
      } catch (e: unknown) {
        const message = e instanceof Error ? e.message : String(e);
        log(`Error: Failed to read addresses file: ${message}`);
        process.exit(1);
      }
    }

    pocOptions = {
      rpcUrl,
      blockNumber: forkBlock,
      chainId,
      addresses,
    };
  }

  await audit(absolutePath, outputPath, pocOptions ? { poc: pocOptions } : undefined);
}

// Only run CLI when this file is the entry point (not when imported as a module)
const isMainModule = process.argv[1] &&
  (process.argv[1].endsWith('orchestrator.ts') || process.argv[1].endsWith('orchestrator.js'));

if (isMainModule) {
  main().catch(e => {
    log(`Error: ${e.message}`);
    process.exit(1);
  });
}
