/**
 * Roadmap Phase 2b (§2.4–§2.5): phase accounting + provider-health reporting.
 *
 * Covers the deliberate Phase-2 semantics changes:
 *   - falsifier provider refusal   → status 'unassessed' + provider-refusal
 *                                    (NEVER disproved, NEVER validator-error)
 *   - falsifier typed provider err → 'unassessed' + provider-error
 *   - falsifier trace accounting   → disproved counts ONLY real disproofs;
 *                                    errors/unassessed are separate buckets
 *   - PoC provider refusal         → failureCategory 'provider-refusal',
 *                                    never 'reasoning'
 *   - empty hunter output          → outputStatus 'empty-suspicious' (lands in
 *                                    hunterOutputIssues, never reads as clean)
 *   - providerExecution aggregation from the attempt ledger
 *   - markdown Coverage & Provider Health section on degraded runs
 */

import { describe, expect, it, vi, beforeEach } from 'vitest';

import type { AgentCallResult } from '../../src/engine/sdk-client.js';
import { attachProviderFailure, type ProviderFailure } from '../../src/providers/outcomes.js';
import {
  AttemptLedger,
  clearAttemptLedger,
  inferCallPhase,
  setAttemptLedger,
  summarizeAttemptLedger,
  type LogicalCallRecord,
} from '../../src/providers/attempt-ledger.js';
import type {
  CallIntent,
  ProviderAttempt,
  ProviderCallOutcome,
} from '../../src/providers/types.js';
import {
  parseDirectHunterFindings,
  pushFailedHunterResult,
  pushPolicyRefusalHunterResult,
  type HunterOutputIssue,
  type HunterRunResult,
} from '../../src/agents/coordinator.js';
import { falsifyAll, falsifyFinding, type FalsificationContext } from '../../src/verify/falsifier.js';
import { partitionFindings } from '../../src/phases/post-hunt.js';
import { generatePoC, type PoCFinding, type PoCConfig } from '../../src/poc/poc-generator.js';
import { generateMarkdownReport } from '../../src/orchestrator-v2.js';
import { Tracer } from '../../src/trace/tracer.js';
import type { CodebaseProfile, FindingV2 } from '../../src/types/index.js';

// ─── Falsifier harness (LLM call mocked per-test) ────────────────────────────
//
// Same mocking approach as phase1-review-fixes.test.ts: deterministic gates
// run for real; only the model transport is stubbed. `agentCallBehavior` is
// swapped per test.

let agentCallBehavior: (options: { callName: string }) => Promise<AgentCallResult>;

vi.mock('../../src/engine/sdk-client.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../src/engine/sdk-client.js')>();
  return {
    ...original,
    agentCallAuto: vi.fn((options: { callName: string }) => agentCallBehavior(options)),
  };
});

function baseAgentResult(overrides: Partial<AgentCallResult> = {}): AgentCallResult {
  return {
    text: JSON.stringify({
      verdict: 'confirmed',
      notes: 'claim holds against the loaded source bytes',
      mitigationsChecked: [{ check: 'guard search', result: 'no guard present in cited file' }],
    }),
    toolCalls: [],
    costUsd: 0.001,
    usage: { input_tokens: 10, output_tokens: 10 },
    durationMs: 5,
    sessionId: null,
    stopReason: 'end_turn',
    numTurns: 1,
    ...overrides,
  };
}

const VAULT_SOURCE = [
  'contract Vault {',
  '  function withdraw(uint256 amount) external {',
  '    require(amount <= address(this).balance);',
  '    payable(msg.sender).transfer(amount);',
  '  }',
  '}',
].join('\n');

function makeFinding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-2b',
    type: 'reentrancy',
    severity: 'high',
    confidence: 0.6,
    chain: 'evm',
    file: 'src/Vault.sol',
    lines: [2, 4],
    function: 'withdraw',
    codeSnippet: 'function withdraw(uint256 amount) external {',
    description:
      'withdraw performs an external transfer after the balance check and updates no state, letting a receiving contract re-enter and drain the vault balance.',
    brokenAssumption: 'vault assumes withdraw cannot be re-entered by the receiver',
    exploitScenario: [
      'attacker deploys a receiver contract whose fallback re-calls withdraw',
      'attacker calls withdraw and the fallback re-enters before state changes',
    ],
    prerequisites: [],
    recommendation: 'Apply checks-effects-interactions and a reentrancy guard.',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit-2b',
    perspective: 'test',
    ...overrides,
  } as FindingV2;
}

function falsificationCtx(): FalsificationContext {
  return {
    fileContentMap: new Map<string, string>([['src/Vault.sol', VAULT_SOURCE]]),
    invariantProbeResults: [],
    invariantTargets: [],
  };
}

function rootSpan(tracer: Tracer): string {
  return tracer.startSpan('audit', 'root');
}

beforeEach(() => {
  agentCallBehavior = async () => baseAgentResult();
});

// ─── §2.4: falsifier refusal / provider failure accounting ───────────────────

describe('falsifier phase accounting (roadmap §2.4)', () => {
  it('provider refusal → unassessed/provider-refusal, never disproved, never validator-error', async () => {
    agentCallBehavior = async () =>
      baseAgentResult({ stopReason: 'refusal', text: '' });

    const tracer = new Tracer();
    const out = await falsifyFinding(makeFinding(), falsificationCtx(), tracer, rootSpan(tracer));

    expect(out.falsification?.status).toBe('unassessed');
    expect(out.falsification?.unassessedReason).toBe('provider-refusal');
    expect(out.falsification?.survived).toBe(false);
    expect(out.falsification?.reportabilityBlocker).toContain('provider-refusal');

    // Bucket placement: unassessed, NOT disproved, NOT validator-error.
    const partitions = partitionFindings([out]);
    expect(partitions.unassessed).toHaveLength(1);
    expect(partitions.disproved).toHaveLength(0);
    expect(partitions.validatorError).toHaveLength(0);
    expect(partitions.survivedTotal).toHaveLength(0);
  });

  it('typed provider/transport failure → unassessed/provider-error (distinct from refusal)', async () => {
    agentCallBehavior = async () => {
      const failure: ProviderFailure = {
        kind: 'transport',
        provider: 'anthropic',
        model: 'claude-test',
        message: 'socket hang up',
        retryableSameProvider: true,
        fallbackEligible: true,
      };
      throw attachProviderFailure(new Error('socket hang up'), failure);
    };

    const tracer = new Tracer();
    const out = await falsifyFinding(makeFinding(), falsificationCtx(), tracer, rootSpan(tracer));

    expect(out.falsification?.status).toBe('unassessed');
    expect(out.falsification?.unassessedReason).toBe('provider-error');
  });

  it('does not parse a salvaged partial result when the runner recorded a failed call', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    try {
      const failure: ProviderFailure = {
        kind: 'transport',
        provider: 'kimi',
        model: 'kimi-k3',
        message: 'provider interrupted after completed turns',
        retryableSameProvider: false,
        fallbackEligible: false,
      };
      const attempt: ProviderAttempt = {
        attemptId: 'a-partial',
        provider: 'kimi',
        model: 'kimi-k3',
        startedAt: new Date().toISOString(),
        durationMs: 5,
        outcome: 'failed',
        routeReason: 'role-default',
        failure,
        toolEffectsCommitted: true,
      };
      ledger.record({
        callId: 'call_partial',
        callName: 'falsify_F-2b',
        intent: {
          role: 'falsifier',
          providerMode: 'auto',
          modelSource: 'role-default',
          requirements: {},
          sideEffectClass: 'non-idempotent',
        },
        startedAt: new Date().toISOString(),
        durationMs: 5,
        outcome: { kind: 'failed', failure, attempts: [attempt] },
      });

      agentCallBehavior = async () => baseAgentResult({
        stopReason: 'transport_interrupted',
        text: JSON.stringify({ verdict: 'confirmed', notes: 'partial answer must not become a verdict' }),
      });

      const tracer = new Tracer();
      const out = await falsifyFinding(makeFinding(), falsificationCtx(), tracer, rootSpan(tracer));
      expect(out.falsification?.status).toBe('unassessed');
      expect(out.falsification?.unassessedReason).toBe('provider-error');
      expect(out.falsification?.attempts[0]?.evidence).toContain('interrupted after completed turns');
    } finally {
      clearAttemptLedger();
    }
  });

  it('plain runtime error (no provider classification) stays validator-error', async () => {
    agentCallBehavior = async () => {
      throw new Error('unexpected local bug');
    };

    const tracer = new Tracer();
    const out = await falsifyFinding(makeFinding(), falsificationCtx(), tracer, rootSpan(tracer));

    expect(out.falsification?.status).toBe('validator-error');
    expect(out.falsification?.unassessedReason).toBeUndefined();
  });

  it('falsifyAll trace accounting: disproved counts ONLY actual disproofs; unassessed/errors are separate buckets', async () => {
    // Per-finding behavior keyed off the call name:
    //   F-ok       → validator confirms (survived)
    //   F-disprove → validator verdict false-positive (real disproof)
    //   F-refuse   → provider refusal (unassessed)
    //   F-garbage  → unparseable validator output (validator-parse-error)
    agentCallBehavior = async (options) => {
      if (options.callName === 'falsify_F-disprove') {
        return baseAgentResult({
          text: JSON.stringify({ verdict: 'false-positive', notes: 'guard present' }),
        });
      }
      if (options.callName === 'falsify_F-refuse') {
        return baseAgentResult({ stopReason: 'refusal', text: '' });
      }
      if (options.callName === 'falsify_F-garbage') {
        return baseAgentResult({ text: 'this is not json at all' });
      }
      return baseAgentResult();
    };

    const findings = [
      makeFinding({ id: 'F-ok' }),
      makeFinding({ id: 'F-disprove' }),
      makeFinding({ id: 'F-refuse' }),
      makeFinding({ id: 'F-garbage' }),
    ];
    const tracer = new Tracer();
    const results = await falsifyAll(findings, falsificationCtx(), tracer, rootSpan(tracer));

    const byStatus = new Map(results.map((f) => [f.id, f.falsification?.status]));
    // Proof-first mode demotes bare validator agreement to triage (no
    // executable proof attached) — survived either way.
    expect(byStatus.get('F-ok')).toBe('triage');
    expect(byStatus.get('F-disprove')).toBe('disproved');
    expect(byStatus.get('F-refuse')).toBe('unassessed');
    expect(byStatus.get('F-garbage')).toBe('validator-parse-error');

    const falsifySpan = tracer
      .getAllSpans()
      .find((span) => span.name === 'falsify');
    expect(falsifySpan).toBeDefined();
    // §2.4 semantics change: previously disproved = total - survived = 3,
    // folding the refusal and the parse error into the disproved count.
    expect(falsifySpan?.attributes.disproved).toBe(1);
    expect(falsifySpan?.attributes.unassessed).toBe(1);
    expect(falsifySpan?.attributes.validator_issues).toBe(1);
    expect(falsifySpan?.attributes.survived).toBe(1);
    expect(falsifySpan?.attributes.falsification_rate).toBe('25.0%');
  });

  it('empty provider output → validator-parse-error with unassessedReason provider-error', async () => {
    agentCallBehavior = async () => baseAgentResult({ text: '' });

    const tracer = new Tracer();
    const out = await falsifyFinding(makeFinding(), falsificationCtx(), tracer, rootSpan(tracer));

    // Deliberate choice (roadmap §2.4): the legacy 'validator-parse-error'
    // status string is kept for partition/report compatibility, but the
    // underlying cause — a provider-side empty response — is classified so
    // the finding counts with the unassessed accounting downstream.
    expect(out.falsification?.status).toBe('validator-parse-error');
    expect(out.falsification?.unassessedReason).toBe('provider-error');
    const partitions = partitionFindings([out]);
    expect(partitions.validatorParseError).toHaveLength(1);
    expect(partitions.disproved).toHaveLength(0);
  });

  it('falsifyAll counts provider-empty parse errors with unassessed, not validator issues', async () => {
    // F-empty   → provider returned empty text (never assessed)
    // F-garbage → genuinely unparseable model prose (a real parse error)
    agentCallBehavior = async (options) =>
      options.callName === 'falsify_F-empty'
        ? baseAgentResult({ text: '' })
        : baseAgentResult({ text: 'this is not json at all' });

    const findings = [makeFinding({ id: 'F-empty' }), makeFinding({ id: 'F-garbage' })];
    const tracer = new Tracer();
    const results = await falsifyAll(findings, falsificationCtx(), tracer, rootSpan(tracer));

    const byStatus = new Map(results.map((f) => [f.id, f.falsification?.status]));
    expect(byStatus.get('F-empty')).toBe('validator-parse-error');
    expect(byStatus.get('F-garbage')).toBe('validator-parse-error');

    const falsifySpan = tracer.getAllSpans().find((span) => span.name === 'falsify');
    expect(falsifySpan?.attributes.unassessed).toBe(1);
    expect(falsifySpan?.attributes.validator_issues).toBe(1);
    expect(falsifySpan?.attributes.disproved).toBe(0);
  });

  it('unassessed span attempts_count comes from the attempt ledger record', async () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    try {
      const failure: ProviderFailure & { kind: 'policy_refusal' } = {
        kind: 'policy_refusal',
        provider: 'anthropic',
        model: 'claude-test',
        message: 'provider refused the request',
        retryableSameProvider: false,
        fallbackEligible: false,
      };
      const refusedAttempt = (id: string): ProviderAttempt => ({
        attemptId: id,
        provider: 'anthropic',
        model: 'claude-test',
        startedAt: new Date().toISOString(),
        durationMs: 5,
        outcome: 'refused',
        routeReason: 'refusal-fallback:test',
        failure,
        toolEffectsCommitted: false,
      });
      ledger.record({
        callId: 'call_l4',
        callName: 'falsify_F-l4',
        intent: {
          role: 'falsifier',
          providerMode: 'auto',
          modelSource: 'role-default',
          requirements: {},
          sideEffectClass: 'none',
        },
        startedAt: new Date().toISOString(),
        durationMs: 10,
        outcome: { kind: 'refused', failure, attempts: [refusedAttempt('a1'), refusedAttempt('a2')] },
      });

      agentCallBehavior = async () => baseAgentResult({ stopReason: 'refusal', text: '' });
      const tracer = new Tracer();
      const out = await falsifyFinding(makeFinding({ id: 'F-l4' }), falsificationCtx(), tracer, rootSpan(tracer));
      expect(out.falsification?.status).toBe('unassessed');

      const span = tracer
        .getAllSpans()
        .find((s) => s.attributes.unassessed_reason === 'provider-refusal');
      expect(span?.attributes.attempts_count).toBe(2);
    } finally {
      clearAttemptLedger();
    }
  });
});

// ─── §2.4: PoC refusal accounting ────────────────────────────────────────────

describe('PoC phase accounting (roadmap §2.4)', () => {
  const pocFinding: PoCFinding = {
    id: 'F-poc',
    type: 'reentrancy',
    severity: 'high',
    location: { file: 'src/Vault.sol', line: 2, function: 'withdraw' },
    evidence: { description: 'reentrant withdraw drains the vault' },
    brokenAssumption: 'vault assumes withdraw cannot be re-entered',
    exploit_path: {
      entry_point: 'src/Vault.sol:withdraw',
      data_flow: [{
        step: 1,
        function_signature: 'withdraw(uint256)',
        location: 'src/Vault.sol:2',
        attacker_control: 'full',
        state_change: 'vault balance drained',
      }],
      sink_reached: true,
      sink_operation: 'external transfer of vault balance',
      attacker_control_at_sink: 'full',
      path_broken_at: null,
      economic_model: null,
    },
  };

  const pocConfig: PoCConfig = {
    rpcUrl: 'http://localhost:8545',
    blockNumber: 1,
    chainId: 1,
    addresses: {},
    workDir: '/tmp/argus-2b-poc-test',
  };

  function refusalClient() {
    return {
      messages: {
        create: async () => {
          throw attachProviderFailure(
            new Error('request was refused by the model provider'),
            {
              kind: 'policy_refusal',
              provider: 'anthropic',
              model: 'claude-test',
              message: 'request was refused by the model provider',
              retryableSameProvider: false,
              fallbackEligible: false,
            } satisfies ProviderFailure,
          );
        },
      },
    };
  }

  it('provider refusal during PoC generation → failureCategory provider-refusal, never reasoning', async () => {
    const result = await generatePoC(pocFinding, pocConfig, refusalClient() as never);

    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('provider-refusal');
    expect(result.failureReason).toContain('refused');
  });

  it('non-refusal LLM failure keeps the reasoning bucket', async () => {
    const client = {
      messages: {
        create: async () => {
          throw new Error('model produced gibberish');
        },
      },
    };
    const result = await generatePoC(pocFinding, pocConfig, client as never);

    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('reasoning');
  });

  it('typed provider failure during PoC generation stays a provider error', async () => {
    const client = {
      messages: {
        create: async () => {
          throw attachProviderFailure(new Error('synthetic transport interruption'), {
            kind: 'transport',
            provider: 'kimi',
            model: 'k3',
            message: 'synthetic transport interruption',
            retryableSameProvider: true,
            fallbackEligible: true,
          } satisfies ProviderFailure);
        },
      },
    };
    const result = await generatePoC(pocFinding, pocConfig, client as never);

    expect(result.success).toBe(false);
    expect(result.failureCategory).toBe('provider-error');
    expect(result.failureReason).toContain('LLM generation failed');
  });
});

// ─── §2.4: hunter empty-output classification ────────────────────────────────

describe('hunter empty-output classification (roadmap §2.4)', () => {
  it('empty text + stopReason stop + zero tool calls → empty-suspicious (NEVER ok)', () => {
    const parsed = parseDirectHunterFindings('', 'access-control', {
      stopReason: 'stop',
      outputTokens: 12,
      toolCalls: 0,
    });
    expect(parsed.outputStatus).toBe('empty-suspicious');
    expect(parsed.findings).toEqual([]);
    expect(parsed.normalizationWarnings[0]).toContain('empty text');
  });

  it('whitespace-only text with null stopReason → empty-suspicious', () => {
    const parsed = parseDirectHunterFindings('   \n  ', 'logic', {
      stopReason: null,
      outputTokens: 0,
      toolCalls: 0,
    });
    expect(parsed.outputStatus).toBe('empty-suspicious');
  });

  it('empty output from truncation stays truncated (not empty-suspicious)', () => {
    const parsed = parseDirectHunterFindings('', 'logic', {
      stopReason: 'max_tokens',
      outputTokens: 4096,
      toolCalls: 0,
    });
    expect(parsed.outputStatus).toBe('truncated');
  });

  it('transport-interrupted partial output remains visible but degrades lane coverage', () => {
    const parsed = parseDirectHunterFindings(
      JSON.stringify({ findings: [], candidates: [] }),
      'logic',
      { stopReason: 'transport_interrupted', outputTokens: 20, toolCalls: 1 },
    );
    expect(parsed.outputStatus).toBe('provider-failure');
    expect(parsed.normalizationWarnings.join(' ')).toContain('interrupted');

    const empty = parseDirectHunterFindings('', 'logic', {
      stopReason: 'transport_interrupted', outputTokens: 0, toolCalls: 1,
    });
    expect(empty.outputStatus).toBe('provider-failure');
  });

  it('empty text with stop_sequence is suspicious and max_turns is truncated', () => {
    for (const stopReason of ['stop_sequence', 'max_turns']) {
      const parsed = parseDirectHunterFindings('', 'logic', {
        stopReason,
        outputTokens: 10,
        toolCalls: 0,
      });
      expect(parsed.outputStatus).toBe(stopReason === 'max_turns' ? 'truncated' : 'empty-suspicious');
    }
  });

  it('refusal banner still classifies as policy-refusal', () => {
    const parsed = parseDirectHunterFindings(
      'This content cannot be shown',
      'logic',
      { stopReason: 'refusal', outputTokens: 0, toolCalls: 0 },
    );
    expect(parsed.outputStatus).toBe('policy-refusal');
  });

  it('valid JSON output still parses as ok', () => {
    const parsed = parseDirectHunterFindings(
      JSON.stringify({ findings: [], candidates: [] }),
      'logic',
      { stopReason: 'stop', outputTokens: 50, toolCalls: 0 },
    );
    expect(parsed.outputStatus).toBe('ok');
  });

  it('parseable JSON without the required findings collection is never clean', () => {
    for (const text of ['{}', '"unexpected scalar"']) {
      const parsed = parseDirectHunterFindings(text, 'logic', {
        stopReason: 'stop', outputTokens: 10, toolCalls: 0,
      });
      expect(parsed.outputStatus).toBe('parse-failed');
      expect(parsed.normalizationWarnings.join(' ')).toContain('required findings array');
    }
  });

  it('an invalid optional candidates collection degrades otherwise clean JSON', () => {
    const parsed = parseDirectHunterFindings(
      JSON.stringify({ findings: [], candidates: 'none' }),
      'logic',
      { stopReason: 'stop', outputTokens: 10, toolCalls: 0 },
    );
    expect(parsed.outputStatus).toBe('partial-invalid');
    expect(parsed.invalidCandidates).toBe(1);
  });
});

// ─── §2.5: providerExecution aggregation ─────────────────────────────────────

describe('providerExecution aggregation (roadmap §2.5)', () => {
  const intent: CallIntent = {
    role: 'hunter',
    providerMode: 'auto',
    modelSource: 'role-default',
    requirements: {},
    sideEffectClass: 'none',
  };

  function attempt(overrides: Partial<ProviderAttempt>): ProviderAttempt {
    return {
      attemptId: 'a1',
      provider: 'anthropic',
      model: 'claude-test',
      startedAt: new Date().toISOString(),
      durationMs: 5,
      outcome: 'completed',
      routeReason: 'role-default',
      toolEffectsCommitted: false,
      ...overrides,
    };
  }

  function record(
    callName: string,
    outcome: ProviderCallOutcome,
    role: CallIntent['role'] = 'hunter',
  ): LogicalCallRecord {
    return {
      callId: `call_${callName}`,
      callName,
      intent: { ...intent, role },
      startedAt: new Date().toISOString(),
      durationMs: 10,
      outcome,
    };
  }

  const policyRefusal: ProviderFailure = {
    kind: 'policy_refusal',
    provider: 'anthropic',
    model: 'claude-test',
    message: 'refused',
    retryableSameProvider: false,
    fallbackEligible: false,
  };

  it('aggregates a synthetic ledger: outcomes, retries, fallback, byProvider, byPhase, failuresByKind', () => {
    const ledger = new AttemptLedger();

    // 1. recon completed on first attempt.
    ledger.record(record('recon', {
      kind: 'completed',
      result: {} as never,
      attempts: [attempt({})],
    }, 'recon'));

    // 2. hunter call refused terminally.
    ledger.record(record('hunter_logic_round1_b0', {
      kind: 'refused',
      failure: policyRefusal as ProviderFailure & { kind: 'policy_refusal' },
      attempts: [attempt({ outcome: 'refused', failure: policyRefusal })],
    }));

    // 3. hunter call completed after a transport failure on anthropic and a
    //    fallback to openai → retried + fallbackSucceeded.
    const transportFailure: ProviderFailure = {
      kind: 'transport',
      provider: 'anthropic',
      model: 'claude-test',
      message: 'ECONNRESET',
      retryableSameProvider: true,
      fallbackEligible: true,
    };
    ledger.record(record('hunter_reentrancy_round1_b0', {
      kind: 'completed',
      result: {} as never,
      attempts: [
        attempt({ attemptId: 'a1', outcome: 'failed', failure: transportFailure }),
        attempt({ attemptId: 'a2', provider: 'openai', outcome: 'completed' }),
      ],
    }));

    // 4. falsifier call failed terminally after two same-provider attempts.
    const rateLimit: ProviderFailure = {
      kind: 'rate_limit',
      provider: 'anthropic',
      model: 'claude-test',
      message: '429',
      retryableSameProvider: true,
      fallbackEligible: true,
    };
    ledger.record(record('falsify_F-1', {
      kind: 'failed',
      failure: rateLimit,
      attempts: [
        attempt({ attemptId: 'a1', outcome: 'failed', failure: rateLimit }),
        attempt({ attemptId: 'a2', outcome: 'failed', failure: rateLimit }),
      ],
    }, 'falsifier'));

    // 5. protocol-synthesis refused (recon role, finer phase name).
    ledger.record(record('protocol-synthesis', {
      kind: 'refused',
      failure: policyRefusal as ProviderFailure & { kind: 'policy_refusal' },
      attempts: [attempt({ outcome: 'refused', failure: policyRefusal })],
    }, 'recon'));

    const summary = summarizeAttemptLedger(ledger);

    expect(summary.calls).toBe(5);
    expect(summary.attempts).toBe(7);
    expect(summary.completed).toBe(2);
    expect(summary.refused).toBe(2);
    expect(summary.failed).toBe(1);
    expect(summary.retried).toBe(2); // calls 3 and 4 had >1 attempt
    expect(summary.fallbackSucceeded).toBe(1); // call 3 recovered on openai
    expect(summary.logicalCalls[2].attempts.map((entry) => entry.decision)).toEqual([
      { action: 'fallback-selected', cause: 'transport' },
      { action: 'completed' },
    ]);
    expect(summary.logicalCalls[3].attempts.map((entry) => entry.decision)).toEqual([
      { action: 'retry-same-provider', cause: 'rate_limit' },
      { action: 'failed-terminal', cause: 'rate_limit' },
    ]);

    expect(summary.failuresByKind).toEqual({
      policy_refusal: 2,
      transport: 1,
      rate_limit: 2,
    });

    // byPhase: recon 1, protocol-synthesis 1, hunter 2, falsifier 1.
    expect(summary.byPhase.recon).toMatchObject({ calls: 1, completed: 1 });
    expect(summary.byPhase['protocol-synthesis']).toMatchObject({ calls: 1, refused: 1 });
    expect(summary.byPhase.hunter).toMatchObject({ calls: 2, completed: 1, refused: 1 });
    expect(summary.byPhase.falsifier).toMatchObject({ calls: 1, failed: 1 });

    // byProvider is attempt-based: fallback/retry failures stay attributed to
    // the provider that physically received them.
    expect(summary.byProvider.anthropic).toMatchObject({ calls: 5, attempts: 6, completed: 1, refused: 2, failed: 3 });
    expect(summary.byProvider.openai).toMatchObject({ calls: 1, completed: 1 });
  });

  it('returns an empty-shaped summary for a null ledger', () => {
    const summary = summarizeAttemptLedger(null);
    expect(summary.calls).toBe(0);
    expect(summary.byProvider).toEqual({});
    expect(summary.byPhase).toEqual({});
    expect(summary.failuresByKind).toEqual({});
  });

  it('sums priced attempts across all phases and exposes unpriced attempts', () => {
    const ledger = new AttemptLedger();
    ledger.record(record('hunter_logic_round1_b0', {
      kind: 'completed',
      result: {} as never,
      attempts: [
        attempt({ attemptId: 'a1', costUsd: 0.12 }),
        attempt({ attemptId: 'a2', provider: 'openai', costUsd: 0.34 }),
        attempt({ attemptId: 'a3' }),
      ],
    }));

    expect(summarizeAttemptLedger(ledger)).toMatchObject({
      knownCostUsd: 0.46,
      unpricedAttempts: 1,
    });
  });

  it('keeps pre-route capability failures visible with zero physical attempts', () => {
    const ledger = new AttemptLedger();
    const capabilityFailure: ProviderFailure = {
      kind: 'capability_mismatch',
      provider: 'openai',
      model: 'claude-only-model',
      message: 'unsupported model',
      retryableSameProvider: false,
      fallbackEligible: false,
    };
    ledger.record(record('hunter_preflight', {
      kind: 'failed',
      failure: capabilityFailure,
      attempts: [],
    }));

    const summary = summarizeAttemptLedger(ledger);
    expect(summary).toMatchObject({ calls: 1, attempts: 0, failed: 1 });
    expect(summary.byProvider.openai).toEqual({
      calls: 1,
      attempts: 0,
      completed: 0,
      refused: 0,
      failed: 1,
    });
    expect(summary.byPhase.hunter.failed).toBe(1);
    expect(summary.failuresByKind.capability_mismatch).toBe(1);
  });

  it('infers phases from call names', () => {
    expect(inferCallPhase('recon', 'recon')).toBe('recon');
    expect(inferCallPhase('protocol-synthesis', 'recon')).toBe('protocol-synthesis');
    expect(inferCallPhase('hunter_logic_round1_b0', 'hunter')).toBe('hunter');
    expect(inferCallPhase('targeted_chain-hunter_2', 'hunter')).toBe('hunter');
    expect(inferCallPhase('falsify_F-1', 'falsifier')).toBe('falsifier');
    expect(inferCallPhase('poc_generation', 'hunter')).toBe('poc');
    // Word-boundary-safe 'valid': validator-named calls still map to the
    // falsifier phase, but 'invalidate-cache' must NOT match 'valid'.
    expect(inferCallPhase('validator_verdict', 'validator')).toBe('falsifier');
    expect(inferCallPhase('invalidate-cache', 'hunter')).toBe('other');
    // Deliberate change (review fix): unknown call names bucket as 'other'
    // instead of silently inheriting the intent role (which defaults to
    // 'hunter' upstream and hides attribution mistakes).
    expect(inferCallPhase('mystery-call', 'validator')).toBe('other');
  });
});

// ─── §2.5: markdown coverage section ─────────────────────────────────────────

describe('markdown coverage section (roadmap §2.5)', () => {
  const profile = {
    chain: 'evm',
    language: 'solidity',
    entryPoints: [],
  } as unknown as CodebaseProfile;

  function degradedExecution(): ReturnType<typeof summarizeAttemptLedger> {
    const ledger = new AttemptLedger();
    const refusal: ProviderFailure = {
      kind: 'policy_refusal',
      provider: 'anthropic',
      model: 'claude-test',
      message: 'refused',
      retryableSameProvider: false,
      fallbackEligible: false,
    };
    ledger.record({
      callId: 'call_h',
      callName: 'hunter_logic_round1_b0',
      intent: {
        role: 'hunter',
        providerMode: 'auto',
        modelSource: 'role-default',
        requirements: {},
        sideEffectClass: 'none',
      },
      startedAt: new Date().toISOString(),
      durationMs: 10,
      outcome: {
        kind: 'refused',
        failure: refusal as ProviderFailure & { kind: 'policy_refusal' },
        attempts: [{
          attemptId: 'a1',
          provider: 'anthropic',
          model: 'claude-test',
          startedAt: new Date().toISOString(),
          durationMs: 10,
          outcome: 'refused',
          routeReason: 'role-default',
          failure: refusal,
          toolEffectsCommitted: false,
        }],
      },
    });
    return summarizeAttemptLedger(ledger, {
      defaultProvider: 'anthropic',
      refusalFallbackProvider: 'codex',
    });
  }

  it('renders Coverage & Provider Health when provider calls were refused/failed', () => {
    const markdown = generateMarkdownReport(
      'audit-degraded',
      '/tmp/repo',
      [],
      profile,
      0,
      [],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [], outOfScope: [] },
      { execution: degradedExecution(), hunterOutputIssues: [] },
    );

    expect(markdown).toContain('## Coverage & Provider Health');
    expect(markdown).toContain('degraded coverage');
    expect(markdown).toContain('1 refused');
    expect(markdown).toContain('policy_refusal×1');
    expect(markdown).toContain('refusal fallback=codex');
    expect(markdown).toContain('Degraded phases');
    expect(markdown).toContain('hunter (1 refused, 0 failed of 1 call(s))');
  });

  it('renders the section on hunter output issues alone, listing the lane', () => {
    const markdown = generateMarkdownReport(
      'audit-hunter-gap',
      '/tmp/repo',
      [],
      profile,
      0,
      [],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [], outOfScope: [] },
      {
        execution: summarizeAttemptLedger(null),
        hunterOutputIssues: [{
          hunter: 'access-control',
          round: 1,
          batch: 0,
          model: 'claude-test',
          outputStatus: 'empty-suspicious',
          invalidCandidates: 0,
          normalizationWarnings: ['output: provider returned empty text'],
          rawOutputChars: 0,
        }],
      },
    );

    expect(markdown).toContain('## Coverage & Provider Health');
    expect(markdown).toContain('Hunter coverage gaps (1)');
    expect(markdown).toContain('access-control');
    expect(markdown).toContain('empty-suspicious');
  });

  it('renders the falsifier gap and protocol degradation notes', () => {
    const unassessedFinding = makeFinding({
      id: 'F-unassessed',
      falsification: {
        finding_id: 'F-unassessed',
        trace_id: '',
        survived: false,
        status: 'unassessed',
        unassessedReason: 'provider-refusal',
        attempts: [],
      },
    } as Partial<FindingV2>);

    const markdown = generateMarkdownReport(
      'audit-unassessed',
      '/tmp/repo',
      [unassessedFinding],
      profile,
      1,
      [],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [], outOfScope: [] },
      {
        execution: summarizeAttemptLedger(null),
        hunterOutputIssues: [],
        protocolContextDegraded: true,
      },
    );

    expect(markdown).toContain('## Coverage & Provider Health');
    expect(markdown).toContain('Falsifier coverage gap');
    expect(markdown).toContain('F-unassessed');
    expect(markdown).toContain('provider-refusal');
    expect(markdown).toContain('Protocol context degraded');
    expect(markdown).toContain('## Unassessed — Provider Refusal/Failure (1)');
  });

  it('omits the section entirely on a clean run — and a clean run reads clean', () => {
    const markdown = generateMarkdownReport(
      'audit-clean',
      '/tmp/repo',
      [],
      profile,
      0,
      [],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [], outOfScope: [] },
      { execution: summarizeAttemptLedger(null), hunterOutputIssues: [] },
    );

    expect(markdown).not.toContain('Coverage & Provider Health');
  });
});

// ─── §2.4: hunter failure result metadata ────────────────────────────────────

describe('hunter failure result metadata (roadmap §2.4)', () => {
  function ledgerRecordFor(callName: string, outcome: ProviderCallOutcome): LogicalCallRecord {
    return {
      callId: `call_${callName}`,
      callName,
      intent: {
        role: 'hunter',
        providerMode: 'auto',
        modelSource: 'role-default',
        requirements: {},
        sideEffectClass: 'none',
      },
      startedAt: new Date().toISOString(),
      durationMs: 123,
      outcome,
    };
  }

  it('non-refusal failure keeps provider/kind/attempts and lands in hunterOutputIssues', () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    try {
      const failure: ProviderFailure = {
        kind: 'overloaded',
        provider: 'openai',
        model: 'gpt-5',
        message: '529 overloaded',
        retryableSameProvider: true,
        fallbackEligible: true,
      };
      ledger.record(ledgerRecordFor('hunter_logic_round1_b0', {
        kind: 'failed',
        failure,
        attempts: [{
          attemptId: 'a1',
          provider: 'openai',
          model: 'gpt-5',
          startedAt: new Date().toISOString(),
          durationMs: 123,
          outcome: 'failed',
          routeReason: 'role-default',
          failure,
          costUsd: 0.17,
          toolEffectsCommitted: false,
        }],
      }));

      const results: HunterRunResult[] = [];
      const issues: HunterOutputIssue[] = [];
      pushFailedHunterResult(results, issues, {
        hunter: 'logic',
        round: 1,
        batch: 0,
        reason: attachProviderFailure(new Error('529 overloaded'), failure),
        callName: 'hunter_logic_round1_b0',
        error: 'boom',
      });

      expect(results[0]).toMatchObject({
        hunter: 'logic',
        model: 'gpt-5',
        provider: 'openai',
        failureKind: 'overloaded',
        attemptCount: 1,
        durationMs: 123,
        costUsd: 0.17,
        outputStatus: 'provider-failure',
        error: 'boom',
      });
      // The lane must surface in Coverage & Provider Health.
      expect(issues[0]).toMatchObject({
        hunter: 'logic',
        outputStatus: 'provider-failure',
        provider: 'openai',
        failureKind: 'overloaded',
        attemptCount: 1,
      });
    } finally {
      clearAttemptLedger();
    }
  });

  it('policy-refusal lane surfaces cost from the ledger attempt instead of a hardcoded 0', () => {
    const ledger = new AttemptLedger();
    setAttemptLedger(ledger);
    try {
      const refusal: ProviderFailure = {
        kind: 'policy_refusal',
        provider: 'anthropic',
        model: 'claude-test',
        message: 'refused',
        retryableSameProvider: false,
        fallbackEligible: false,
      };
      ledger.record(ledgerRecordFor('hunter_logic_round1_b0', {
        kind: 'refused',
        failure: refusal as ProviderFailure & { kind: 'policy_refusal' },
        attempts: [{
          attemptId: 'a1',
          provider: 'anthropic',
          model: 'claude-test',
          startedAt: new Date().toISOString(),
          durationMs: 55,
          outcome: 'refused',
          routeReason: 'role-default',
          failure: refusal,
          costUsd: 0.42,
          toolEffectsCommitted: false,
        }],
      }));

      const results: HunterRunResult[] = [];
      const issues: HunterOutputIssue[] = [];
      pushPolicyRefusalHunterResult(results, issues, {
        hunter: 'logic',
        round: 1,
        batch: 0,
        reason: attachProviderFailure(new Error('refused'), refusal),
        callName: 'hunter_logic_round1_b0',
      });

      expect(results[0].costUsd).toBe(0.42);
      expect(results[0].provider).toBe('anthropic');
      expect(results[0].attemptCount).toBe(1);
      expect(results[0].durationMs).toBe(123);
      expect(issues[0].outputStatus).toBe('policy-refusal');
    } finally {
      clearAttemptLedger();
    }
  });
});
