import { describe, expect, it } from 'vitest';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import { classifyProbeFailure, verifyInvariantProbeExecution, type ExecutionProbeResult } from '../../src/verify/execution.js';

function plan(): InvariantProbePlan {
  return {
    id: 'fresh-synthetic-proof', kind: 'profile-provided', runner: 'foundry',
    command: ['forge', 'test', '--match-path', 'test/Fixture.t.sol'],
    targetIds: ['synthetic-target'], confidence: 1, reason: 'fixture', source: 'profile',
    executable: true, artifactKind: 'executable-test',
    binding: {
      targetIds: ['synthetic-target'], targetFiles: ['src/Fixture.sol'], claimIds: [], findingIds: [],
      expectedTests: ['test_property'], assertionIds: ['ARGUS_ASSERT_PROPERTY'], polarity: 'failure-proves-violation',
    },
  };
}

function output(tests: Record<string, unknown>): string {
  return JSON.stringify({ 'test/Fixture.t.sol:FixtureTest': { test_results: tests } });
}

function execution(stdout: string, stderr = ''): ExecutionProbeResult {
  return { tool: 'forge', command: plan().command, status: 'failed', durationMs: 1, stdout, stderr };
}

describe('structured invariant failure attribution', () => {
  it('accepts an expected failing test with its own bound assertion reason', () => {
    const result = execution(output({ 'test_property()': { status: 'Failure', reason: 'ARGUS_ASSERT_PROPERTY assertion failed' } }));
    expect(classifyProbeFailure(result)).toBe('proof-failure');
    expect(verifyInvariantProbeExecution(plan(), result)).toMatchObject({ identityVerified: true, verdict: 'claim-supported' });
  });

  it.each([
    ['passed expected test and unrelated failure', output({
      'test_property()': { status: 'Success', reason: null, decoded_logs: ['ARGUS_ASSERT_PROPERTY'] },
      'test_other()': { status: 'Failure', reason: 'ARGUS_ASSERT_PROPERTY assertion failed' },
    })],
    ['assertion marker only in failed test logs', output({
      'test_property()': { status: 'Failure', reason: 'unrelated failure', decoded_logs: ['ARGUS_ASSERT_PROPERTY'] },
    })],
    ['test marker only in another test reason', output({
      'test_other()': { status: 'Failure', reason: 'test_property ARGUS_ASSERT_PROPERTY assertion failed' },
    })],
    ['test identity prefix', output({
      'test_property_extra()': { status: 'Failure', reason: 'ARGUS_ASSERT_PROPERTY assertion failed' },
    })],
    ['assertion identity prefix', output({
      'test_property()': { status: 'Failure', reason: 'NOT_ARGUS_ASSERT_PROPERTY assertion failed' },
    })],
    ['skipped expected test', output({
      'test_property()': { status: 'Skipped', reason: 'ARGUS_ASSERT_PROPERTY' },
    })],
    ['plain stdout tokens', 'test_property ARGUS_ASSERT_PROPERTY assertion failed'],
    ['malformed JSON', '{"test_results":'],
    ['wrong status type', output({ 'test_property()': { status: ['Failure'], reason: 'ARGUS_ASSERT_PROPERTY' } })],
  ])('rejects %s', (_name, stdout) => {
    const result = { ...execution(stdout, 'test_property ARGUS_ASSERT_PROPERTY assertion failed'), failureKind: 'proof-failure' as const };
    expect(verifyInvariantProbeExecution(plan(), result)).toMatchObject({ identityVerified: false, verdict: 'identity-mismatch' });
  });

  it('classifies an empty structured test inventory as no test work', () => {
    expect(classifyProbeFailure(execution(output({})))).toBe('no-test-work');
  });

  it('does not accept structured text from a different runner', () => {
    const result = execution(output({ 'test_property()': { status: 'Failure', reason: 'ARGUS_ASSERT_PROPERTY' } }));
    expect(verifyInvariantProbeExecution(plan(), { ...result, tool: 'command' }).verdict).toBe('identity-mismatch');
  });
});
