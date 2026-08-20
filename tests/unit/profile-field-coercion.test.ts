import { describe, expect, it } from 'vitest';

import { coerceStringArray } from '../../src/utils/coerce.js';
import { buildPathHunterPreamble } from '../../src/context/hunter-preamble.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import type { CallGraph } from '../../src/context/deterministic.js';

describe('coerceStringArray', () => {
  it('returns [] for null/undefined', () => {
    expect(coerceStringArray(undefined)).toEqual([]);
    expect(coerceStringArray(null)).toEqual([]);
  });

  it('passes a real string[] through, trimming and dropping empties', () => {
    expect(coerceStringArray(['a', ' b ', '', 'c'])).toEqual(['a', 'b', 'c']);
  });

  it('splits a comma-delimited string into entries', () => {
    expect(coerceStringArray('BaseModule.sol:202-227, NegRiskModule.sol:174-182')).toEqual([
      'BaseModule.sol:202-227',
      'NegRiskModule.sol:174-182',
    ]);
  });

  it('splits on newlines as well as commas', () => {
    expect(coerceStringArray('a\nb,c\n')).toEqual(['a', 'b', 'c']);
  });

  it('keeps colon/ampersand content intact (only splits on , and newline)', () => {
    // Polymarket-style trace entry with & and : inside a single trace
    expect(coerceStringArray('Exchange.sol:762-776 & 829-835')).toEqual([
      'Exchange.sol:762-776 & 829-835',
    ]);
  });

  it('returns [] for non-string, non-array values', () => {
    expect(coerceStringArray(42 as unknown)).toEqual([]);
    expect(coerceStringArray({} as unknown)).toEqual([]);
  });

  it('empty string yields []', () => {
    expect(coerceStringArray('')).toEqual([]);
    expect(coerceStringArray('   ')).toEqual([]);
  });
});

/**
 * Regression: the Polymarket run died with `pattern.mustTrace.map is not a
 * function` — the chain-hunter never ran. The profile authored
 * criticalBugPatterns[].mustTrace / .invariantsToBreak as STRINGS while the
 * type declared string[]. The preamble builder must tolerate both shapes.
 */
describe('hunter preamble tolerates string-shaped profile list fields', () => {
  // Cast through unknown: this is exactly the malformed-but-real JSON shape that
  // reaches the runtime after JSON.parse + type assertion.
  const stringShapedMatch = {
    entry: {
      id: 'polymarket-like',
      displayName: 'Polymarket-like',
      type: 'prediction-market',
      fingerprint: {},
      trustModel: 'Untrusted callers.',
      invariants: ['pUSD.totalSupply == Vault backing'],
      historicalExploitClasses: [],
      notABug: [],
      auditorHeuristics: [],
      criticalBugPatterns: [
        {
          pattern: 'Unbacked pUSD via module merge',
          whyCritical: 'mint before burn',
          attackerGoal: 'mint unbacked pUSD',
          // STRINGS, not arrays — the exact shape that crashed the run.
          mustTrace: 'BaseModule.sol:202-227, NegRiskModule.sol:174-182, Exchange.sol:762-776 & 829-835',
          invariantsToBreak: 'pUSD.totalSupply == Vault backing; module balance == 0',
          // skepticalChecks entirely absent — also must not crash.
        },
      ],
      fixRegressionChecks: [
        {
          issue: 'prior leftover-token bug',
          lesson: 'leftover tokens are mergeable',
          attackerObjective: 'merge donated collateral',
          // string-shaped siblings
          targets: 'BaseModule.sol::merge, NegRiskModule.sol::horizontalMerge',
          probeIdeas: 'donate then merge',
        },
      ],
    },
    genericEntry: null,
    confidence: 0.9,
    matchReason: 'unit test',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
  } as unknown as ProtocolMatch;

  it('buildPathHunterPreamble does not throw and renders the coerced trace entries', () => {
    let preamble = '';
    const emptyGraph: CallGraph = { edges: [], stateAccesses: [], functions: [], guards: [] };
    expect(() => {
      preamble = buildPathHunterPreamble(stringShapedMatch, emptyGraph, [], [], [], [], 'evm');
    }).not.toThrow();

    expect(preamble).toContain('<must_trace>');
    // The comma-delimited string was split into ' | '-joined entries.
    expect(preamble).toContain('BaseModule.sol:202-227 | NegRiskModule.sol:174-182');
    // The '&'-bearing entry stayed whole (escaped) and was NOT split on &.
    expect(preamble).toContain('Exchange.sol:762-776 &amp; 829-835');
    expect(preamble).toContain('<invariants_to_break>');
    // fixRegressionChecks string fields also coerced.
    expect(preamble).toContain('<targets>');
    expect(preamble).toContain('donate then merge');
  });

  it('buildPathHunterPreamble (the chain-hunter path) does not throw', () => {
    const emptyGraph: CallGraph = { edges: [], stateAccesses: [], functions: [], guards: [] };
    expect(() => {
      buildPathHunterPreamble(stringShapedMatch, emptyGraph, [], [], [], [], 'evm');
    }).not.toThrow();
  });
});
