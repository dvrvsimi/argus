import { describe, expect, it } from 'vitest';

import { buildPathHunterPreamble } from '../../src/context/hunter-preamble.js';
import type { CallGraph } from '../../src/context/deterministic.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import { formatHuntMemoryContext, formatValidationMemoryContext, type MemoryRetrieval } from '../../src/memory/store.js';

describe('hunter preamble offensive context', () => {
  const match: ProtocolMatch = {
    entry: {
      id: 'unit-protocol',
      displayName: 'Unit Protocol',
      type: 'defi',
      fingerprint: {},
      trustModel: 'Untrusted external callers. Value exits must prove entitlement.',
      invariants: ['Total liabilities must never exceed assets.'],
      historicalExploitClasses: ['oracle domain mismatch'],
      notABug: [],
      auditorHeuristics: ['Trace every value-moving sink back to authority and accounting state.'],
      criticalBugPatterns: [{
        pattern: 'stale delegated authority',
        whyCritical: 'privileged state changes can survive revocation',
        attackerGoal: 'Mutate protected records after ownership changes',
        mustTrace: ['delegate grant', 'ownership transfer', 'privileged sink'],
        invariantsToBreak: ['Only the current owner or current delegate may mutate records.'],
        skepticalChecks: ['sink must recompute authority from canonical state'],
      }],
      fixRegressionChecks: [{
        issue: 'prior stale delegate bug',
        lesson: 'revocation paths often patch one sink and miss another',
        attackerObjective: 'reuse a once-valid delegation after transfer',
        targets: ['Registry.sol::setRecord'],
        probeIdeas: ['transfer ownership then replay old delegated write'],
        falsifiesIf: ['every sink rederives authority from current owner in the same call'],
      }],
      researchReferences: [{
        title: 'Example audit finding',
        source: 'https://example.com/audit',
        takeaway: 'delegated auth caches are unsafe across ownership transitions',
        offensiveUse: 'mutate the old exploit across adjacent sinks and role invalidation paths',
      }],
    },
    genericEntry: null,
    confidence: 0.9,
    matchReason: 'unit test',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
  };

  it('renders critical bug patterns, regression checks, and research references', () => {
    const graph: CallGraph = { edges: [], stateAccesses: [], functions: [], guards: [] };
    const preamble = buildPathHunterPreamble(match, graph, [], [], [], [], 'evm');

    expect(preamble).toContain('<critical_bug_patterns>');
    expect(preamble).toContain('stale delegated authority');
    expect(preamble).toContain('<fix_regression_checks>');
    expect(preamble).toContain('transfer ownership then replay old delegated write');
    expect(preamble).toContain('<research_context>');
    expect(preamble).toContain('mutate the old exploit across adjacent sinks');
  });
});

describe('memory formatting', () => {
  const bundle: MemoryRetrieval = {
    lessons: [],
    findings: [],
    hunterStats: [],
    auditBankCases: {
      exploitPatterns: [{
        case_id: 'case-1',
        title: 'Async debit before finality',
        summary: 'Local liabilities are committed before remote success is guaranteed.',
        hunters: ['accounting-invariants'],
        root_cause_family: 'debit-before-finality',
        root_cause: 'local debit happens too early',
        exploit_shape: 'force remote failure after local debit',
        validation_hint: 'prove that retry/cancel cannot restore principal',
        skeptical_checks: ['permissionless retry must restore the same funds class'],
        sources: ['builtin'],
        weight: 0.8,
      }],
      falsePositiveFilters: [{
        case_id: 'case-2',
        title: 'Placeholder deploy wiring is not enough',
        summary: 'Mock-only or placeholder-only wiring is not reportable without scope evidence.',
        hunters: ['proxy-upgrade'],
        root_cause_family: 'deployment evidence gap',
        root_cause: 'repo placeholder differs from live deployment',
        false_positive_shape: 'mock factory exists only in tests or TODO deploy scripts',
        validation_hint: 'tie the dependency to eligible deployed wiring',
        skeptical_checks: ['show an in-scope deployed or release-bound config path'],
        sources: ['builtin'],
        weight: 0.9,
      }],
    },
  };

  it('includes exploit shape and proof hints in hunt memory formatting', () => {
    const text = formatHuntMemoryContext(bundle);

    expect(text).toContain('exploit shape: force remote failure after local debit');
    expect(text).toContain('prove with: prove that retry/cancel cannot restore principal');
    expect(text).toContain('common failure mode: mock factory exists only in tests or TODO deploy scripts');
  });

  it('includes exploit shape and proof hints in validation memory formatting', () => {
    const text = formatValidationMemoryContext(bundle);

    expect(text).toContain('exploit shape: force remote failure after local debit');
    expect(text).toContain('prove with: prove that retry/cancel cannot restore principal');
    expect(text).toContain('common failure mode: mock factory exists only in tests or TODO deploy scripts');
  });
});
