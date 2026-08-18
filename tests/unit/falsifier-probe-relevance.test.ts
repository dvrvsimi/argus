import { describe, expect, it } from 'vitest';

import { isInvariantProbeRelevantToFinding } from '../../src/verify/falsifier.js';
import type { FindingV2 } from '../../src/types/index.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';

function finding(): FindingV2 {
  return {
    id: 'candidate-cand-hca-factory-trust-boundary',
    type: 'access-control-bypass',
    severity: 'high',
    confidence: 0,
    chain: 'evm',
    file: 'src/hca/HCAEquivalence.sol',
    lines: [37, 41],
    function: '_msgSenderWithHcaEquivalence',
    codeSnippet: 'address accountOwner = HCA_FACTORY.getAccountOwner(msg.sender);',
    description: 'HCA factory trust boundary can spoof privileged owners.',
    brokenAssumption: 'Authorization delegates caller identity to an external factory.',
    exploitScenario: ['attacker maps a proxy to a privileged owner and passes role checks'],
    prerequisites: [],
    recommendation: 'Use a production HCA factory with closed provenance checks.',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit',
    perspective: 'access-control',
    invariantTargetId: 'protocol-naming-12',
  };
}

function probe(id: string, reason: string, command: string[]): InvariantExecutionProbeResult {
  return {
    tool: command[0] === 'forge' ? 'forge' : 'command',
    command,
    status: 'passed',
    failureKind: 'none',
    durationMs: 1,
    stdout: '',
    stderr: '',
    name: id,
    reason,
    targetIds: ['protocol-naming-12'],
    plan: {
      id,
      kind: 'profile-provided',
      runner: 'foundry',
      command,
      targetIds: ['protocol-naming-12'],
      confidence: 0.9,
      reason,
      source: 'profile',
      executable: true,
      artifactKind: 'executable-test',
      binding: {
        targetIds: [], targetFiles: [], claimIds: [], findingIds: [],
        expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
      },
    },
    verification: {
      proofCapable: false,
      identityVerified: false,
      observedTests: [],
      observedAssertions: [],
      verdict: 'diagnostic',
      reason: 'test fixture',
    },
  };
}

describe('invariant probe relevance', () => {
  it('does not attach unrelated probes just because they share an invariant target id', () => {
    const dnsProbe = probe(
      'profile-dns-resolver-parser-tests',
      'Exercises TXT parsing, address/name resolver parsing, and malformed TXT rejection for DNSSEC paths.',
      ['forge', 'test', '--match-path', 'test/unit/dns/DNSTLDResolver.t.sol'],
    );

    expect(isInvariantProbeRelevantToFinding(finding(), dnsProbe)).toBe(false);
  });

  it('attaches probes with target and lexical/path relevance', () => {
    const hcaProbe = probe(
      'profile-hca-access-control-tests',
      'Exercises HCA sender equivalence, role checks, admin authority, and access-control boundaries.',
      ['forge', 'test', '--match-path', 'test/unit/hca/HCAEquivalence.t.sol'],
    );

    expect(isInvariantProbeRelevantToFinding(finding(), hcaProbe)).toBe(true);
  });
});
