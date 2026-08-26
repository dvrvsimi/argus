import { describe, expect, it } from 'vitest';

import {
  loadExploitCatalog,
  loadProtocols,
  matchProtocol,
  type ProtocolEntry,
} from '../../src/context/protocol-context.js';
import {
  buildPathHunterPreamble,
  buildProtocolClaimContextBlock,
  buildValidatorContextBlock,
} from '../../src/context/hunter-preamble.js';
import {
  buildHunterPayload,
  buildProfileHunterAssignmentSegment,
} from '../../src/agents/coordinator-prompts.js';
import type { DeterministicContext } from '../../src/context/deterministic.js';
import type { AuditContext } from '../../src/types/index.js';

const ARC_PLATFORM_REVISION = '90d71dcb6e38c485b7f057fc42f45bff7bbc248f';

function expectArcDownstreamContext(entry: ProtocolEntry): void {
  expect(entry.researchReferences?.filter((reference) =>
    reference.pinnedRevision === ARC_PLATFORM_REVISION,
  )).toHaveLength(3);
  const invariants = entry.invariants.join(' ').toLowerCase();
  expect(invariants).toContain('native usdc');
  expect(invariants).toContain('sub-second');
  expect(invariants).toContain('idempotency');
  expect(invariants).toContain('precompile');
  expect(invariants).toContain('genesis');
}

describe('protocol context library', () => {
  it('ships a minimal tracked fallback library for clean checkouts', async () => {
    const protocols = await loadProtocols();
    const catalog = await loadExploitCatalog();

    expect(protocols.some((entry) => entry.id === 'unknown')).toBe(true);
    expect(protocols.some((entry) => entry.id === 'vault-generic')).toBe(true);
    expect(protocols.some((entry) => entry.id === 'ssv-network')).toBe(true);
    expect(catalog.vault?.length).toBeGreaterThan(0);
  });

  it('falls back to generic vault context when deterministic hints identify a vault', async () => {
    const ctx: DeterministicContext = {
      protocolHints: ['vault'],
      dependencies: [],
      topLevelDirs: ['contracts'],
      structs: [],
      functions: ['deposit', 'withdraw'],
      testKeywords: [],
      buildFlags: { overflowChecks: true },
      readmeSnippet: 'Simple vault fixture',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);

    expect(match.entry.id).toBe('vault-generic');
    expect(match.genericEntry?.id).toBe('vault-generic');
    expect(match.relevantExploits.some((entry) => entry.name.includes('reentrancy'))).toBe(true);
  });

  it('matches the curated SSV profile from deterministic repo signals', async () => {
    const ctx: DeterministicContext = {
      protocolHints: ['staking'],
      dependencies: ['ssv-network', 'hardhat', '@openzeppelin/contracts'],
      topLevelDirs: ['contracts', 'deployments', 'test', 'abis'],
      structs: ['SSVNetwork', 'SSVStorageEB', 'ClusterLib', 'OperatorLib'],
      functions: [
        'commitRoot',
        'updateClusterBalance',
        'migrateClusterToETH',
        'operatorEthVUnits',
        'daoTotalEthVUnits',
      ],
      testKeywords: ['effective-balance', 'oracle-commits', 'migration', 'vunits'],
      buildFlags: { overflowChecks: null },
      readmeSnippet: 'SSV Network staking contracts',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);

    expect(match.entry.id).toBe('ssv-network');
    expect(match.confidence).toBeGreaterThan(0.5);
    expect(match.entry.criticalFlows?.some((flow) => flow.name.includes('EB root'))).toBe(true);
    expect(match.entry.notABug.some((rule) => rule.includes('Permissionless 1 wei deposits'))).toBe(true);
  });

  it('loads and fingerprint-matches the Arc profile with attack-path context intact', async () => {
    const ctx: DeterministicContext = {
      protocolHints: [],
      dependencies: ['openzeppelin-contracts-upgradeable', 'openzeppelin-contracts'],
      topLevelDirs: ['validator-manager', 'protocol-config', 'call-from', 'batch'],
      structs: ['ValidatorRegistryStorage', 'ControllerStorage', 'ProtocolConfigStorage'],
      functions: [
        'registerValidator',
        'activateValidator',
        'updateValidatorVotingPower',
        'getActiveValidatorSet',
        'updateConsensusParams',
        'updateBlockGasLimit',
        'denylist',
        'callFrom',
        'aggregate3',
      ],
      testKeywords: [],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);

    expect(match.entry.id).toBe('arc');
    expect(match.confidence).toBeGreaterThan(0.5);
    expect(match.entry.aggressiveSearchAreas?.length).toBeGreaterThanOrEqual(12);
    expect(match.entry.criticalFlows?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.criticalBugPatterns?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.executableProbes?.length).toBeGreaterThanOrEqual(6);
    expect(match.entry.compositeAttackProfile?.compositeChains?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.priorAuditCorpus?.status).toBe('not-publicly-released');
    expect(match.entry.knownIssueClaims?.length).toBeGreaterThanOrEqual(15);
    expect(match.entry.intendedDesignClaims?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.programContext?.asset).toMatchObject({
      identifier: 'https://github.com/circlefin/arc-node',
      eligibleForSubmission: true,
      eligibleForBounty: true,
      maxSeverity: 'critical',
    });
    // Generic attack ideas are not evidence of prior disclosure and must not
    // feed the deterministic audit-rediscovery promotion blocker.
    expect(match.entry.historicalExploitClasses).toEqual([]);

    const preamble = buildPathHunterPreamble(
      match,
      ctx.callGraph,
      [],
      [],
      [],
      [],
      'evm',
    );
    expect(preamble).toContain('<attack_surfaces>');
    expect(preamble).toContain('<critical_flows>');
    expect(preamble).toContain('<critical_bug_patterns>');
    expect(preamble).toContain('Validator-manager/registry state-machine divergence');
    expect(preamble).not.toContain('<excluded_attack_classes>');
    expect(preamble).not.toContain('[object Object]');

    const allHunterClaims = buildProtocolClaimContextBlock(match);
    expect(allHunterClaims).toContain('<prior_audit_corpus status="not-publicly-released"');
    expect(allHunterClaims).toContain('<program_context platform="HackerOne"');
    expect(allHunterClaims).toContain('eligible_submission="true"');
    expect(allHunterClaims).toContain('conflicts remain needs-policy-context');
    expect(allHunterClaims).toContain('<known_issue_claims>');
    expect(allHunterClaims).toContain('ARC-KI-015');
    expect(allHunterClaims).toContain('<intended_design_claims>');
    expect(allHunterClaims).toContain('ARC-ID-004');

    const ordinaryHunterPayload = buildHunterPayload(
      '',
      {
        protocolMatch: match,
        recon: { chain: 'evm', framework: 'foundry', language: 'solidity', programs: [] },
        profile: { chain: 'evm', language: 'solidity' },
      } as unknown as AuditContext,
      'access-control',
      'contract Synthetic {}',
    );
    expect(ordinaryHunterPayload.cacheablePrefix).toContain('<protocol_claim_context');
    expect(ordinaryHunterPayload.cacheablePrefix).toContain('ARC-KI-015');
    expect(ordinaryHunterPayload.cacheablePrefix).toContain('ARC-ID-004');
    expect(ordinaryHunterPayload.cacheablePrefix).toContain('<program_context platform="HackerOne"');

    const validatorContext = buildValidatorContextBlock(match);
    expect(validatorContext).toContain('<known_issue_claims>');
    expect(validatorContext).toContain('<intended_design_claims>');
    expect(validatorContext).toContain('Draft or runtime-unbound design claims');
    expect(validatorContext).toContain('<program_context platform="HackerOne"');

    const assignment = buildProfileHunterAssignmentSegment('access-control', match);
    expect(assignment).toContain('<profile_hunter_assignment>');
    expect(assignment).toContain('complete multi-role lifecycle');
  });

  it('does not match Arc from an OpenZeppelin-upgradeable substring plus generic denylist/multicall signals', async () => {
    const ctx: DeterministicContext = {
      protocolHints: [],
      dependencies: ['openzeppelin-contracts-upgradeable'],
      topLevelDirs: ['batch'],
      structs: [],
      functions: ['denylist', 'multicall'],
      testKeywords: [],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);
    expect(match.entry.id).not.toBe('arc');
  });

  it('matches the curated SynArc profile only from a protocol-specific signal cluster', async () => {
    const ctx: DeterministicContext = {
      protocolHints: [],
      dependencies: ['@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol'],
      topLevelDirs: ['contracts'],
      structs: ['Proposal', 'QueuedWithdrawal', 'Milestone'],
      functions: [
        'largeWithdrawalVotingThreshold',
        'milestoneApprovedWeight',
        'withdrawMilestone',
        'synArcTreasury',
        'syncBalance',
        'executeWithdrawal',
      ],
      testKeywords: ['milestone', 'governance', 'withdrawal'],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);
    expect(match.entry.id).toBe('synarc');
    expect(match.confidence).toBeGreaterThan(0.7);
    expect(match.entry.criticalFlows?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.criticalBugPatterns?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.hunterAssignments?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.compositeAttackProfile?.compositeChains?.length).toBeGreaterThanOrEqual(8);
    expect(match.entry.priorAuditCorpus?.status).toBe('unknown');
    expect(match.entry.knownIssueClaims?.length).toBeGreaterThanOrEqual(4);
    expect(match.entry.researchReferences?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.fixRegressionChecks?.length).toBeGreaterThanOrEqual(5);
    expect(match.entry.postMortemAttackPlaybook?.length).toBeGreaterThanOrEqual(3);
    expect(match.entry.executableProbes?.length).toBeGreaterThanOrEqual(2);
    expect(match.entry.researchReferences?.every((reference) =>
      Boolean(
        reference.sourceClass && reference.pinnedRevision && reference.acquiredAt &&
        reference.applicability && reference.confidence,
      ),
    )).toBe(true);
    expect([
      ...(match.entry.knownIssueClaims ?? []),
      ...(match.entry.intendedDesignClaims ?? []),
    ].every((claim) => Boolean(claim.applicability && claim.source.date))).toBe(true);
    expectArcDownstreamContext(match.entry);
  });

  it('matches the curated Arcorapay profile and preserves its current-deployment boundary', async () => {
    const ctx: DeterministicContext = {
      protocolHints: [],
      dependencies: ['@openzeppelin/contracts/access/AccessControl.sol'],
      topLevelDirs: ['packages'],
      structs: ['Invoice', 'Escrow', 'DelegateAuth'],
      functions: ['settleInvoice', 'recordPayerRefund', 'adminRecoverEscrow', 'authorizeDelegate'],
      testKeywords: ['escrow', 'merchant', 'relayer', 'refund'],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);
    expect(match.entry.id).toBe('arcorapay');
    expect(match.confidence).toBeGreaterThan(0.7);
    expect(match.entry.criticalFlows?.length).toBeGreaterThanOrEqual(16);
    expect(match.entry.criticalBugPatterns?.length).toBeGreaterThanOrEqual(10);
    expect(match.entry.hunterAssignments?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.compositeAttackProfile?.compositeChains?.length).toBeGreaterThanOrEqual(8);
    expect(match.entry.priorAuditCorpus?.status).toBe('not-publicly-released');
    expect(match.entry.knownIssueClaims?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.researchReferences?.length).toBeGreaterThanOrEqual(7);
    expect(match.entry.fixRegressionChecks?.length).toBeGreaterThanOrEqual(6);
    expect(match.entry.postMortemAttackPlaybook?.length).toBeGreaterThanOrEqual(4);
    expect(match.entry.executableProbes?.length).toBeGreaterThanOrEqual(2);
    expect(match.entry.researchReferences?.every((reference) =>
      Boolean(
        reference.sourceClass && reference.pinnedRevision && reference.acquiredAt &&
        reference.applicability && reference.confidence,
      ),
    )).toBe(true);
    expect([
      ...(match.entry.knownIssueClaims ?? []),
      ...(match.entry.intendedDesignClaims ?? []),
    ].every((claim) => Boolean(claim.applicability && claim.source.date))).toBe(true);
    expectArcDownstreamContext(match.entry);
  });

  it('does not match SynArc or Arcorapay from generic OpenZeppelin dependencies alone', async () => {
    const ctx: DeterministicContext = {
      protocolHints: [],
      dependencies: [
        '@openzeppelin/contracts/access/AccessControl.sol',
        '@openzeppelin/contracts/token/ERC20/extensions/ERC20Votes.sol',
      ],
      topLevelDirs: ['contracts'],
      structs: [],
      functions: ['deposit', 'withdraw', 'pause'],
      testKeywords: [],
      buildFlags: { overflowChecks: null },
      readmeSnippet: '',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);
    expect(match.entry.id).not.toBe('synarc');
    expect(match.entry.id).not.toBe('arcorapay');
  });
});
