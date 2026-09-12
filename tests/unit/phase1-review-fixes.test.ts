/**
 * Tests for the Phase-1 re-review fixes (unified scope / access policy /
 * provenance hardening):
 *
 *   - Fix 1: policy rebuilt against the FINAL evidence corpus classifies
 *     late-loaded evidence files as 'evidence' (hashed provenance, scoped
 *     tools allowed, codex mirror inclusion) instead of 'undeclared'.
 *   - Fix 2: falsifier attaches content-hashed provenance on EVERY return
 *     path (static gate, deterministic demotions, LLM-validated path,
 *     validator error), and a primary-declared-but-never-loaded citation
 *     becomes a typed needs-context outcome — never reportable.
 *   - Fix 3: planCodexWorkingRoot — a scoped policy ALWAYS yields the staged
 *     mirror when Codex gets a working root, regardless of native-inspection
 *     mode; tool-protocol calls get no checkout root at all.
 *   - Fix 4: process-global policy lifecycle — clear + stale-root tripwire.
 *   - Fix 6: markdown report renders the withheld-by-scope-gate buckets and
 *     per-candidate provenance/promotion-reason lines.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import {
  buildRepositoryAccessPolicy,
  createScopedAccessMirror,
  classifyPolicyPath,
} from '../../src/context/repository-access-policy.js';
import { hashFileContent, resolveCandidateProvenance } from '../../src/context/source-provenance.js';
import type { ResolvedScope } from '../../src/context/scope-resolver.js';
import {
  clearRepositoryAccessPolicy,
  getRepositoryAccessPolicy,
  resolveAccessPolicyForCall,
  setRepositoryAccessPolicy,
} from '../../src/engine/sdk-client.js';
import { falsifyFinding, type FalsificationContext } from '../../src/verify/falsifier.js';
import { planCodexWorkingRoot } from '../../src/providers/codex.js';
import { buildDeterministicReconFallback, generateMarkdownReport } from '../../src/orchestrator-v2.js';
import { Tracer } from '../../src/trace/tracer.js';
import { createScopedFileTools } from '../../src/utils/file-tools.js';
import type { CandidateV2 } from '../../src/agents/coordinator.js';
import type { FindingV2 } from '../../src/types/index.js';
import type { CodebaseProfile } from '../../src/types/index.js';

describe('deterministic degraded recon', () => {
  it('preserves the complete Solidity source inventory and infers Foundry without protocol hardcoding', () => {
    const recon = buildDeterministicReconFallback([
      'contracts/Pool.sol',
      'contracts/Voter.sol',
      'foundry.toml',
      'README.md',
    ]);
    expect(recon).toMatchObject({ chain: 'evm', language: 'solidity', framework: 'foundry', hunters: [] });
    expect(recon.fileSelection.priority1.map((entry) => entry.path)).toEqual([
      'contracts/Pool.sol',
      'contracts/Voter.sol',
    ]);
  });
});

// The LLM-backed falsifier path is mocked: a clean confirmed verdict. All
// deterministic gates before it still run for real.
vi.mock('../../src/engine/sdk-client.js', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../src/engine/sdk-client.js')>();
  return {
    ...original,
    agentCallAuto: vi.fn(async () => ({
      text: JSON.stringify({
        verdict: 'confirmed',
        notes: 'claim holds against the loaded source bytes',
        mitigationsChecked: [{ check: 'guard search', result: 'no guard present in cited file' }],
      }),
      toolCalls: [],
      costUsd: 0,
      usage: { input_tokens: 1, output_tokens: 1 },
      durationMs: 1,
      sessionId: null,
      stopReason: 'end_turn',
      numTurns: 1,
    })),
  };
});

// ─── Fixtures ────────────────────────────────────────────────────────────────

let repo: string | undefined;

afterEach(async () => {
  clearRepositoryAccessPolicy();
  if (repo) await rm(repo, { recursive: true, force: true });
  repo = undefined;
});

async function freshRepo(name: string): Promise<string> {
  repo = await mkdtemp(join(tmpdir(), `argus-phase1-review-${name}-`));
  return repo;
}

async function write(path: string, content: string): Promise<void> {
  await mkdir(join(path, '..'), { recursive: true });
  await writeFile(path, content, 'utf-8');
}

function resolvedScope(overrides: Partial<ResolvedScope> = {}): ResolvedScope {
  return {
    primaryFiles: ['src/Vault.sol'],
    evidenceFiles: [],
    excludedFiles: [],
    declaration: {
      source: 'test-scope',
      kind: 'caller-globs',
      platform: 'unknown',
      includes: ['src/Vault.sol'],
      excludes: [],
      authoritative: true,
    },
    diagnostics: [],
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
    id: 'F-review',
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
    audit_id: 'audit-review',
    perspective: 'test',
    hunterExploitPath: {
      entryPoint: 'src/Vault.sol:withdraw',
      sinkOperation: 'external transfer of vault balance',
      attackerControlAtSink: 'full',
    },
    ...overrides,
  } as FindingV2;
}

function falsificationCtx(overrides: Partial<FalsificationContext> = {}): FalsificationContext {
  const fileContentMap = new Map<string, string>([['src/Vault.sol', VAULT_SOURCE]]);
  return {
    fileContentMap,
    ...overrides,
  };
}

// ─── Fix 1: policy refreshed against the final evidence corpus ───────────────

describe('fix 1: policy refresh after evidence assembly', () => {
  it('late-loaded evidence files classify as evidence (hashed provenance, tool reads, mirror inclusion), not undeclared', async () => {
    const root = await freshRepo('policy-refresh');
    await write(join(root, 'src', 'Vault.sol'), VAULT_SOURCE);
    await write(join(root, 'docs', 'spec.md'), '# spec\ninvariant: solvency\n');
    // "General" evidence discovered AFTER the initial policy was built:
    await write(join(root, 'test', 'Vault.t.sol'), 'contract VaultTest {}');
    await write(join(root, 'lib', 'dep', 'Dep.sol'), 'library Dep {}');

    // Initial policy: only resolver-declared evidence.
    const initialPolicy = buildRepositoryAccessPolicy(
      root,
      resolvedScope({ evidenceFiles: ['docs/spec.md'] }),
      new Set(),
    );
    expect(classifyPolicyPath(initialPolicy, 'test/Vault.t.sol')).toBe('undeclared');
    expect(classifyPolicyPath(initialPolicy, 'lib/dep/Dep.sol')).toBe('undeclared');

    // Refresh against the FINAL evidence corpus (what the orchestrator now
    // does once evidenceFiles is complete).
    const finalEvidence = ['docs/spec.md', 'test/Vault.t.sol', 'lib/dep/Dep.sol'];
    const refreshedPolicy = buildRepositoryAccessPolicy(
      root,
      resolvedScope({ evidenceFiles: finalEvidence }),
      new Set(),
    );
    setRepositoryAccessPolicy(refreshedPolicy);

    // (a) classification fixed
    expect(classifyPolicyPath(refreshedPolicy, 'test/Vault.t.sol')).toBe('evidence');
    expect(classifyPolicyPath(refreshedPolicy, 'lib/dep/Dep.sol')).toBe('evidence');
    expect([...refreshedPolicy.evidence].sort()).toEqual(finalEvidence.slice().sort());

    // (b) provenance resolution hashes the loaded evidence bytes
    const evidenceContents = new Map<string, string>([
      ['docs/spec.md', '# spec\ninvariant: solvency\n'],
      ['test/Vault.t.sol', 'contract VaultTest {}'],
      ['lib/dep/Dep.sol', 'library Dep {}'],
    ]);
    const resolution = resolveCandidateProvenance(
      'test/Vault.t.sol',
      refreshedPolicy,
      new Map([['src/Vault.sol', VAULT_SOURCE]]),
      evidenceContents,
    );
    expect(resolution.corpusRole).toBe('evidence');
    expect(resolution.provenance?.contentHash).toBe(hashFileContent('contract VaultTest {}'));
    expect(resolution.provenance?.scopeSource).toBe('test-scope');

    // (c) scoped tools ALLOW reading the refreshed evidence (tagged), and
    // still deny undeclared paths.
    const tools = createScopedFileTools(refreshedPolicy);
    const read = tools.find((t) => t.name === 'Read')!;
    const okResult = await read.handler({ file_path: 'lib/dep/Dep.sol' });
    expect(okResult.isError).not.toBe(true);
    expect(okResult.content[0].text).toContain('Purpose: supporting-evidence');
    expect(okResult.content[0].text).toContain('SHA256:');
    const denied = await read.handler({ file_path: 'foundry.toml' });
    expect(denied.isError).toBe(true);
    expect(denied.content[0].text).toContain('not declared in the audit scope');

    // (d) the codex mirror includes the refreshed evidence files.
    const mirror = await createScopedAccessMirror(refreshedPolicy);
    try {
      expect(mirror.files).toEqual(['docs/spec.md', 'lib/dep/Dep.sol', 'src/Vault.sol', 'test/Vault.t.sol'].sort());
    } finally {
      await mirror.cleanup();
    }
  });
});

// ─── Fix 2: falsifier provenance on all paths + primary-unloaded gate ───────

describe('fix 2: falsifier provenance attached on every return path', () => {
  function scopedCtx(overrides: Partial<FalsificationContext> = {}): FalsificationContext {
    const root = repo!;
    return falsificationCtx({
      repoPath: root,
      accessPolicy: buildRepositoryAccessPolicy(
        root,
        resolvedScope(),
        new Set(),
      ),
      ...overrides,
    });
  }

  it('static-gate failure path carries provenance', async () => {
    await freshRepo('prov-static');
    const finding = makeFinding({ lines: [500, 510] }); // out of range → static failure
    const out = await falsifyFinding(finding, scopedCtx(), new Tracer(), new Tracer().startSpan('audit', 't'));

    expect(out.falsification?.status).toBe('gate-rejected');
    expect(out.provenance?.corpusRole).toBe('primary');
    expect(out.provenance?.contentHash).toBe(hashFileContent(VAULT_SOURCE));
  });

  it('deterministic demotion path (excluded attack class) carries provenance', async () => {
    await freshRepo('prov-excluded-class');
    const finding = makeFinding({
      type: 'access-control-bypass',
      description: 'a phishing lure against the vault operator lets an attacker trick them into calling withdraw.',
    });
    const out = await falsifyFinding(
      finding,
      scopedCtx({
        excludedAttackClasses: [{
          label: 'social-engineering',
          pattern: /social[-\s]?engineer|phish/i,
          evidence: 'program text: social engineering is out of scope',
        }],
      }),
      new Tracer(),
      new Tracer().startSpan('audit', 't'),
    );

    expect(out.falsification?.status).toBe('disproved');
    expect(out.provenance?.corpusRole).toBe('primary');
    expect(out.provenance?.contentHash).toBe(hashFileContent(VAULT_SOURCE));
  });

  it('normal LLM-validated path carries provenance', async () => {
    await freshRepo('prov-validated');
    const finding = makeFinding();
    const out = await falsifyFinding(finding, scopedCtx(), new Tracer(), new Tracer().startSpan('audit', 't'));

    // Reached the (mocked) validator rather than a deterministic gate.
    expect(out.falsification).toBeDefined();
    expect(out.falsification?.attempts.some((a) => a.method === 'invariant_check')).toBe(true);
    expect(out.provenance?.corpusRole).toBe('primary');
    expect(out.provenance?.contentHash).toBe(hashFileContent(VAULT_SOURCE));
    expect(out.provenance?.scopeSource).toBe('test-scope');
  });

  it('a primary-declared-but-never-loaded citation becomes typed needs-context (never reportable) end-to-end', async () => {
    const root = await freshRepo('prov-primary-unloaded');
    // The declared primary file exists on disk but was never loaded into
    // the content map (recon narrowing / late import follow).
    await write(join(root, 'src', 'Vault.sol'), VAULT_SOURCE);
    const finding = makeFinding();
    const out = await falsifyFinding(
      finding,
      scopedCtx({ fileContentMap: new Map() }), // nothing loaded
      new Tracer(),
      new Tracer().startSpan('audit', 't'),
    );

    expect(out.falsification?.status).toBe('needs-context');
    expect(out.falsification?.survived).toBe(true);
    expect(out.falsification?.reportabilityBlocker).toContain('declared primary');
    expect(out.falsification?.reportabilityBlocker).toContain('bytes were never loaded');
    // No provenance: the bytes were never loaded, so no hash can exist.
    expect(out.provenance).toBeUndefined();
  });

  it('an evidence-cited finding carries evidence-role provenance with the evidence hash', async () => {
    const root = await freshRepo('prov-evidence');
    const evidenceBody = 'contract VaultNotes { /* analysis notes */ }';
    const policy = buildRepositoryAccessPolicy(
      root,
      resolvedScope({ evidenceFiles: ['docs/VaultNotes.sol'] }),
      new Set(),
    );
    const finding = makeFinding({ file: 'docs/VaultNotes.sol' });
    const out = await falsifyFinding(
      finding,
      falsificationCtx({
        repoPath: root,
        accessPolicy: policy,
        fileContentMap: new Map([['src/Vault.sol', VAULT_SOURCE]]),
        evidenceContentMap: new Map([['docs/VaultNotes.sol', evidenceBody]]),
      }),
      new Tracer(),
      new Tracer().startSpan('audit', 't'),
    );

    expect(out.falsification?.status).toBe('needs-context');
    expect(out.provenance?.corpusRole).toBe('evidence');
    expect(out.provenance?.contentHash).toBe(hashFileContent(evidenceBody));
  });
});

// ─── Fix 3: codex working-root planning ──────────────────────────────────────

describe('fix 3: planCodexWorkingRoot', () => {
  const scopedPolicy = {
    root: '/tmp/repo',
    primary: new Set(['src/A.sol']),
    evidence: new Set<string>(),
    excluded: new Set<string>(),
    scoped: true,
    scopeSource: 'test',
  } as const;
  const unscopedPolicy = { ...scopedPolicy, scoped: false } as const;
  const reportTool = {
    name: 'report_finding',
    description: 'report',
    inputSchema: { type: 'object' },
    handler: async () => ({ content: [{ type: 'text' as const, text: 'ok' }] }),
  };

  it('scoped policy + repo cwd (non-native plain call) → mirror', () => {
    expect(planCodexWorkingRoot({ cwd: '/tmp/repo', accessPolicy: scopedPolicy })).toBe('mirror');
  });

  it('scoped policy + tool-protocol call → no checkout root at all', () => {
    expect(planCodexWorkingRoot({ cwd: '/tmp/repo', tools: [reportTool], accessPolicy: scopedPolicy })).toBe('none');
  });

  it('whole-repo policy keeps the legacy checkout root', () => {
    expect(planCodexWorkingRoot({ cwd: '/tmp/repo', accessPolicy: unscopedPolicy })).toBe('checkout');
  });

  it('no policy / no cwd → no working root', () => {
    expect(planCodexWorkingRoot({ cwd: '/tmp/repo' })).toBe('checkout');
    expect(planCodexWorkingRoot({ accessPolicy: scopedPolicy })).toBe('none');
  });
});

// ─── Fix 4: process-global policy lifecycle ──────────────────────────────────

describe('fix 4: repository access policy lifecycle', () => {
  it('clearRepositoryAccessPolicy drops the attached policy', () => {
    const policy = buildRepositoryAccessPolicy('/tmp/audit-a', resolvedScope(), new Set());
    setRepositoryAccessPolicy(policy);
    expect(getRepositoryAccessPolicy()).not.toBeNull();
    clearRepositoryAccessPolicy();
    expect(getRepositoryAccessPolicy()).toBeNull();
  });

  it('a call whose cwd belongs to a different root fails loudly (stale policy tripwire)', () => {
    const policy = buildRepositoryAccessPolicy('/tmp/audit-a', resolvedScope(), new Set());
    setRepositoryAccessPolicy(policy);

    expect(() => resolveAccessPolicyForCall({ cwd: '/tmp/audit-b', callName: 'hunter_x' }))
      .toThrow(/Stale repository access policy/);

    clearRepositoryAccessPolicy();
    expect(() => resolveAccessPolicyForCall({ cwd: '/tmp/audit-b', callName: 'hunter_x' })).not.toThrow();
    expect(resolveAccessPolicyForCall({ cwd: '/tmp/audit-b', callName: 'hunter_x' })).toBeUndefined();
  });

  it('same root or nested cwd keeps the policy attached', () => {
    const policy = buildRepositoryAccessPolicy('/tmp/audit-a', resolvedScope(), new Set());
    setRepositoryAccessPolicy(policy);

    expect(resolveAccessPolicyForCall({ cwd: '/tmp/audit-a', callName: 'recon' })).toBe(policy);
    expect(resolveAccessPolicyForCall({ cwd: '/tmp/audit-a/pkg', callName: 'recon' })).toBe(policy);
    expect(resolveAccessPolicyForCall({ callName: 'no-cwd-call' })).toBe(policy);
  });
});

// ─── Fix 7: scope report metadata reports the final evidence corpus ─────────

describe('fix 7: buildScopeReportMetadata', () => {
  it('evidence_files is the final corpus, not just resolver-declared evidence', async () => {
    const { buildScopeReportMetadata } = await import('../../src/orchestrator-v2.js');
    const detectedScope = {
      platform: 'unknown' as const,
      source: 'scope.txt',
      sourceSha256: 'a'.repeat(64),
      inScope: ['src/A.sol'],
      outOfScope: [],
      explicit: true,
      resolved: resolvedScope({
        primaryFiles: ['src/A.sol'],
        evidenceFiles: ['docs/spec.md'], // resolver-declared only
      }),
    };
    // The final corpus also carries acquisition-fallback, general, and
    // explicit-scope aux evidence that the resolver never declared.
    const finalCorpus = ['docs/spec.md', 'test/A.t.sol', 'lib/dep/Dep.sol'];

    const metadata = buildScopeReportMetadata(detectedScope, finalCorpus.map((path) => ({ path })));

    expect(metadata?.evidence_files).toEqual(finalCorpus);
    expect(metadata?.source_sha256).toBe('a'.repeat(64));
    expect(metadata?.declaration_kind).toBe('caller-globs');
    expect(buildScopeReportMetadata(null, [])).toBeNull();
  });
});

// ─── Fix 6: markdown ledger withheld buckets + provenance ────────────────────

describe('fix 6: markdown report renders withheld candidates', () => {
  const profile = {
    chain: 'evm',
    language: 'solidity',
    entryPoints: [],
  } as unknown as CodebaseProfile;

  function candidate(overrides: Partial<CandidateV2>): CandidateV2 {
    return {
      id: 'cand-1',
      type: 'reentrancy',
      status: 'unproven',
      severityGuess: 'high',
      file: 'docs/VaultNotes.sol',
      hypothesis: 'withdraw may be re-entered per the notes file',
      evidence: 'notes describe the missing guard',
      nextProbe: 'write a foundry test that re-enters withdraw twice',
      hunter: 'reentrancy-hunter',
      round: 1,
      batch: 0,
      ...overrides,
    } as CandidateV2;
  }

  it('prints the withheld-by-scope-gate section with reasons and provenance hashes', () => {
    const evidenceCandidate = candidate({
      id: 'cand-evidence',
      promotionReason: 'Cited file is supporting-evidence under the declared scope — evidence cannot originate a reportable primary finding.',
      provenance: {
        path: 'docs/VaultNotes.sol',
        corpusRole: 'evidence',
        contentHash: hashFileContent('notes'),
        scopeSource: 'test-scope',
      },
    });
    const oosCandidate = candidate({
      id: 'cand-oos',
      file: 'vendor/Other.sol',
      promotionReason: 'Cited file is outside the declared audit scope (undeclared/excluded) — visible as scope risk, not promoted.',
    });

    const markdown = generateMarkdownReport(
      'audit-x',
      '/tmp/repo',
      [],
      profile,
      0,
      [evidenceCandidate, oosCandidate],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [evidenceCandidate], outOfScope: [oosCandidate] },
    );

    expect(markdown).toContain('## Withheld by Scope Gate (2)');
    expect(markdown).toContain('cand-evidence');
    expect(markdown).toContain('evidence-only');
    expect(markdown).toContain('out-of-scope');
    expect(markdown).toContain('withheld reason: Cited file is supporting-evidence');
    expect(markdown).toContain(`sha256:${hashFileContent('notes').slice(0, 12)}`);
    // Ledger entries carry the WITHHELD annotation + provenance/gate lines.
    expect(markdown).toContain('WITHHELD: evidence-only');
    expect(markdown).toContain('**Provenance:** evidence');
    expect(markdown).toContain('**Routing Disposition:**');
    // Summary line advertises the buckets too.
    expect(markdown).toContain('**Scope gate:** 1 evidence-only + 1 out-of-scope');
    expect(markdown).toContain('**Candidate falsification routing:** 0 independent assessment(s), 0 merged into equivalent direct finding input(s), 2 source/scope non-delivery disposition(s)');
  });

  it('omits the withheld section when nothing was withheld', () => {
    const markdown = generateMarkdownReport(
      'audit-y',
      '/tmp/repo',
      [],
      profile,
      0,
      [candidate({})],
    );
    expect(markdown).not.toContain('Withheld by Scope Gate');
    expect(markdown).not.toContain('WITHHELD:');
  });
});
