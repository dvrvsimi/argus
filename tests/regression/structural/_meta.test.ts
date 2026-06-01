/**
 * Meta-tests for the regression runner.
 *
 * A regression suite is only useful if it actually FAILS when the
 * pipeline regresses. These tests construct synthetic fixtures with
 * known-wrong expectations and assert the runner reports them as
 * failures — and construct known-right expectations and assert the
 * runner passes them. If a future refactor accidentally makes the
 * runner silently pass everything (e.g. assertion logic inverted),
 * these tests catch it.
 *
 * Implementation note: the runner currently reads fixtures from disk.
 * The meta-tests build a temporary corpus directory at test time and
 * point the runner at it via the `corpusRoot` option.
 */

import { mkdtemp, rm, writeFile, mkdir } from 'fs/promises';
import { join } from 'path';
import { tmpdir } from 'os';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { runRegressionSuite } from './runner.js';
import type {
  FixtureAssertion,
  FixtureCandidate,
  FixtureExpected,
} from '../../../src/types/regression-corpus.js';

interface MiniFixture {
  id: string;
  candidates: FixtureCandidate[];
  assertions: FixtureAssertion[];
  files?: Record<string, string>;
}

async function buildCorpus(root: string, fixtures: MiniFixture[]): Promise<void> {
  const corpus = {
    fixtures: fixtures.map((f) => ({ id: f.id, path: `fixtures/${f.id}` })),
  };
  await writeFile(join(root, 'corpus.json'), JSON.stringify(corpus, null, 2));

  for (const f of fixtures) {
    const dir = join(root, 'fixtures', f.id);
    await mkdir(dir, { recursive: true });
    const expected: FixtureExpected = {
      id: f.id,
      description: 'meta-test fixture',
      protocol: 'graph-horizon',
      candidates: f.candidates,
      assertions: f.assertions,
    };
    await writeFile(join(dir, 'expected.json'), JSON.stringify(expected, null, 2));
    if (f.files) {
      const filesDir = join(dir, 'files');
      for (const [path, content] of Object.entries(f.files)) {
        const full = join(filesDir, path);
        await mkdir(join(full, '..'), { recursive: true });
        await writeFile(full, content);
      }
    }
  }
}

let workdir: string | undefined;

beforeEach(async () => {
  workdir = await mkdtemp(join(tmpdir(), 'argus-regression-meta-'));
});

afterEach(async () => {
  if (workdir) {
    await rm(workdir, { recursive: true, force: true });
    workdir = undefined;
  }
});

describe('regression runner meta-tests', () => {
  it('FAILS a fixture whose typed-rule assertion is wrong', async () => {
    // This fixture asserts that a GTLW reinit FP matches a rule that
    // does NOT exist. The runner must report the assertion as failed.
    await buildCorpus(workdir!, [
      {
        id: 'meta-broken-rule-id',
        candidates: [{
          id: 'c1',
          file: 'packages/token-distribution/contracts/GraphTokenLockWallet.sol',
          function: 'initialize',
          lines: [20, 26],
          type: 'unprotected-initializer',
          severity: 'high',
          description: 'GraphTokenLockWallet.initialize lacks initializer modifier — anyone can reinitialize the wallet and steal vested tokens.',
          brokenAssumption: 'no reinit guard on initialize; isInitialized check absent',
          codeSnippet: 'function initialize(address _owner, address _beneficiary, uint256 _managedAmount) external { _initialize(_owner, _beneficiary, _managedAmount); }',
          exploitScenario: [
            'Wallet deployed and initialized for legitimate beneficiary.',
            'Attacker observes the deploy and calls initialize() again with attacker-owned _owner and _beneficiary.',
            'Wallet ownership is now attacker-controlled; vested tokens drained.',
          ],
        }],
        assertions: [{
          kind: 'must-match-typed-rule',
          candidateId: 'c1',
          ruleId: 'rule-that-does-not-exist',
        }],
      },
    ]);

    const summary = await runRegressionSuite({ corpusRoot: workdir });
    expect(summary.failed).toBe(1);
    expect(summary.passed).toBe(0);
    const detail = summary.results[0].assertions[0].detail;
    // The actual matching rule should appear in the failure detail so
    // operators can diagnose without re-running.
    expect(detail).toMatch(/graph-gtlw-isinitialized-base-guard|no typed rule matched/);
  });

  it('PASSES a fixture whose source-read gate assertion is correct', async () => {
    // Fixture: a finding that claims missing initializer on a file that
    // DOES contain `onlyImpl`. The source-read gate must fire.
    await buildCorpus(workdir!, [
      {
        id: 'meta-source-read-positive',
        candidates: [{
          id: 'c1',
          file: 'src/Foo.sol',
          function: 'initialize',
          lines: [1, 5],
          type: 'unprotected-initializer',
          severity: 'medium',
          description: 'Foo.initialize is missing initializer modifier — anyone can reinitialize the contract.',
          brokenAssumption: 'no reinit guard on initialize',
          codeSnippet: 'function initialize() external onlyImpl {}',
          exploitScenario: [
            'Attacker calls initialize() on the proxy and supplies attacker-owned state.',
            'Re-bound owner now controls every onlyOwner action.',
          ],
        }],
        assertions: [{
          kind: 'must-be-killed-by-gate',
          candidateId: 'c1',
          gate: 'source-read:missing-initializer-guard',
        }],
        files: {
          'src/Foo.sol': [
            '// SPDX-License-Identifier: MIT',
            'pragma solidity ^0.8.27;',
            'contract Foo {',
            '  function initialize() external onlyImpl {}',
            '}',
          ].join('\n'),
        },
      },
    ]);

    const summary = await runRegressionSuite({ corpusRoot: workdir });
    expect(summary.failed).toBe(0);
    expect(summary.passed).toBe(1);
  });

  it('FAILS a must-survive-all-gates assertion when a gate over-kills', async () => {
    // Fixture: a finding shaped like a real bug (no actual missing-init
    // claim text), but with a file that contains `onlyImpl`. Then we
    // assert must-survive-all-gates. The source-read gate should NOT
    // fire because the claim regex doesn't match — so this should PASS.
    // To test the FAIL direction, we DO use init-claim text in the
    // description, contradicting must-survive-all-gates.
    await buildCorpus(workdir!, [
      {
        id: 'meta-must-survive-but-killed',
        candidates: [{
          id: 'c1',
          file: 'src/Bar.sol',
          function: 'initialize',
          lines: [1, 5],
          type: 'unprotected-initializer',
          severity: 'high',
          description: 'Bar.initialize is missing initializer modifier — reinit possible by anyone.',
          brokenAssumption: 'no reinit guard',
          codeSnippet: 'function initialize() external onlyImpl {}',
          exploitScenario: [
            'Attacker calls initialize() and seizes ownership.',
            'All privileged actions are now attacker-controlled.',
          ],
        }],
        assertions: [{
          kind: 'must-survive-all-gates',
          candidateId: 'c1',
        }],
        files: {
          'src/Bar.sol': [
            'pragma solidity ^0.8.27;',
            'contract Bar {',
            '  function initialize() external onlyImpl {}',
            '}',
          ].join('\n'),
        },
      },
    ]);

    const summary = await runRegressionSuite({ corpusRoot: workdir });
    expect(summary.failed).toBe(1);
    expect(summary.passed).toBe(0);
    const detail = summary.results[0].assertions[0].detail;
    expect(detail).toMatch(/source-read/);
  });
});
