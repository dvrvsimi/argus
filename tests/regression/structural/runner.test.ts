import { describe, expect, it } from 'vitest';

import { runRegressionSuite } from './runner.js';

describe('structural regression suite', () => {
  it('runs the full corpus and all fixtures pass their assertions', async () => {
    const summary = await runRegressionSuite();

    expect(summary.results.length).toBeGreaterThan(0);

    const failures = summary.results.flatMap((r) =>
      r.assertions
        .filter((a) => !a.passed)
        .map((a) => `[${r.fixture.id}] ${a.assertion.kind} (cand=${a.assertion.candidateId}): ${a.detail}`),
    );

    if (failures.length > 0) {
      // Emit a readable failure block before failing the test.
      // eslint-disable-next-line no-console
      console.error('Regression assertions failed:\n' + failures.join('\n'));
    }

    expect(failures).toEqual([]);
    expect(summary.failed).toBe(0);
    expect(summary.passed).toBe(summary.results.length);
  });
});
