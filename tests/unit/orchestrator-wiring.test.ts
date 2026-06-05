import { describe, expect, it } from 'vitest';
import { readFileSync } from 'fs';

/**
 * Wiring-invariant guards for the orchestrator.
 *
 * The "phantom connection" class of bug — a subsystem that is called, whose
 * unit tests pass, whose logs show activity, but whose signal is null at
 * runtime — is INVISIBLE to ordinary unit tests because those tests mock both
 * ends with the same fixture. The two regressions these guards lock down both
 * lived purely in the orchestrator's call sites:
 *
 *   1. relational-seeds memory personalization was keyed on `effectiveRepoPath`
 *      while reports persist `target: repoPath`. On Immunefi/acquired-code
 *      audits the two strings differ (effectiveRepoPath = `<acquired>/corpus`),
 *      so `findingsForTarget` returned [] and the memory→PageRank seeds silently
 *      no-opped. The relational-seeds unit test passed because it used the same
 *      `/tmp/repo` on both the persisted record and the query.
 *
 *   2. the slot-graph ranker's per-protocol `compositeAttackProfile` branch was
 *      dead because `rankPairs(...)` was always called WITHOUT a `profile` arg.
 *
 * These are cheap source-level invariants (the audit() pipeline can't be booted
 * in a unit test — it needs providers + slither + a repo). They fail loudly if
 * either wire is cut again.
 */

const ORCH = readFileSync(new URL('../../src/orchestrator-v2.ts', import.meta.url), 'utf8');

/** Return the substring of `src` that starts at the first occurrence of
 *  `marker` and spans `window` chars — used to scope assertions to one call. */
function blockAfter(src: string, marker: string, window = 600): string {
  const idx = src.indexOf(marker);
  if (idx === -1) return '';
  return src.slice(idx, idx + window);
}

describe('orchestrator wiring invariants', () => {
  it('keys relational-seeds memory on the SAME target the report persists (repoPath, not effectiveRepoPath)', () => {
    const block = blockAfter(ORCH, 'buildRelationalSeeds(memoryStore, graph, {');
    expect(block).not.toBe('');
    // The seeds query target must be repoPath (the value reports persist as
    // `target:`), so memory recall matches on acquired-code/Immunefi audits.
    expect(block).toMatch(/target:\s*repoPath\b/);
    expect(block).not.toMatch(/target:\s*effectiveRepoPath\b/);

    // And the report must persist that same key, or the guard above is moot.
    expect(ORCH).toMatch(/target:\s*repoPath,[\s\S]*?timestamp:/);
  });

  it('threads the matched protocol compositeAttackProfile into the slot-graph ranker', () => {
    const block = blockAfter(ORCH, 'rankPairs(outcome.result.artifact.pairs');
    expect(block).not.toBe('');
    // rankPairs must receive a `profile` — otherwise the entire per-protocol
    // ranking branch in slot-graph-ranker.ts is unreachable dead code.
    expect(block).toMatch(/profile:\s*protocolMatch\??\.?entry\??\.?compositeAttackProfile/);
  });
});
