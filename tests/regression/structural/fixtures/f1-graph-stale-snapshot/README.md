# Fixture: f1-graph-stale-snapshot

Snapshot of the F1 finding shape against the real
`packages/subgraph-service/contracts/libraries/AllocationHandler.sol` from
the graphprotocol-contracts `main` branch at the commit that introduced the
bug (PR #1312, commit `df7f0812`, 2026-05-05).

## What this fixture proves

The deterministic gate sequence (static checks, citation, source-read,
typed notABug, prose notABug, excluded attack classes) does NOT kill F1.
F1 is a real bug — none of the gates' kill rules should apply. If any
gate fires on this fixture, the suite reports a regression because:

- The gate's claim regex got too broad (source-read), OR
- A typed `notABugRules` entry's `attackClasses`/`descriptionKeywords` got
  too broad and now matches a real bug, OR
- A prose `notABug` entry got auto-rejected via
  `citesAuthoritativeDocumentation` despite citing material impact.

## Scope

v0.1: synthetic Finding citing the real source file. No LLM. No
relational graph. Just the gate sequence as the falsifier runs it.

v0.2 will add the extractor → relational graph → ranking → candidate
shaping pipeline so the fixture also asserts F1's structural shape is
discoverable by the graph.

## How to update

If a refactor on `main` shifts the line numbers or function shape:
1. Re-copy the file from the live source.
2. Update `expected.json::candidates[0].lines` to match.
3. Run `npx vitest run tests/regression/structural/runner.test.ts`.
4. If the gates kill F1 now, the fix likely belongs in the gate code
   (over-broad pattern), not in this fixture.
