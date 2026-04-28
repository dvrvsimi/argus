# Project Learnings

> Managed by `/learn`. Append-only — latest entry wins on conflicts.

## Patterns

## Pitfalls

### ethena-stakedusdev2-cooldown-reset-intended
- **Insight:** Ethena triage confirmed that `StakedUSDeV2` single-slot cooldown reset is intentional design, so reports claiming cooldown extension itself as a low-severity failure-to-deliver-returns issue should be treated as invalid for this target unless a stronger attacker-driven impact is proven.
- **Confidence:** 10/10
- **Source:** learn
- **Files:** test/vulnerable-repos/ethena/contracts/contracts/StakedUSDeV2.sol
- **Date:** 2026-04-27

## Preferences

## Architecture

## Tools
