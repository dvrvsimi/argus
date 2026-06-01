# Fixture: slashing-bracket-fp

Tests the recurring "slashing framed as Critical" FP. Per the Immunefi
bounty page, slashing of indexer or delegator stake is excluded from the
Critical fund-loss bracket regardless of mechanism. Typed rule
`graph-slashing-excluded-from-critical-bracket` matches and supplies a
clean killReason; under the current downgrade-to-context policy the
runner asserts the rule match only.

## Asserted

- Typed rule `graph-slashing-excluded-from-critical-bracket` matches
  with score ≥ 0.6 and confidence ≥ medium.
