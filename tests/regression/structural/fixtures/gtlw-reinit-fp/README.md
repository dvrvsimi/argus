# Fixture: gtlw-reinit-fp

Tests the recurring GraphTokenLockWallet reinit FP. The hunter pattern is
"initialize() lacks initializer modifier — anyone can reinit". The base
`GraphTokenLock._initialize` has a `require(!isInitialized)` at line 111,
making the claim structurally false at the project level — but the source-
read gate is intentionally file-bound (no inheritance traversal in v0.1),
so the kill comes from the typed rule
`graph-gtlw-isinitialized-base-guard` instead.

## Asserted

- The typed rule `graph-gtlw-isinitialized-base-guard` matches with score ≥ 0.6
  and confidence ≥ medium.

## Why not a kill

Per the current downgrade-to-context policy, typed-rule matches do NOT
kill high-severity findings — they supply a clean killReason that the
falsifier folds into a `needs-context` downgrade. The runner records the
match but does not treat it as a kill.

## When this fixture would fail

- Rule id was renamed without updating expected.json
- attackClasses or descriptionKeywords narrowed past the realistic hunter
  vocabulary (the freeform-vocabulary test in
  `tests/unit/notabug-matcher.test.ts` is the upstream guard)
- The wallet file content changed enough that the file pattern stops matching
