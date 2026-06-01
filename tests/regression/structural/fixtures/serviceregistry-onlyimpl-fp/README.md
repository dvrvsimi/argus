# Fixture: serviceregistry-onlyimpl-fp

Tests the ServiceRegistry "missing OZ initializer" FP. The fixture's
synthetic source has `onlyImpl` on the `initialize` line, which the
source-read gate's `missing-initializer-guard` presence pattern detects
and uses to kill the candidate.

## Asserted

- Source-read gate fires the `missing-initializer-guard` classifier and
  kills the candidate.

## What this regression-tests

- Source-read gate's presence patterns still cover `onlyImpl`.
- The candidate's claim text shape (`missing OZ initializer`,
  `re-call initialize`, etc.) still trips the gate's claim regex.

## Why not also assert the typed-rule match

Per the runner's first-kill-wins semantics, the source-read kill happens
before the typed-rule check runs. Both would match here, but only the
first is recorded as the outcome.
