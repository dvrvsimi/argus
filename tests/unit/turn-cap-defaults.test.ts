import { afterEach, describe, expect, it } from 'vitest';

import { hunterMaxTurns, metaHunterMaxTurns } from '../../src/agents/coordinator.js';
import { validatorMaxTurns } from '../../src/verify/falsifier.js';

/**
 * Locks in the post-polymarket-run1 turn-cap defaults. The prior defaults
 * (hunter 5→floored-to-10, meta 20) killed nearly every hunter and every
 * meta hunter with `error_max_turns / Reached maximum number of turns`. These
 * generous defaults + env overrides are the fix.
 */
describe('turn-cap defaults', () => {
  const ENV_KEYS = [
    'ARGUS_HUNTER_MAX_TURNS',
    'ARGUS_META_HUNTER_MAX_TURNS',
    'ARGUS_VALIDATOR_MAX_TURNS',
  ];
  const saved: Record<string, string | undefined> = {};
  for (const k of ENV_KEYS) saved[k] = process.env[k];

  afterEach(() => {
    for (const k of ENV_KEYS) {
      if (saved[k] === undefined) delete process.env[k];
      else process.env[k] = saved[k];
    }
  });

  it('hunter default is generous (>= 40) when unset', () => {
    delete process.env.ARGUS_HUNTER_MAX_TURNS;
    expect(hunterMaxTurns()).toBeGreaterThanOrEqual(40);
  });

  it('meta default is generous (>= 60) when unset', () => {
    delete process.env.ARGUS_META_HUNTER_MAX_TURNS;
    expect(metaHunterMaxTurns()).toBeGreaterThanOrEqual(60);
  });

  it('validator default is generous (>= 30) when unset', () => {
    delete process.env.ARGUS_VALIDATOR_MAX_TURNS;
    expect(validatorMaxTurns()).toBeGreaterThanOrEqual(30);
  });

  it('ARGUS_HUNTER_MAX_TURNS overrides the default', () => {
    process.env.ARGUS_HUNTER_MAX_TURNS = '99';
    expect(hunterMaxTurns()).toBe(99);
  });

  it('ARGUS_META_HUNTER_MAX_TURNS overrides the default', () => {
    process.env.ARGUS_META_HUNTER_MAX_TURNS = '120';
    expect(metaHunterMaxTurns()).toBe(120);
  });

  it('ARGUS_VALIDATOR_MAX_TURNS overrides the default', () => {
    process.env.ARGUS_VALIDATOR_MAX_TURNS = '12';
    expect(validatorMaxTurns()).toBe(12);
  });

  it('ignores a non-numeric / zero override and keeps the default', () => {
    process.env.ARGUS_HUNTER_MAX_TURNS = 'not-a-number';
    expect(hunterMaxTurns()).toBeGreaterThanOrEqual(40);
    process.env.ARGUS_HUNTER_MAX_TURNS = '0';
    expect(hunterMaxTurns()).toBeGreaterThanOrEqual(40);
  });
});
