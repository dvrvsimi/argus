import { describe, expect, it } from 'vitest';

import {
  hypothesisId,
  rankPairs,
  scorePair,
} from '../../src/static-analysis/slot-graph-ranker.js';
import type {
  CompositeAttackProfile,
  ReachPair,
  SiteDescriptor,
} from '../../src/static-analysis/slot-graph-types.js';

// ─── Fixture helpers ────────────────────────────────────────────────────────

function site(overrides: Partial<SiteDescriptor> = {}): SiteDescriptor {
  return {
    slotId: 'Foo::bar',
    file: 'src/Foo.sol',
    line: 100,
    endLine: 100,
    contract: 'Foo',
    function: 'someFn',
    functionVisibility: 'external',
    ...overrides,
  };
}

function pair(overrides: Partial<ReachPair> = {}): ReachPair {
  return {
    slotId: 'Foo::bar',
    write: site({ function: 'writer', line: 10 }),
    read: site({ function: 'reader', line: 50 }),
    reentrant: false,
    viaCallback: false,
    ...overrides,
  };
}

// ─── scorePair ─────────────────────────────────────────────────────────────

describe('scorePair', () => {
  it('awards +5 for reentrant W→R paths', () => {
    const { score, contributions } = scorePair(pair({ reentrant: true }));
    expect(score).toBeGreaterThanOrEqual(5);
    expect(contributions.find((c) => c.rule === 'reentrant-path')?.delta).toBe(5);
  });

  it('awards +3 for viaCallback paths (additive on top of reentrant)', () => {
    const { contributions } = scorePair(pair({ reentrant: true, viaCallback: true }));
    expect(contributions.find((c) => c.rule === 'callback-target')?.delta).toBe(3);
  });

  it('awards +3 when the read function name signals value flow', () => {
    const { contributions } = scorePair(pair({
      read: site({ function: 'withdraw' }),
    }));
    expect(contributions.find((c) => c.rule === 'value-flow-read')).toBeDefined();
  });

  it('awards +2 when the write value is caller-tainted (value-flow), naming the source', () => {
    const base = scorePair(pair());
    const { score, contributions } = scorePair(pair({
      write: site({ function: 'writer', line: 10, tainted: true, taintSources: ['amount'] }),
    }));
    const c = contributions.find((x) => x.rule === 'tainted-write');
    expect(c?.delta).toBe(2);
    expect(c?.reason).toContain('amount');
    expect(score - base.score).toBe(2);
  });

  it('does NOT award the tainted-write bonus when the write is not tainted', () => {
    const { contributions } = scorePair(pair());
    expect(contributions.some((c) => c.rule === 'tainted-write')).toBe(false);
  });

  it.each(['transfer', 'withdraw', 'seize', 'claim', 'authorize', 'allowance'])(
    'matches the value-flow regex on "%s"',
    (fnName) => {
      const { contributions } = scorePair(pair({
        read: site({ function: fnName }),
      }));
      expect(contributions.some((c) => c.rule === 'value-flow-read')).toBe(true);
    },
  );

  it('awards +2 when the write function is external (attacker-reachable)', () => {
    const { contributions } = scorePair(pair({
      write: site({ functionVisibility: 'external' }),
    }));
    expect(contributions.find((c) => c.rule === 'attacker-reachable-write')?.delta).toBe(2);
  });

  it('awards +2 for public writes as well as external', () => {
    const { contributions } = scorePair(pair({
      write: site({ functionVisibility: 'public' }),
    }));
    expect(contributions.find((c) => c.rule === 'attacker-reachable-write')).toBeDefined();
  });

  it('does NOT award attacker-reachable-write for internal or private writes', () => {
    const { contributions: int } = scorePair(pair({
      write: site({ functionVisibility: 'internal' }),
    }));
    const { contributions: prv } = scorePair(pair({
      write: site({ functionVisibility: 'private' }),
    }));
    expect(int.some((c) => c.rule === 'attacker-reachable-write')).toBe(false);
    expect(prv.some((c) => c.rule === 'attacker-reachable-write')).toBe(false);
  });

  it('awards +1 for value-bearing slot names', () => {
    const { contributions } = scorePair(pair({
      slotId: 'Token::balanceOf',
    }));
    expect(contributions.find((c) => c.rule === 'value-bearing-slot')?.delta).toBe(1);
  });

  it('applies -3 when the write site is structurally privileged', () => {
    // Tier 2 (post-protocol-agnostic): privileged detection uses the
    // `isPrivileged` flag set by slither's `is_protected()` heuristic
    // (modifier OR inline msg.sender check). No name list anymore.
    const { score, contributions } = scorePair(pair({
      reentrant: true,
      write: site({ isPrivileged: true }),
    }));
    expect(contributions.find((c) => c.rule === 'privileged-write')?.delta).toBe(-3);
    // Reentrant +5 minus privileged -3 = +2, then external write +2 = +4.
    expect(score).toBe(5 - 3 + 2);
  });

  it('does NOT apply privileged-write when isPrivileged is false even with admin-looking name', () => {
    // Pre-protocol-agnostic, a function named "onlyOwner" in modifiers
    // would trigger the rule. Now it only fires on the structural flag.
    const { contributions } = scorePair(pair({
      reentrant: true,
      // Old behaviour would catch this via the name list; new behaviour
      // must use the structural flag, which isn't set here.
      write: site({ modifiers: ['onlyOwner'], isPrivileged: false }),
    }));
    expect(contributions.some((c) => c.rule === 'privileged-write')).toBe(false);
  });

  it('+3 attacker-controlled-dispatch when write site dispatches to a param/state-derived address', () => {
    // Tier 2 protocol-agnostic: the Python extractor sets
    // `hasAttackerControlledDispatch` via dataflow on the destination of
    // any HighLevelCall / LowLevelCall in the function body. This is the
    // replacement for the Midnight-specific CALLBACK_INTERFACE_METHODS.
    const p = pair({
      write: site({ hasAttackerControlledDispatch: true }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.find((c) => c.rule === 'attacker-controlled-dispatch')?.delta).toBe(3);
  });

  it('+3 attacker-controlled-dispatch fires for read site too', () => {
    const p = pair({
      read: site({ hasAttackerControlledDispatch: true }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.find((c) => c.rule === 'attacker-controlled-dispatch')?.delta).toBe(3);
  });

  it('does NOT award attacker-controlled-dispatch when neither site has the flag', () => {
    const { contributions } = scorePair(pair());
    expect(contributions.some((c) => c.rule === 'attacker-controlled-dispatch')).toBe(false);
  });

  it('a pair with no signals lands below the default min-score', () => {
    const { score } = scorePair(pair({
      write: site({ functionVisibility: 'internal', modifiers: [] }),
      read: site({ function: 'doStuff' }),
      slotId: 'Misc::someConfig',
    }));
    expect(score).toBeLessThan(1);
  });

  it('+2 transient-reentry-slot: transient slot crossed by external call', () => {
    const lock = pair({
      slotId: 'transient::LIQUIDATION_LOCK_SLOT',
      reentrant: true,
      slotIsTransient: true,
      write: site({ function: 'take', functionVisibility: 'external' }),
      read: site({ function: 'liquidationLocked', functionVisibility: 'internal' }),
    });
    const { score, contributions } = scorePair(lock);
    // reentrant +5, attacker-reachable-write +2, transient bonus +2 = 9.
    expect(score).toBe(9);
    expect(contributions.find((c) => c.rule === 'transient-reentry-slot')?.delta).toBe(2);
  });

  it('+2 transient-reentry-slot also fires for Solidity-keyword transient slots (no prefix)', () => {
    // The fix from the review pass: prior to this, the rule only matched
    // slotIds starting with `transient::`. AggLayer's `transient uint64`
    // declarations produce slotIds like `AgglayerGateway::_initializerVersion`
    // with `isTransient: true` on the SlotDescriptor. The pair now carries
    // a stamped `slotIsTransient` flag so both shapes earn the bonus.
    const p = pair({
      slotId: 'AgglayerGateway::_initializerVersion',
      slotIsTransient: true,
      reentrant: true,
      write: site({ function: 'doInit', functionVisibility: 'external' }),
      read: site({ function: 'readInit', functionVisibility: 'internal' }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.find((c) => c.rule === 'transient-reentry-slot')?.delta).toBe(2);
  });

  it('does NOT award transient-reentry-slot when the slot is transient but path is internal', () => {
    const lock = pair({
      slotId: 'transient::LIQUIDATION_LOCK_SLOT',
      slotIsTransient: true,
      reentrant: false,
      write: site({ functionVisibility: 'internal' }),
      read: site({ functionVisibility: 'internal' }),
    });
    const { contributions } = scorePair(lock);
    expect(contributions.some((c) => c.rule === 'transient-reentry-slot')).toBe(false);
  });

  it('does NOT award transient-reentry-slot when slotIsTransient is absent (legacy artifact)', () => {
    // Old artifacts pre-review-pass don't carry the flag. Treat as false.
    const p = pair({
      slotId: 'transient::SomeOld',
      reentrant: true,
      write: site({ functionVisibility: 'external' }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.some((c) => c.rule === 'transient-reentry-slot')).toBe(false);
  });

  it('+1 assembly-write-non-assembly-read: write inside assembly, read outside', () => {
    const p = pair({
      reentrant: true,
      write: site({ viaAssembly: true }),
      read: site({ viaAssembly: false }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.find((c) => c.rule === 'assembly-write-non-assembly-read')?.delta).toBe(1);
  });

  it('does NOT award assembly bonus when both sites are in assembly', () => {
    const p = pair({
      reentrant: true,
      write: site({ viaAssembly: true }),
      read: site({ viaAssembly: true }),
    });
    const { contributions } = scorePair(p);
    expect(contributions.some((c) => c.rule === 'assembly-write-non-assembly-read')).toBe(false);
  });

  it('+1 delegatecall-surface: either site reached via delegatecall', () => {
    const writeViaDelegate = pair({
      reentrant: true,
      write: site({ viaDelegatecall: true }),
      read: site({ viaDelegatecall: false }),
    });
    const readViaDelegate = pair({
      reentrant: true,
      write: site({ viaDelegatecall: false }),
      read: site({ viaDelegatecall: true }),
    });
    for (const p of [writeViaDelegate, readViaDelegate]) {
      const { contributions } = scorePair(p);
      expect(contributions.find((c) => c.rule === 'delegatecall-surface')?.delta).toBe(1);
    }
  });

  it('-2 constructor-write: write happens at deployment, not re-triggerable', () => {
    for (const fn of ['<constructor>', 'slitherConstructorConstantVariables']) {
      const p = pair({
        reentrant: true,
        write: site({ function: fn, functionVisibility: 'public' }),
      });
      const { contributions } = scorePair(p);
      expect(contributions.find((c) => c.rule === 'constructor-write')?.delta).toBe(-2);
    }
  });

  it('rewards the LIQUIDATION_LOCK_SLOT pattern at score 12 (matches Midnight extraction)', () => {
    // Mirrors the run7 + manual-validation finding: take's lock cycle
    // crossed by callbacks is the highest-quality composite signal.
    // Validated against the live Midnight extraction (top-3 hypothesis).
    const lock = pair({
      slotId: 'transient::LIQUIDATION_LOCK_SLOT',
      slotIsTransient: true,
      reentrant: true,
      viaCallback: true,
      write: site({
        contract: 'Midnight',
        function: 'take',
        functionVisibility: 'external',
        line: 444,
        viaAssembly: true,
      }),
      read: site({
        contract: 'Midnight',
        function: 'liquidationLocked',
        functionVisibility: 'internal',
        line: 938,
        // Real Midnight: liquidationLocked reads the slot via the tGet
        // helper which uses TLOAD assembly — both write AND read are in
        // assembly so the asymmetry bonus doesn't fire.
        viaAssembly: true,
      }),
    });
    const { score } = scorePair(lock);
    // reentrant +5, callback +3, attacker-reachable write +2,
    // transient-reentry-slot +2 = 12. (No value-flow-read because
    // 'liquidationLocked' doesn't match the regex; no assembly bonus
    // because both sites are in assembly.)
    expect(score).toBe(12);
  });

  it('the Midnight take→liquidate reentrant + value-flow shape scores high', () => {
    // Mirrors the lossFactor (write in liquidate at L631) → _updatePosition
    // (read at L843) reentrant case the Certora research surfaced.
    const lossFactor = pair({
      slotId: 'Midnight::marketState.lossFactor',
      write: site({
        contract: 'Midnight',
        function: 'liquidate',
        functionVisibility: 'external',
        line: 631,
      }),
      read: site({
        contract: 'Midnight',
        function: '_updatePosition',
        functionVisibility: 'internal',
        line: 843,
      }),
      reentrant: true,
      viaCallback: true,
    });
    const { score, contributions } = scorePair(lossFactor);
    // reentrant +5, callback +3, attacker-reachable write +2 = 10.
    // No value-bearing-slot bump because the slotId doesn't match the
    // narrower regex; no value-flow-read because the read function name
    // ("_updatePosition") doesn't match.
    expect(score).toBe(10);
    expect(contributions.map((c) => c.rule).sort()).toEqual([
      'attacker-reachable-write',
      'callback-target',
      'reentrant-path',
    ]);
  });
});

// ─── rankPairs (cap, sort, threshold) ──────────────────────────────────────

describe('rankPairs', () => {
  it('caps the output at maxHypotheses', () => {
    const many: ReachPair[] = Array.from({ length: 100 }, (_, i) =>
      pair({
        slotId: `S::s${i}`,
        write: site({ line: i, contract: 'C', function: `w${i}` }),
        read: site({ line: i + 1000, contract: 'C', function: `r${i}` }),
        reentrant: true,
        viaCallback: true,
      }),
    );
    const ranked = rankPairs(many, { maxHypotheses: 10 });
    expect(ranked.length).toBe(10);
  });

  it('drops pairs below the min-score threshold', () => {
    const interesting = pair({ reentrant: true });
    const boring = pair({
      write: site({ functionVisibility: 'internal' }),
      read: site({ function: 'doStuff' }),
      slotId: 'Misc::someConfig',
    });
    const ranked = rankPairs([interesting, boring], { minScore: 5 });
    expect(ranked.length).toBe(1);
    expect(ranked[0].pair.reentrant).toBe(true);
  });

  it('sorts descending by score, breaking ties by reentrant-first', () => {
    const aReentrant = pair({
      slotId: 'A::a',
      reentrant: true,
      write: site({ contract: 'A', function: 'wa' }),
      read: site({ contract: 'A', function: 'transfer' }),
    });
    const bNonReentrant = pair({
      slotId: 'B::b',
      reentrant: false,
      viaCallback: true, // +3
      write: site({ contract: 'B', function: 'wb' }),
      read: site({ contract: 'B', function: 'transfer' }),
    });
    // aReentrant: +5 reentrant +2 external +3 value-flow = 10
    // bNonReentrant: +3 callback +2 external +3 value-flow = 8
    const ranked = rankPairs([bNonReentrant, aReentrant]);
    expect(ranked[0].pair.slotId).toBe('A::a');
    expect(ranked[1].pair.slotId).toBe('B::b');
  });

  it('preserves the heuristic-breakdown so transparency is observable', () => {
    const ranked = rankPairs([pair({ reentrant: true })]);
    expect(ranked[0].scoreBreakdown.length).toBeGreaterThan(0);
    expect(ranked[0].scoreBreakdown[0]).toHaveProperty('rule');
    expect(ranked[0].scoreBreakdown[0]).toHaveProperty('delta');
    expect(ranked[0].scoreBreakdown[0]).toHaveProperty('reason');
  });

  it('summary string includes both sites and the score', () => {
    const ranked = rankPairs([pair({ reentrant: true })]);
    const s = ranked[0].summary;
    expect(s).toContain('Foo::bar');
    expect(s).toContain('writer');
    expect(s).toContain('reader');
    expect(s).toMatch(/score \d+/);
    expect(s).toContain('reentrant');
  });

  it('summary surfaces the value-flow taint flag (so the LLM sees it, not just the score)', () => {
    const ranked = rankPairs([pair({
      write: site({ function: 'writer', line: 10, tainted: true, taintSources: ['amount'] }),
    })]);
    expect(ranked[0].summary).toContain('tainted-write:amount');
  });
});

// ─── compositeAttackProfile-driven rules ───────────────────────────────────

describe('scorePair with compositeAttackProfile', () => {
  it('+default 3 for valueBearingSlot match', () => {
    const profile: CompositeAttackProfile = {
      valueBearingSlots: ['Midnight::marketState'],
    };
    const p = pair({ slotId: 'Midnight::marketState', reentrant: true });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-value-bearing-slot')?.delta).toBe(3);
  });

  it('does NOT fire valueBearingSlot when slot not listed', () => {
    const profile: CompositeAttackProfile = {
      valueBearingSlots: ['Other::slot'],
    };
    const { contributions } = scorePair(pair({ slotId: 'Midnight::marketState' }), profile);
    expect(contributions.some((c) => c.rule === 'profile-value-bearing-slot')).toBe(false);
  });

  it('-5 penalty for falsePositiveSlot match', () => {
    const profile: CompositeAttackProfile = {
      falsePositiveSlots: ['Midnight::INITIAL_CHAIN_ID'],
    };
    const p = pair({ slotId: 'Midnight::INITIAL_CHAIN_ID', reentrant: true });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-false-positive-slot')?.delta).toBe(-5);
  });

  it('+2 dispatcher-function bonus when write fn qualified-name matches', () => {
    const profile: CompositeAttackProfile = {
      dispatcherFunctions: ['Midnight::multicall'],
    };
    const p = pair({
      write: site({ contract: 'Midnight', function: 'multicall' }),
    });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-dispatcher-function')?.delta).toBe(2);
  });

  it('+2 dispatcher-function bonus also fires when read fn matches (W or R)', () => {
    const profile: CompositeAttackProfile = {
      dispatcherFunctions: ['Foo::dispatch'],
    };
    const p = pair({
      read: site({ contract: 'Foo', function: 'dispatch' }),
    });
    const { contributions } = scorePair(p, profile);
    expect(contributions.some((c) => c.rule === 'profile-dispatcher-function')).toBe(true);
  });

  it('+3 snapshot-bound-function bonus for matching function', () => {
    const profile: CompositeAttackProfile = {
      snapshotBoundFunctions: ['SSV::liquidate'],
    };
    const p = pair({
      write: site({ contract: 'SSV', function: 'liquidate' }),
    });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-snapshot-bound-function')?.delta).toBe(3);
  });

  it('+2 transient-lock-slot bonus when slot ID matches profile list', () => {
    const profile: CompositeAttackProfile = {
      transientLockSlots: ['transient::slot::LIQUIDATION_LOCK_SLOT'],
    };
    const p = pair({
      slotId: 'transient::slot::LIQUIDATION_LOCK_SLOT',
      reentrant: true,
    });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-transient-lock-slot')?.delta).toBe(2);
  });

  it('+2 high-leverage-invariant-slot bonus when slot in invariants list', () => {
    const profile: CompositeAttackProfile = {
      highLeverageInvariants: [
        { slot: 'Midnight::marketState', field: 'lossFactor', claim: 'monotone' },
      ],
    };
    const p = pair({ slotId: 'Midnight::marketState' });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-high-leverage-invariant-slot')?.delta).toBe(2);
  });

  it('profile-supplied ranking.bonuses override defaults', () => {
    const profile: CompositeAttackProfile = {
      valueBearingSlots: ['X::slot'],
      ranking: { bonuses: { valueBearingSlot: 7 } },
    };
    const p = pair({ slotId: 'X::slot' });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-value-bearing-slot')?.delta).toBe(7);
  });

  it('profile-supplied ranking.penalties override defaults', () => {
    const profile: CompositeAttackProfile = {
      falsePositiveSlots: ['Junk::slot'],
      ranking: { penalties: { falsePositiveSlot: -10 } },
    };
    const p = pair({ slotId: 'Junk::slot', reentrant: true });
    const { contributions } = scorePair(p, profile);
    expect(contributions.find((c) => c.rule === 'profile-false-positive-slot')?.delta).toBe(-10);
  });

  it('no profile passed → no profile rules fire (back-compat)', () => {
    const p = pair({ slotId: 'Midnight::marketState', reentrant: true });
    const { contributions } = scorePair(p);
    expect(contributions.every((c) => !c.rule.startsWith('profile-'))).toBe(true);
  });

  it('rankPairs threads profile through and reflects in scores', () => {
    const profile: CompositeAttackProfile = {
      valueBearingSlots: ['Foo::balance'],
      ranking: { bonuses: { valueBearingSlot: 5 } },
    };
    const ranked = rankPairs(
      [pair({ slotId: 'Foo::balance', reentrant: true })],
      { profile },
    );
    expect(ranked.length).toBe(1);
    expect(ranked[0].scoreBreakdown.some(
      (c) => c.rule === 'profile-value-bearing-slot' && c.delta === 5,
    )).toBe(true);
  });
});

// ─── hypothesisId stability ────────────────────────────────────────────────

describe('hypothesisId', () => {
  it('produces stable IDs across runs (no Date/Math.random in formula)', () => {
    const p = pair({
      write: site({ file: 'a.sol', line: 10 }),
      read: site({ file: 'a.sol', line: 50 }),
    });
    expect(hypothesisId(p)).toBe('Foo::bar::a.sol:10::->::a.sol:50');
    // Re-call produces identical id.
    expect(hypothesisId(p)).toBe(hypothesisId(p));
  });

  it('distinguishes different write lines for the same slot', () => {
    const p1 = pair({ write: site({ line: 10 }) });
    const p2 = pair({ write: site({ line: 11 }) });
    expect(hypothesisId(p1)).not.toBe(hypothesisId(p2));
  });
});
