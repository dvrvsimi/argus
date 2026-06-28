import { describe, expect, it } from 'vitest';

import { findApprovalDrains } from '../../src/static-analysis/approval-drain.js';
import type { SiteDescriptor, SlotGraphArtifact } from '../../src/static-analysis/slot-graph-types.js';

function site(over: Partial<SiteDescriptor>): SiteDescriptor {
  return {
    slotId: 'C::balances', file: 'C.sol', line: 10, endLine: 10, contract: 'C', function: 'swap',
    functionVisibility: 'external', ...over,
  };
}
function artifact(writes: SiteDescriptor[], reads: SiteDescriptor[] = []): SlotGraphArtifact {
  return {
    schemaVersion: '2.0', generatedAt: '', repoPath: '', scopeGlobs: [], slitherVersion: '',
    slots: [], writes, reads, pairs: [], diagnostics: [],
  };
}

describe('findApprovalDrains — attacker-controlled dispatch with no privilege gate', () => {
  it('flags a public function with attacker-controlled dispatch on a value-bearing slot', () => {
    const leads = findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false }),
    ]));
    expect(leads.length).toBe(1);
    expect(leads[0].function).toBe('swap');
    expect(leads[0].valueBearing).toBe(true);
    expect(leads[0].score).toBeGreaterThan(0.7);
  });

  it('does NOT flag a PRIVILEGED dispatcher (admin-gated)', () => {
    expect(findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: true }),
    ]))).toEqual([]);
  });

  it('does NOT flag an internal/private function (not attacker-reachable)', () => {
    expect(findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false, functionVisibility: 'internal' }),
    ]))).toEqual([]);
  });

  it('does NOT flag a function WITHOUT attacker-controlled dispatch', () => {
    expect(findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: false, isPrivileged: false }),
    ]))).toEqual([]);
  });

  it('aggregates multiple sites in one function into a single lead', () => {
    const leads = findApprovalDrains(artifact([
      site({ slotId: 'C::x', dispatchTargetIsParam: true, line: 10 }),
      site({ slotId: 'C::balances', dispatchTargetIsParam: true, line: 20 }),
    ]));
    expect(leads.length).toBe(1);
    expect(leads[0].valueBearing).toBe(true); // prefers the value-bearing site as representative
  });

  it('scores higher when the attacker also controls a written value (tainted) in the same fn', () => {
    const withTaint = findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false, tainted: true, taintSources: ['amount'] }),
    ]));
    const withoutTaint = findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false }),
    ]));
    expect(withTaint[0].alsoTaintedWrite).toBe(true);
    expect(withTaint[0].score).toBeGreaterThan(withoutTaint[0].score);
  });

  // A2: privilege-modifier fallback (slither's is_protected misses some onlyAdmin-style guards)
  it('does NOT flag a function carrying an access-control modifier even if isPrivileged is unset', () => {
    expect(findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false, modifiers: ['onlyAdmin'] }),
    ]))).toEqual([]);
  });

  it('STILL flags when the only modifier is non-access-control (e.g. nonReentrant)', () => {
    const leads = findApprovalDrains(artifact([
      site({ dispatchTargetIsParam: true, isPrivileged: false, modifiers: ['nonReentrant'] }),
    ]));
    expect(leads.length).toBe(1);
  });
});
