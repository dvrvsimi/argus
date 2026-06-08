import { describe, expect, it } from 'vitest';

import { findGuardAsymmetries, guardSet } from '../../src/static-analysis/guard-asymmetry.js';
import type { RelationalGraph, RelationalNode, RelationalEdge } from '../../src/types/index.js';

function fn(id: string, over: Partial<RelationalNode> = {}): RelationalNode {
  return {
    id, file: id.split('::')[0], contract: id.split('::')[1] ?? null, name: id.split('::').pop()!,
    kind: 'function', visibility: 'external', ...over,
  };
}
function variable(id: string): RelationalNode {
  return { id, file: id.split('::')[0], contract: id.split('::')[1] ?? null, name: id.split('::').pop()!, kind: 'variable' };
}
function graph(nodes: RelationalNode[], edges: RelationalEdge[]): RelationalGraph {
  return { nodes: new Map(nodes.map((n) => [n.id, n])), edges, extractor: 'fallback' };
}

describe('guardSet — modifiers/roles only (function-level, path-sound)', () => {
  it('counts modifiers and roles', () => {
    const g = guardSet(fn('A::C::f', { modifiers: ['onlyOwner', 'nonReentrant'], roles: ['ADMIN_ROLE'] }));
    expect(g.has('mod:onlyowner')).toBe(true);
    expect(g.has('mod:nonreentrant')).toBe(true);
    expect(g.has('role:admin_role')).toBe(true);
  });

  it('does NOT count requires (path-insensitive → unsound as edge-guards)', () => {
    const g = guardSet(fn('A::C::f', {
      requires: ['require(result[id].length == 0, ConditionAlreadyResolved())', 'require(amount > 0)'],
    }));
    expect([...g].filter((x) => x.startsWith('req:')).length).toBe(0);
    expect(g.size).toBe(0);
  });

  it('does not double-count a role echoed from a modifier name', () => {
    const g = guardSet(fn('A::C::f', { modifiers: ['onlyRoles'], roles: ['onlyRoles'] }));
    expect(g.size).toBe(1);
  });
});

describe('findGuardAsymmetries — flags the weaker sibling at a shared sink', () => {
  it('callee-sink: expressExecute (CrossCurve shape) is flagged beside guarded execute', () => {
    const nodes = [
      fn('B.sol::Recv::execute', { modifiers: ['onlyGateway'] }),
      fn('B.sol::Recv::expressExecute', { modifiers: [] }),
      fn('B.sol::Recv::_execute', { visibility: 'internal' }),
    ];
    const edges: RelationalEdge[] = [
      { from: 'B.sol::Recv::execute', to: 'B.sol::Recv::_execute', kind: 'calls' },
      { from: 'B.sol::Recv::expressExecute', to: 'B.sol::Recv::_execute', kind: 'calls' },
    ];
    const leads = findGuardAsymmetries(graph(nodes, edges), { includeCalleeSinks: true });
    expect(leads.length).toBe(1);
    expect(leads[0].weak.name).toBe('expressExecute');
    expect(leads[0].strong.name).toBe('execute');
    expect(leads[0].missingGuards).toContain('mod:onlygateway');
    expect(leads[0].sinkKind).toBe('callee');
  });

  it('slot-sink: an unguarded external writer of the owner slot (uninitialized-takeover shape)', () => {
    const nodes = [
      fn('W.sol::Wallet::setOwner', { modifiers: ['onlyOwner'] }),
      fn('W.sol::Wallet::initialize', { modifiers: [] }),
      variable('W.sol::Wallet::owner'),
    ];
    const edges: RelationalEdge[] = [
      { from: 'W.sol::Wallet::setOwner', to: 'W.sol::Wallet::owner', kind: 'writes' },
      { from: 'W.sol::Wallet::initialize', to: 'W.sol::Wallet::owner', kind: 'writes' },
    ];
    const leads = findGuardAsymmetries(graph(nodes, edges));
    expect(leads.length).toBe(1);
    expect(leads[0].weak.name).toBe('initialize');
    expect(leads[0].sinkKind).toBe('slot');
    expect(leads[0].score).toBeGreaterThan(0.7); // state-write + external entry ranks high
  });

  it('does NOT flag when both siblings carry the same guard', () => {
    const nodes = [
      fn('B::C::a', { modifiers: ['onlyOwner'] }),
      fn('B::C::b', { modifiers: ['onlyOwner'] }),
      fn('B::C::sink', { visibility: 'internal' }),
    ];
    const edges: RelationalEdge[] = [
      { from: 'B::C::a', to: 'B::C::sink', kind: 'calls' },
      { from: 'B::C::b', to: 'B::C::sink', kind: 'calls' },
    ];
    expect(findGuardAsymmetries(graph(nodes, edges), { includeCalleeSinks: true })).toEqual([]);
  });

  it('does NOT flag when NO sibling guards the sink (no evidence a guard is required)', () => {
    const nodes = [
      fn('B::C::a', { modifiers: [] }),
      fn('B::C::b', { modifiers: [] }),
      variable('B::C::slot'),
    ];
    const edges: RelationalEdge[] = [
      { from: 'B::C::a', to: 'B::C::slot', kind: 'writes' },
      { from: 'B::C::b', to: 'B::C::slot', kind: 'writes' },
    ];
    expect(findGuardAsymmetries(graph(nodes, edges))).toEqual([]);
  });

  it('does NOT flag an internal/private weak caller (not attacker-reachable as an entry)', () => {
    const nodes = [
      fn('B::C::pub', { modifiers: ['onlyOwner'] }),
      fn('B::C::priv', { modifiers: [], visibility: 'internal' }),
      fn('B::C::sink', { visibility: 'internal' }),
    ];
    const edges: RelationalEdge[] = [
      { from: 'B::C::pub', to: 'B::C::sink', kind: 'calls' },
      { from: 'B::C::priv', to: 'B::C::sink', kind: 'calls' },
    ];
    expect(findGuardAsymmetries(graph(nodes, edges), { includeCalleeSinks: true })).toEqual([]);
  });
});
