import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { buildTargetedDiscoveryTasks } from '../../../src/agents/targeted-discovery.js';
import type { AuditContext, FileContent, RelationalGraph, RelationalNode } from '../../../src/types/index.js';

const discoveryRecallSource = [
  'contract DiscoveryRecall {',
  '  mapping(bytes32 => bool) public used;',
  '',
  '  function execute(address target, bytes calldata data) external {',
  '    (bool ok,) = target.call(data);',
  '    require(ok, "call failed");',
  '  }',
  '',
  '  function fill(bytes32 orderHash, bytes calldata sig, address token, address maker, uint256 amount) external {',
  '    _verifyAndConsume(orderHash, sig);',
  '    _settle(token, maker, msg.sender, amount);',
  '  }',
  '',
  '  function matchOrder(bytes32 orderHash, bytes calldata sig, address token, address maker, uint256 amount) external {',
  '    _verifyAndConsume(orderHash, sig);',
  '    _settle(token, maker, msg.sender, amount);',
  '  }',
  '',
  '  function _verifyAndConsume(bytes32 orderHash, bytes memory sig) internal {',
  '    require(sig.length != 0 && !used[orderHash], "bad order");',
  '    used[orderHash] = true;',
  '  }',
  '',
  '  function _settle(address token, address maker, address taker, uint256 amount) internal {',
  '    IERC20(token).transferFrom(maker, taker, amount);',
  '  }',
  '}',
].join('\n');

const files: FileContent[] = [{
  path: 'contracts/DiscoveryRecall.sol',
  content: discoveryRecallSource,
  chars: discoveryRecallSource.length,
}];

const arithmeticBoundarySource = [
  'interface IERC4626Like {',
  '  function maxWithdraw(address owner) external view returns (uint256);',
  '}',
  '',
  'contract ArithmeticBoundaryRecall {',
  '  IERC4626Like public vault;',
  '  function maxWithdraw(address owner) external view returns (uint256) {',
  '    return _simulateWithdraw(owner, false);',
  '  }',
  '  function previewWithdraw(uint256 assets) external view returns (uint256) {',
  '    return _simulateWithdraw(msg.sender, true) + assets;',
  '  }',
  '  function _simulateWithdraw(address owner, bool force) internal view returns (uint256) {',
  '    uint256 maxWithdraw_ = vault.maxWithdraw(owner);',
  '    if (force) {',
  '      maxWithdraw_ = maxWithdraw_ > 100 ? 100 : maxWithdraw_;',
  '    }',
  '    return Math.mulDiv(totalSupply(), 1e18, maxWithdraw_);',
  '  }',
  '  function totalSupply() internal view returns (uint256) { return 1e18; }',
  '}',
].join('\n');

const guardedArithmeticBoundarySource = [
  'interface IERC4626Like {',
  '  function maxWithdraw(address owner) external view returns (uint256);',
  '}',
  '',
  'contract GuardedArithmeticBoundary {',
  '  IERC4626Like public vault;',
  '  function maxWithdraw(address owner) external view returns (uint256) {',
  '    return _simulateWithdraw(owner);',
  '  }',
  '  function _simulateWithdraw(address owner) internal view returns (uint256) {',
  '    uint256 cap = vault.maxWithdraw(owner);',
  '    if (cap == 0) return 0;',
  '    return Math.mulDiv(totalSupply(), 1e18, cap);',
  '  }',
  '  function totalSupply() internal view returns (uint256) { return 1e18; }',
  '}',
].join('\n');

const semanticStats: RelationalGraph['semanticStats'] = {
  schemaVersion: '1.0',
  extractor: 'slither-semantic',
  functions: 5,
  operations: 8,
  valueMovements: 1,
  guards: 1,
  stateTransitions: 0,
  diagnostics: [],
};

function functionNode(
  name: string,
  signature: string,
  line: number,
  visibility: RelationalNode['visibility'],
  operations: NonNullable<NonNullable<RelationalNode['semanticSummary']>['operations']>,
  extra: Partial<RelationalNode> = {},
): RelationalNode {
  const id = `contracts/DiscoveryRecall.sol::DiscoveryRecall::${signature}`;
  return {
    id,
    file: 'contracts/DiscoveryRecall.sol',
    contract: 'DiscoveryRecall',
    name,
    kind: 'function',
    line,
    visibility,
    signature,
    reads: [],
    writes: [],
    calls: [],
    semanticSummary: {
      extractor: 'slither-semantic',
      cfgNodeCount: Math.max(1, operations.length),
      operationCount: operations.length,
      externalCallCount: operations.filter((operation) => operation.callType === 'external').length,
      lowLevelCallCount: operations.filter((operation) => operation.irType === 'LowLevelCall').length,
      valueMovementCount: operations.filter((operation) => operation.movement).length,
      guardCount: operations.filter((operation) => operation.kind === 'guard').length,
      transitionCount: 0,
      operations,
      guards: operations
        .filter((operation) => operation.kind === 'guard')
        .map((operation) => ({
          id: operation.id,
          kind: 'require',
          condition: operation.guardCondition ?? operation.expression ?? 'guard',
          line: operation.line,
        })),
    },
    ...extra,
  };
}

function recallGraph(): RelationalGraph {
  const executeId = 'contracts/DiscoveryRecall.sol::DiscoveryRecall::execute(address,bytes)';
  const fillId = 'contracts/DiscoveryRecall.sol::DiscoveryRecall::fill(bytes32,bytes,address,address,uint256)';
  const matchId = 'contracts/DiscoveryRecall.sol::DiscoveryRecall::matchOrder(bytes32,bytes,address,address,uint256)';
  const verifyId = 'contracts/DiscoveryRecall.sol::DiscoveryRecall::_verifyAndConsume(bytes32,bytes)';
  const settleId = 'contracts/DiscoveryRecall.sol::DiscoveryRecall::_settle(address,address,address,uint256)';

  return {
    extractor: 'slither',
    semanticStats,
    nodes: new Map<string, RelationalNode>([
      [executeId, functionNode('execute', 'execute(address,bytes)', 4, 'external', [{
        id: `${executeId}::node:0:ir:0`,
        kind: 'call',
        irType: 'LowLevelCall',
        target: 'target.call',
        receiver: 'target',
        method: 'call',
        args: ['data'],
        callType: 'external',
        line: 5,
        taintSources: ['target', 'data'],
      }], { calls: ['target.call'] })],
      [fillId, functionNode('fill', 'fill(bytes32,bytes,address,address,uint256)', 9, 'external', [
        { id: `${fillId}::node:0:ir:0`, kind: 'call', callType: 'internal', target: '_verifyAndConsume', method: '_verifyAndConsume', line: 10 },
        { id: `${fillId}::node:1:ir:0`, kind: 'call', callType: 'internal', target: '_settle', method: '_settle', line: 11 },
      ], { calls: ['_verifyAndConsume', '_settle'] })],
      [matchId, functionNode('matchOrder', 'matchOrder(bytes32,bytes,address,address,uint256)', 14, 'external', [
        { id: `${matchId}::node:0:ir:0`, kind: 'call', callType: 'internal', target: '_verifyAndConsume', method: '_verifyAndConsume', line: 15 },
        { id: `${matchId}::node:1:ir:0`, kind: 'call', callType: 'internal', target: '_settle', method: '_settle', line: 16 },
      ], { calls: ['_verifyAndConsume', '_settle'] })],
      [verifyId, functionNode('_verifyAndConsume', '_verifyAndConsume(bytes32,bytes)', 19, 'internal', [
        { id: `${verifyId}::node:0:guard`, kind: 'guard', guardCondition: 'sig.length != 0 && !used[orderHash]', line: 20 },
        { id: `${verifyId}::node:1:write`, kind: 'write', target: 'used', writes: ['used'], line: 21 },
      ], { reads: ['used'], writes: ['used'] })],
      [settleId, functionNode('_settle', '_settle(address,address,address,uint256)', 24, 'internal', [{
        id: `${settleId}::node:0:ir:0`,
        kind: 'call',
        callType: 'external',
        target: 'IERC20(token).transferFrom',
        method: 'transferFrom',
        line: 25,
        movement: {
          sink: 'IERC20(token).transferFrom',
          method: 'transferFrom',
          kind: 'transferFrom',
          args: ['maker', 'taker', 'amount'],
          line: 25,
        },
      }], { calls: ['IERC20(token).transferFrom'] })],
    ]),
    edges: [
      { from: fillId, to: '_verifyAndConsume', kind: 'calls', callType: 'internal', line: 10 },
      { from: fillId, to: '_settle', kind: 'calls', callType: 'internal', line: 11 },
      { from: matchId, to: '_verifyAndConsume', kind: 'calls', callType: 'internal', line: 15 },
      { from: matchId, to: '_settle', kind: 'calls', callType: 'internal', line: 16 },
    ],
    stateMachines: [],
  };
}

describe('discovery recall regression harness', () => {
  it('emits bug-finding work items for semantic-depth structural recall classes', () => {
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: recallGraph(),
    } as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, files, {
      maxTasks: 8,
      maxTasksPerFile: 8,
      maxSlicesPerTask: 8,
    });

    const dispatchTask = tasks.find((task) =>
      task.source === 'semantic-depth' &&
      task.primaryFunction === 'execute(address,bytes)' &&
      task.attackQuestion.includes('external dispatch target.call'),
    );
    expect(dispatchTask, 'tainted low-level dispatch should remain a discovery candidate').toBeDefined();
    expect(dispatchTask?.proofObligations.map((obligation) => obligation.kind)).toEqual(
      expect.arrayContaining(['actor-control', 'path-feasibility', 'value-movement']),
    );
    expect(dispatchTask?.sourceSlices.some((slice) => slice.content.includes('target.call(data)'))).toBe(true);

    const fillChainTask = tasks.find((task) =>
      task.source === 'semantic-depth' &&
      task.primaryFunction === 'fill(bytes32,bytes,address,address,uint256)' &&
      task.attackQuestion.includes('_verifyAndConsume') &&
      task.attackQuestion.includes('_settle'),
    );
    expect(fillChainTask, 'caller to internal verifier plus settlement chain should remain discoverable').toBeDefined();
    expect(fillChainTask?.proofObligations.map((obligation) => obligation.kind)).toEqual(
      expect.arrayContaining(['single-use-state', 'cross-path-reuse', 'value-movement']),
    );
    expect(fillChainTask?.sourceSlices.some((slice) => slice.content.includes('transferFrom'))).toBe(true);

    const reuseEntrypoints = tasks
      .filter((task) =>
        task.source === 'semantic-depth' &&
        task.attackQuestion.includes('_verifyAndConsume') &&
        task.attackQuestion.includes('_settle') &&
        task.proofObligations.some((obligation) => obligation.kind === 'cross-path-reuse'),
      )
      .map((task) => task.primaryFunction)
      .sort();
    expect(reuseEntrypoints).toEqual([
      'fill(bytes32,bytes,address,address,uint256)',
      'matchOrder(bytes32,bytes,address,address,uint256)',
    ]);
  });

  it('emits bug-finding work items for read-only arithmetic zero-capacity boundaries', () => {
    const arithmeticFiles: FileContent[] = [{
      path: 'contracts/ArithmeticBoundaryRecall.sol',
      content: arithmeticBoundarySource,
      chars: arithmeticBoundarySource.length,
    }];
    const context = { profile: { language: 'solidity' } } as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, arithmeticFiles, {
      maxTasks: 4,
      maxTasksPerFile: 4,
      maxSlicesPerTask: 4,
    });

    const boundaryTask = tasks.find((task) =>
      task.source === 'arithmetic-boundary' &&
      task.primaryFunction === '_simulateWithdraw' &&
      task.attackQuestion.includes('maxWithdraw_') &&
      task.attackQuestion.includes('zero liquidity/capacity'),
    );
    expect(boundaryTask, 'zero-capacity Math.mulDiv denominator should become a discovery task').toBeDefined();
    expect(boundaryTask?.hunter).toBe('precision-boundaries');
    expect(boundaryTask?.proofObligations.map((obligation) => obligation.kind)).toEqual(
      expect.arrayContaining(['denominator-zero-boundary', 'guard-dominance', 'spec-boundary']),
    );
    expect(boundaryTask?.sourceSlices.some((slice) => slice.content.includes('vault.maxWithdraw(owner)'))).toBe(true);
    expect(boundaryTask?.sourceSlices.some((slice) => slice.content.includes('Math.mulDiv'))).toBe(true);
  });

  it('does not emit arithmetic-boundary tasks when a zero guard dominates the denominator', () => {
    const arithmeticFiles: FileContent[] = [{
      path: 'contracts/GuardedArithmeticBoundary.sol',
      content: guardedArithmeticBoundarySource,
      chars: guardedArithmeticBoundarySource.length,
    }];
    const context = { profile: { language: 'solidity' } } as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, arithmeticFiles, {
      maxTasks: 4,
      maxTasksPerFile: 4,
      maxSlicesPerTask: 4,
    });

    expect(tasks.some((task) => task.source === 'arithmetic-boundary')).toBe(false);
  });

  it('covers the recorded non-Graph ERC4626 view-arithmetic recall miss when the corpus is present', () => {
    const targetPath = resolve(
      process.cwd(),
      'test/vulnerable-repos/agglayer-vault-bridge-v0.5.0/src/VaultBridgeToken.sol',
    );
    if (!existsSync(targetPath)) return;
    const source = readFileSync(targetPath, 'utf8');
    const corpusFiles: FileContent[] = [{
      path: 'src/VaultBridgeToken.sol',
      content: source,
      chars: source.length,
    }];
    const context = { profile: { language: 'solidity' } } as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, corpusFiles, {
      maxTasks: 8,
      maxTasksPerFile: 8,
      maxSlicesPerTask: 6,
    });

    const recalled = tasks.find((task) =>
      task.source === 'arithmetic-boundary' &&
      task.primaryFunction === '_simulateWithdraw' &&
      task.attackQuestion.includes('maxWithdraw_') &&
      task.sourceSlices.some((slice) => slice.content.includes('Math.mulDiv') && slice.content.includes('maxWithdraw_')),
    );
    expect(recalled, 'Agglayer ERC4626 view div-by-zero recall miss should be deterministically queued').toBeDefined();
  });
});
