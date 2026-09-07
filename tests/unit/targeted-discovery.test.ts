import { describe, expect, it } from 'vitest';

import {
  buildTargetedDiscoveryTasks,
  formatDiscoveryTaskPrompt,
} from '../../src/agents/targeted-discovery.js';
import type { AuditContext, FileContent, RelationalGraph, RelationalNode } from '../../src/types/index.js';

const vaultSource = [
  'contract Vault {',
  '  address public owner;',
  '  uint256 public totalAssets;',
  '  uint256 public pendingClaims;',
  '  modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }',
  '  function setOwner(address next) external onlyOwner {',
  '    owner = next;',
  '  }',
  '  function initialize(address next) external {',
  '    owner = next;',
  '  }',
  '  function price() public view returns (uint256) {',
  '    return totalAssets / 1e18;',
  '  }',
  '  function redeem(uint256 amount) external {',
  '    uint256 p = price();',
  '    token.transfer(msg.sender, amount * p);',
  '  }',
  '}',
].join('\n');

const files: FileContent[] = [{
  path: 'contracts/Vault.sol',
  content: vaultSource,
  chars: vaultSource.length,
}];

const routerSource = [
  'contract Router {',
  '  function execute(address target, bytes calldata data) external {',
  '    (bool ok,) = target.call(data);',
  '    require(ok, "call failed");',
  '  }',
  '}',
].join('\n');

const exchangeSource = [
  'contract Exchange {',
  '  mapping(bytes32 => bool) public used;',
  '  function fill(bytes32 orderHash, bytes calldata sig, address token, address maker, uint256 amount) external {',
  '    _verifyAndConsume(orderHash, sig);',
  '    _settle(token, maker, msg.sender, amount);',
  '  }',
  '  function _verifyAndConsume(bytes32 orderHash, bytes memory sig) internal {',
  '    require(!used[orderHash], "used");',
  '    used[orderHash] = true;',
  '  }',
  '  function _settle(address token, address maker, address taker, uint256 amount) internal {',
  '    IERC20(token).transferFrom(maker, taker, amount);',
  '  }',
  '}',
].join('\n');

function graph(): RelationalGraph {
  return {
    extractor: 'fallback',
    nodes: new Map([
      ['contracts/Vault.sol::Vault::initialize(address)', {
        id: 'contracts/Vault.sol::Vault::initialize(address)',
        file: 'contracts/Vault.sol',
        contract: 'Vault',
        name: 'initialize',
        kind: 'function',
        line: 9,
        visibility: 'external',
        writes: ['owner'],
        reads: [],
        calls: [],
      }],
      ['contracts/Vault.sol::Vault::setOwner(address)', {
        id: 'contracts/Vault.sol::Vault::setOwner(address)',
        file: 'contracts/Vault.sol',
        contract: 'Vault',
        name: 'setOwner',
        kind: 'function',
        line: 6,
        visibility: 'external',
        modifiers: ['onlyOwner'],
        writes: ['owner'],
        reads: [],
        calls: [],
      }],
      ['contracts/Vault.sol::Vault::price()', {
        id: 'contracts/Vault.sol::Vault::price()',
        file: 'contracts/Vault.sol',
        contract: 'Vault',
        name: 'price',
        kind: 'function',
        line: 12,
        visibility: 'public',
        mutability: 'view',
        reads: ['totalAssets'],
        writes: [],
        calls: [],
      }],
    ]),
    edges: [
      { from: 'contracts/Vault.sol::Vault::initialize(address)', to: 'owner', kind: 'writes', line: 10 },
      { from: 'contracts/Vault.sol::Vault::setOwner(address)', to: 'owner', kind: 'writes', line: 7 },
      { from: 'contracts/Vault.sol::Vault::price()', to: 'totalAssets', kind: 'reads', line: 13 },
    ],
    stateMachines: [],
  };
}

describe('targeted discovery task builder', () => {
  it.each(['range', 'line-only', 'invalid-range', 'missing-location', 'missing-node', 'same-signature'] as const)(
    'preserves exact related overload identity with %s metadata', (mode) => {
      const weakFile = 'contracts/Weak.sol';
      const relatedFile = 'contracts/Related.sol';
      const weak: RelationalNode = { id: `${weakFile}::Weak::inspect()`, kind: 'function', file: weakFile,
        name: 'inspect', contract: 'Weak', line: 1, reads: ['syntheticSlot'],
        sourceRange: { startLine: 1, endLine: 1, extractor: 'fallback' } };
      const first: RelationalNode = { id: `${relatedFile}::First::inspect(uint256)`, kind: 'function', file: relatedFile,
        name: 'inspect', contract: 'First', signature: 'inspect(uint256)', line: 1,
        sourceRange: { startLine: 1, endLine: 1, extractor: 'fallback' } };
      const signature = mode === 'same-signature' ? 'inspect(uint256)' : 'inspect(address)';
      const selected: RelationalNode = { id: `${relatedFile}::Second::${signature}`, kind: 'function', file: relatedFile,
        name: 'inspect', contract: 'Second', signature,
        ...(mode === 'missing-location' ? {} : { line: 32 }),
        ...(['line-only', 'missing-location'].includes(mode) ? {} : {
          sourceRange: { startLine: mode === 'invalid-range' ? 0 : 32, endLine: 32, extractor: 'fallback' as const },
        }),
      };
      const source = ['function inspect(uint256 x) external { wrongRelatedMarker(); }',
        ...(mode === 'missing-node' ? [] : [...Array.from({ length: 30 }, () => ''),
          `function inspect(${mode === 'same-signature' ? 'uint256' : 'address'} x) external { selectedRelatedMarker(); }`])].join('\n');
      const graphNodes = mode === 'missing-node' ? [weak, first] : [weak, first, selected];
      const relationalGraph: RelationalGraph = { extractor: 'fallback', nodes: new Map(graphNodes.map((node) => [node.id, node])),
        edges: [], stateMachines: [] };
      const taskContext = { profile: { language: 'solidity' }, relationalGraph, guardAsymmetryLeads: [{
        sinkKind: 'slot', sinkId: 'synthetic-slot', sinkName: 'synthetic-slot', weak: { ...weak, guards: [] },
        strong: { ...selected, guards: ['synthetic-control'] }, missingGuards: ['synthetic-control'],
        score: 0.9, rationale: 'synthetic-comparison',
      }] } as unknown as AuditContext;
      for (const reverse of [false, true]) {
        if (reverse) relationalGraph.nodes = new Map([...relationalGraph.nodes].reverse());
        const tasks = buildTargetedDiscoveryTasks(taskContext, [
          { path: weakFile, content: 'function inspect() external {}\nuint256 syntheticSlot;', chars: 53 },
          { path: relatedFile, content: source, chars: source.length },
        ], { maxSlicesPerTask: 2, analysisFacts: [] });
        expect(tasks).toHaveLength(1);
        expect(tasks[0].sourceSlices.length).toBeLessThanOrEqual(2);
        const related = tasks[0].sourceSlices.filter((slice) => slice.file === relatedFile);
        if (mode === 'missing-location' || mode === 'missing-node') expect(related).toEqual([]);
        else {
          expect(related).toHaveLength(1);
          expect(related[0].content).toContain('selectedRelatedMarker');
          expect(related[0].content).not.toContain('wrongRelatedMarker');
          expect(related[0].reason).toContain(selected.id);
          if (mode === 'line-only' || mode === 'invalid-range') expect(related[0].reason).toContain('function line');
        }
      }
    },
  );

  it('keeps distinct related identities when comparison seeds merge', () => {
    const primaryFile = 'contracts/Primary.sol';
    const relatedFile = 'contracts/Comparisons.sol';
    const primary: RelationalNode = { id: `${primaryFile}::inspect()`, kind: 'function', file: primaryFile, name: 'inspect', contract: 'Primary', line: 1 };
    const related: RelationalNode[] = [1, 32].map((line, index) => ({
      id: `${relatedFile}::${index === 0 ? 'First' : 'Second'}::inspect(uint256)`, kind: 'function',
      file: relatedFile, name: 'inspect', contract: index === 0 ? 'First' : 'Second', signature: 'inspect(uint256)', line,
    }));
    const source = ['function inspect(uint256 x) external { firstRelatedMarker(); }',
      ...Array.from({ length: 30 }, () => ''), 'function inspect(uint256 x) external { secondRelatedMarker(); }'].join('\n');
    const taskContext = { profile: { language: 'solidity' },
      relationalGraph: { extractor: 'fallback', nodes: new Map([primary, ...related].map((node) => [node.id, node])), edges: [], stateMachines: [] },
      guardAsymmetryLeads: related.map((strong) => ({ sinkKind: 'slot', sinkId: 'synthetic-slot', sinkName: 'synthetic-slot',
        weak: { ...primary, guards: [] }, strong: { ...strong, guards: ['synthetic-control'] },
        missingGuards: ['synthetic-control'], score: 0.9, rationale: 'synthetic-comparison' })),
    } as unknown as AuditContext;
    const tasks = buildTargetedDiscoveryTasks(taskContext, [
      { path: primaryFile, content: 'function inspect() external {}', chars: 30 },
      { path: relatedFile, content: source, chars: source.length },
    ], { maxSlicesPerTask: 3, analysisFacts: [] });
    expect(tasks).toHaveLength(1);
    const relatedSlices = tasks[0].sourceSlices.filter((slice) => slice.file === relatedFile);
    expect(relatedSlices).toHaveLength(2);
    expect(relatedSlices.map((slice) => slice.content).join('\n')).toContain('firstRelatedMarker');
    expect(relatedSlices.map((slice) => slice.content).join('\n')).toContain('secondRelatedMarker');
  });

  it.each(['signature', 'node-id', 'same-signature', 'line-only', 'missing-signature', 'bare-name'] as const)(
    'selects bounded primary source by %s rather than graph insertion order', (mode) => {
      const path = 'contracts/Overloaded.sol';
      const source = [
        'contract First {', 'function inspect(uint256 x) external { firstMarker(); }', '}',
        ...Array.from({ length: 30 }, () => ''),
        'contract Second {', 'function inspect(address x) external { selectedMarker(); }', '}',
        ...Array.from({ length: 30 }, () => ''),
        'contract Tail { function tail() external {} }',
      ].join('\n');
      const sourceFiles = [{ path, content: source, chars: source.length }];
      const selectedLine = 35;
      const wantedSignature = mode === 'same-signature' ? 'inspect(uint256)' : 'inspect(address)';
      const first: RelationalNode = {
        id: `${path}::First::inspect(uint256)`, kind: 'function', file: path, name: 'inspect', contract: 'First',
        signature: 'inspect(uint256)', line: 2, sourceRange: { startLine: 2, endLine: 2, extractor: 'fallback' },
      };
      const selected: RelationalNode = {
        id: `${path}::Second::${wantedSignature}`, kind: 'function', file: path, name: 'inspect', contract: 'Second',
        signature: wantedSignature, line: selectedLine,
        ...(mode === 'line-only' ? {} : { sourceRange: { startLine: selectedLine, endLine: selectedLine, extractor: 'fallback' as const } }),
      };
      const neighbor: RelationalNode = {
        id: 'contracts/Other.sol::wrongNeighbor()', kind: 'function', file: 'contracts/Other.sol', name: 'wrongNeighbor', contract: 'Other', line: 1,
      };
      const relationalGraph: RelationalGraph = {
        extractor: 'fallback', nodes: new Map([first, selected, neighbor].map((node) => [node.id, node])),
        edges: [{ from: first.id, to: neighbor.id, kind: 'calls', line: 2 }], stateMachines: [],
      };
      const requestedFunction = mode === 'missing-signature' ? 'inspect(bytes32)'
        : mode === 'bare-name' ? 'inspect' : wantedSignature;
      const taskContext = {
        profile: { language: 'solidity' }, relationalGraph,
        ...(mode === 'node-id' ? { guardAsymmetryLeads: [{
          sinkKind: 'slot', sinkId: 'synthetic-slot', sinkName: 'synthetic-slot',
          weak: { id: selected.id, file: path, name: 'inspect', visibility: 'external', guards: [] },
          strong: { id: first.id, name: 'inspect', guards: ['synthetic-control'] },
          missingGuards: ['synthetic-control'], score: 0.9, rationale: 'synthetic-comparison',
        }] } : { approvalDrainLeads: [{
          contract: 'Second', function: requestedFunction, file: path, line: selectedLine,
          slotId: 'synthetic-slot', score: 0.9,
        }] }),
      } as unknown as AuditContext;
      for (const reverse of [false, true]) {
        if (reverse) relationalGraph.nodes = new Map([...relationalGraph.nodes].reverse());
        const tasks = buildTargetedDiscoveryTasks(taskContext, [
          ...sourceFiles, { path: neighbor.file, content: 'function wrongNeighbor() external {}', chars: 36 },
        ], { analysisFacts: [] });
        expect(tasks).toHaveLength(1);
        expect(tasks[0].sourceSlices[0].content).toContain('selectedMarker');
        expect(tasks[0].sourceSlices[0].content).not.toContain('firstMarker');
        if (mode !== 'node-id') expect(tasks[0].relatedFiles).not.toContain(neighbor.file);
        if (mode === 'missing-signature') expect(tasks[0].sourceSlices[0].reason).toBe('primary suspicious line');
      }
    },
  );

  it('does not coalesce distinct relational nodes with the same bare name', () => {
    const path = 'contracts/Two.sol';
    const source = ['function inspect(uint256 x) external { firstMarker(); }',
      ...Array.from({ length: 30 }, () => ''), 'function inspect(address x) external { secondMarker(); }'].join('\n');
    const nodes: RelationalNode[] = [
      { id: `${path}::One::inspect(uint256)`, contract: 'One', name: 'inspect', kind: 'function', file: path, line: 1 },
      { id: `${path}::Two::inspect(address)`, contract: 'Two', name: 'inspect', kind: 'function', file: path, line: 32 },
    ];
    const taskContext = {
      profile: { language: 'solidity' },
      relationalGraph: { extractor: 'fallback', nodes: new Map(nodes.map((node) => [node.id, node])), edges: [], stateMachines: [] },
      guardAsymmetryLeads: nodes.map((node) => ({
        sinkKind: 'slot', sinkId: 'synthetic-slot', sinkName: 'synthetic-slot', weak: { ...node, guards: [] },
        strong: { id: 'absent::strong()', name: 'strong', guards: ['synthetic-control'] },
        missingGuards: ['synthetic-control'], score: 0.9, rationale: 'synthetic-comparison',
      })),
    } as unknown as AuditContext;
    const tasks = buildTargetedDiscoveryTasks(taskContext, [{ path, content: source, chars: source.length }], { analysisFacts: [] });
    expect(tasks).toHaveLength(2);
    expect(new Set(tasks.map((task) => task.id)).size).toBe(2);
    expect(tasks.some((task) => task.sourceSlices[0].content.includes('firstMarker'))).toBe(true);
    expect(tasks.some((task) => task.sourceSlices[0].content.includes('secondMarker'))).toBe(true);
    expect(tasks.every((task) => !(task.sourceSlices[0].content.includes('firstMarker') && task.sourceSlices[0].content.includes('secondMarker')))).toBe(true);
  });

  it('turns guard-asymmetry leads into capped source-complete microtasks', () => {
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: graph(),
      guardAsymmetryLeads: [{
        sinkKind: 'slot',
        sinkId: 'owner',
        sinkName: 'owner',
        weak: { id: 'contracts/Vault.sol::Vault::initialize(address)', name: 'initialize', file: 'contracts/Vault.sol', visibility: 'external', guards: [] },
        strong: { id: 'contracts/Vault.sol::Vault::setOwner(address)', name: 'setOwner', guards: ['mod:onlyowner'] },
        missingGuards: ['mod:onlyowner'],
        score: 0.9,
        rationale: 'owner written by initialize and setOwner, but only setOwner is guarded',
      }],
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, files);

    expect(tasks).toHaveLength(1);
    expect(tasks[0].hunter).toBe('access-control');
    expect(tasks[0].sourceSlices.some((slice) => slice.content.includes('function initialize'))).toBe(true);
    expect(tasks[0].sourceSlices.some((slice) => slice.content.includes('function setOwner'))).toBe(true);
    expect(tasks[0].proofObligations.map((item) => item.kind)).toContain('guard-dominance');
  });

  it('does not let deterministic leads explode beyond configured caps', () => {
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: graph(),
      guardAsymmetryLeads: Array.from({ length: 5 }, (_, index) => ({
        sinkKind: 'slot' as const,
        sinkId: `owner${index}`,
        sinkName: `owner${index}`,
        weak: { id: 'contracts/Vault.sol::Vault::initialize(address)', name: 'initialize', file: 'contracts/Vault.sol', visibility: 'external', guards: [] },
        strong: { id: 'contracts/Vault.sol::Vault::setOwner(address)', name: 'setOwner', guards: ['mod:onlyowner'] },
        missingGuards: ['mod:onlyowner'],
        score: 0.9 - index * 0.01,
        rationale: 'guard mismatch',
      })),
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, files, { maxTasks: 2, maxTasksPerFile: 1 });

    expect(tasks).toHaveLength(1);
  });

  it('allows targeted discovery to be capped to zero without disabling the rest of hunting', () => {
    const previous = process.env.ARGUS_TARGETED_DISCOVERY_MAX_TASKS;
    process.env.ARGUS_TARGETED_DISCOVERY_MAX_TASKS = '0';
    try {
      const context = {
        profile: { language: 'solidity' },
        relationalGraph: graph(),
        guardAsymmetryLeads: [{
          sinkKind: 'slot',
          sinkId: 'owner',
          sinkName: 'owner',
          weak: { id: 'contracts/Vault.sol::Vault::initialize(address)', name: 'initialize', file: 'contracts/Vault.sol', visibility: 'external', guards: [] },
          strong: { id: 'contracts/Vault.sol::Vault::setOwner(address)', name: 'setOwner', guards: ['mod:onlyowner'] },
          missingGuards: ['mod:onlyowner'],
          score: 0.9,
          rationale: 'guard mismatch',
        }],
      } as unknown as AuditContext;

      expect(buildTargetedDiscoveryTasks(context, files)).toHaveLength(0);
    } finally {
      if (previous === undefined) delete process.env.ARGUS_TARGETED_DISCOVERY_MAX_TASKS;
      else process.env.ARGUS_TARGETED_DISCOVERY_MAX_TASKS = previous;
    }
  });

  it('creates an arithmetic-boundary task for an unguarded zero-capacity denominator', () => {
    const source = [
      'contract Adapter {',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    uint256 capacity = vault.maxWithdraw(address(this));',
      '    return Math.mulDiv(amount, 1e18, capacity);',
      '  }',
      '}',
    ].join('\n');
    const arithmeticFiles = [{ path: 'contracts/Adapter.sol', content: source, chars: source.length }];
    const tasks = buildTargetedDiscoveryTasks(
      { profile: { language: 'solidity' } } as unknown as AuditContext,
      arithmeticFiles,
      { maxTasksPerFile: 8 },
    );
    expect(tasks.some((task) => task.source === 'arithmetic-boundary' && task.primaryFunction === 'preview')).toBe(true);
  });

  it('covers native division, division assignment, qualified mulDiv, members, and compound denominators', () => {
    const source = [
      'contract Adapter {',
      '  struct Limits { uint256 capacity; }',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    Limits memory limits;',
      '    limits.capacity = vault.maxWithdraw(address(this));',
      '    uint256 nativeResult = amount / limits.capacity;',
      '    nativeResult /= limits.capacity;',
      '    uint256 qualified = FullMath.mulDiv(amount, 1e18, limits.capacity);',
      '    return Math.mulDiv(qualified, 1e18, (limits.capacity - reserved));',
      '  }',
      '}',
    ].join('\n');
    const arithmeticFiles = [{ path: 'contracts/Adapter.sol', content: source, chars: source.length }];
    const tasks = buildTargetedDiscoveryTasks(
      { profile: { language: 'solidity' } } as unknown as AuditContext,
      arithmeticFiles,
      { maxTasksPerFile: 8 },
    );
    const arithmetic = tasks.filter((task) => task.source === 'arithmetic-boundary');
    expect(arithmetic.some((task) => task.attackQuestion.includes('native division denominator'))).toBe(true);
    expect(arithmetic.some((task) => task.attackQuestion.includes('native /= denominator'))).toBe(true);
    expect(arithmetic.some((task) => task.attackQuestion.includes('library mulDiv denominator'))).toBe(true);
    expect(arithmetic.some((task) => task.attackQuestion.includes('(limits.capacity - reserved)'))).toBe(true);
    expect(arithmetic.flatMap((task) => task.analysisFacts ?? []).map((fact) => fact.operation)).toEqual(
      expect.arrayContaining([
        'division-denominator',
        'division-assignment-denominator',
        'muldiv-denominator',
      ]),
    );
  });

  it('does not create an arithmetic-boundary task when native division is zero-guarded', () => {
    const source = [
      'contract Adapter {',
      '  function preview(uint256 amount) external view returns (uint256) {',
      '    uint256 capacity = vault.maxWithdraw(address(this));',
      '    if (capacity == 0) return 0;',
      '    return amount / capacity;',
      '  }',
      '}',
    ].join('\n');
    const arithmeticFiles = [{ path: 'contracts/Adapter.sol', content: source, chars: source.length }];
    const tasks = buildTargetedDiscoveryTasks({ profile: { language: 'solidity' } } as unknown as AuditContext, arithmeticFiles);
    expect(tasks.filter((task) => task.source === 'arithmetic-boundary')).toEqual([]);
  });

  it('ignores fake arithmetic and brace syntax inside Solidity comments', () => {
    const source = [
      'contract Adapter {',
      '  /* function fake() external view {',
      '     uint256 capacity = vault.maxWithdraw(address(this));',
      '     return Math.mulDiv(1, 1, capacity); } */',
      '  // function fakeTwo() external view { return Math.mulDiv(1, 1, capacity); }',
      '  function safe() external pure returns (uint256) { return 1; }',
      '}',
    ].join('\n');
    const commentFiles = [{ path: 'contracts/Adapter.sol', content: source, chars: source.length }];
    const tasks = buildTargetedDiscoveryTasks({ profile: { language: 'solidity' } } as unknown as AuditContext, commentFiles);
    expect(tasks.filter((task) => task.source === 'arithmetic-boundary')).toEqual([]);
  });

  it('ignores arithmetic-like text inside Solidity strings', () => {
    const source = [
      'contract Adapter {',
      '  function safe() external pure returns (string memory) {',
      '    return "amount / capacity; FullMath.mulDiv(amount, 1, capacity)";',
      '  }',
      '}',
    ].join('\n');
    const stringFiles = [{ path: 'contracts/Adapter.sol', content: source, chars: source.length }];
    const tasks = buildTargetedDiscoveryTasks({ profile: { language: 'solidity' } } as unknown as AuditContext, stringFiles);
    expect(tasks.filter((task) => task.source === 'arithmetic-boundary')).toEqual([]);
  });

  it('routes approval-drain leads into token-behavior source-sliced tasks', () => {
    const routerFiles: FileContent[] = [{
      path: 'contracts/Router.sol',
      content: routerSource,
      chars: routerSource.length,
    }];
    const context = {
      profile: { language: 'solidity' },
      approvalDrainLeads: [{
        contract: 'Router',
        function: 'execute',
        file: 'contracts/Router.sol',
        line: 2,
        visibility: 'external',
        slotId: 'param::target',
        valueBearing: true,
        viaDelegatecall: false,
        alsoTaintedWrite: false,
        score: 0.85,
        rationale: 'attacker controls external call target',
      }],
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, routerFiles);

    expect(tasks).toHaveLength(1);
    expect(tasks[0].source).toBe('approval-drain');
    expect(tasks[0].hunter).toBe('token-behavior');
    expect(tasks[0].proofObligations.map((item) => item.kind)).toContain('approval-custody');
    expect(tasks[0].sourceSlices[0].content).toContain('target.call(data)');
  });

  it('turns SlithIR semantic tainted dispatch into a targeted microtask', () => {
    const routerFiles: FileContent[] = [{
      path: 'contracts/Router.sol',
      content: routerSource,
      chars: routerSource.length,
    }];
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: {
        extractor: 'slither',
        semanticStats: {
          schemaVersion: '1.0',
          extractor: 'slither-semantic',
          functions: 1,
          operations: 1,
          valueMovements: 0,
          guards: 0,
          stateTransitions: 0,
          diagnostics: [],
        },
        nodes: new Map([
          ['contracts/Router.sol::Router::execute(address,bytes)', {
            id: 'contracts/Router.sol::Router::execute(address,bytes)',
            file: 'contracts/Router.sol',
            contract: 'Router',
            name: 'execute',
            kind: 'function',
            line: 2,
            visibility: 'external',
            signature: 'execute(address,bytes)',
            reads: [],
            writes: [],
            calls: ['target.call'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 2,
              operationCount: 1,
              externalCallCount: 1,
              lowLevelCallCount: 1,
              valueMovementCount: 0,
              guardCount: 0,
              transitionCount: 0,
              operations: [{
                id: 'contracts/Router.sol::Router::execute(address,bytes)::node:0:ir:0',
                kind: 'call',
                irType: 'LowLevelCall',
                target: 'target.call',
                receiver: 'target',
                method: 'call',
                args: ['data'],
                callType: 'external',
                line: 3,
                taintSources: ['target', 'data'],
              }],
            },
          }],
        ]),
        edges: [],
        stateMachines: [],
      } satisfies Partial<RelationalGraph>,
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, routerFiles);

    expect(tasks).toHaveLength(1);
    expect(tasks[0].source).toBe('semantic-depth');
    expect(tasks[0].hunter).toBe('reentrancy');
    expect(tasks[0].proofObligations.map((item) => item.kind)).toContain('actor-control');
    expect(tasks[0].sourceSlices[0].content).toContain('target.call(data)');
  });

  it('creates an interprocedural semantic microtask for caller-to-internal verifier and settlement effects', () => {
    const exchangeFiles: FileContent[] = [{
      path: 'contracts/Exchange.sol',
      content: exchangeSource,
      chars: exchangeSource.length,
    }];
    const fillId = 'contracts/Exchange.sol::Exchange::fill(bytes32,bytes,address,address,uint256)';
    const verifyId = 'contracts/Exchange.sol::Exchange::_verifyAndConsume(bytes32,bytes)';
    const settleId = 'contracts/Exchange.sol::Exchange::_settle(address,address,address,uint256)';
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: {
        extractor: 'slither',
        semanticStats: {
          schemaVersion: '1.0',
          extractor: 'slither-semantic',
          functions: 3,
          operations: 4,
          valueMovements: 1,
          guards: 1,
          stateTransitions: 0,
          diagnostics: [],
        },
        nodes: new Map([
          [fillId, {
            id: fillId,
            file: 'contracts/Exchange.sol',
            contract: 'Exchange',
            name: 'fill',
            kind: 'function',
            line: 3,
            visibility: 'external',
            signature: 'fill(bytes32,bytes,address,address,uint256)',
            reads: [],
            writes: [],
            calls: ['_verifyAndConsume', '_settle'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 3,
              operationCount: 2,
              externalCallCount: 0,
              lowLevelCallCount: 0,
              valueMovementCount: 0,
              guardCount: 0,
              transitionCount: 0,
              operations: [
                { id: `${fillId}::node:0:ir:0`, kind: 'call', callType: 'internal', target: '_verifyAndConsume', method: '_verifyAndConsume', line: 4 },
                { id: `${fillId}::node:1:ir:0`, kind: 'call', callType: 'internal', target: '_settle', method: '_settle', line: 5 },
              ],
            },
          }],
          [verifyId, {
            id: verifyId,
            file: 'contracts/Exchange.sol',
            contract: 'Exchange',
            name: '_verifyAndConsume',
            kind: 'function',
            line: 7,
            visibility: 'internal',
            signature: '_verifyAndConsume(bytes32,bytes)',
            reads: ['used'],
            writes: ['used'],
            calls: [],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 2,
              operationCount: 2,
              externalCallCount: 0,
              lowLevelCallCount: 0,
              valueMovementCount: 0,
              guardCount: 1,
              transitionCount: 0,
              operations: [
                { id: `${verifyId}::node:0:guard`, kind: 'guard', guardCondition: '!used[orderHash]', line: 8 },
                { id: `${verifyId}::node:1:write:used`, kind: 'write', target: 'used', writes: ['used'], line: 9 },
              ],
              guards: [{ id: `${verifyId}::node:0:guard`, kind: 'require', condition: '!used[orderHash]', line: 8, dominatesOperationIds: [`${verifyId}::node:1:write:used`] }],
            },
          }],
          [settleId, {
            id: settleId,
            file: 'contracts/Exchange.sol',
            contract: 'Exchange',
            name: '_settle',
            kind: 'function',
            line: 11,
            visibility: 'internal',
            signature: '_settle(address,address,address,uint256)',
            reads: [],
            writes: [],
            calls: ['IERC20(token).transferFrom'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 1,
              operationCount: 1,
              externalCallCount: 1,
              lowLevelCallCount: 0,
              valueMovementCount: 1,
              guardCount: 0,
              transitionCount: 0,
              operations: [{
                id: `${settleId}::node:0:ir:0`,
                kind: 'call',
                callType: 'external',
                target: 'IERC20(token).transferFrom',
                method: 'transferFrom',
                line: 12,
                movement: {
                  sink: 'IERC20(token).transferFrom',
                  method: 'transferFrom',
                  kind: 'transferFrom',
                  args: ['maker', 'taker', 'amount'],
                  line: 12,
                },
              }],
            },
          }],
        ]),
        edges: [
          { from: fillId, to: '_verifyAndConsume', kind: 'calls', callType: 'internal', line: 4 },
          { from: fillId, to: '_settle', kind: 'calls', callType: 'internal', line: 5 },
        ],
        stateMachines: [],
      } satisfies Partial<RelationalGraph>,
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, exchangeFiles, { maxTasks: 8, maxTasksPerFile: 8 });
    const chainTask = tasks.find((task) =>
      task.source === 'semantic-depth' &&
      task.attackQuestion.includes('_verifyAndConsume') &&
      task.attackQuestion.includes('_settle'),
    );

    expect(chainTask).toBeDefined();
    expect(chainTask?.proofObligations.map((item) => item.kind)).toContain('single-use-state');
    expect(chainTask?.proofObligations.map((item) => item.kind)).toContain('cross-path-reuse');
    expect(chainTask?.sourceSlices.some((slice) => slice.content.includes('_verifyAndConsume'))).toBe(true);
    expect(chainTask?.sourceSlices.some((slice) => slice.content.includes('transferFrom'))).toBe(true);
  });

  it('creates a semantic reuse microtask when entrypoints with different guards share an internal effect callee', () => {
    const guardedExchangeSource = [
      'contract Exchange {',
      '  mapping(bytes32 => bool) public used;',
      '  modifier onlyKeeper() { require(msg.sender == keeper, "keeper"); _; }',
      '  function fill(bytes32 orderHash, bytes calldata sig, address token, address maker, uint256 amount) external {',
      '    _verifyAndConsume(orderHash, sig);',
      '    _settle(token, maker, msg.sender, amount);',
      '  }',
      '  function keeperFill(bytes32 orderHash, bytes calldata sig, address token, address maker, address taker, uint256 amount) external onlyKeeper {',
      '    require(taker != address(0), "taker");',
      '    _verifyAndConsume(orderHash, sig);',
      '    _settle(token, maker, taker, amount);',
      '  }',
      '  function _verifyAndConsume(bytes32 orderHash, bytes memory sig) internal {',
      '    require(!used[orderHash], "used");',
      '    used[orderHash] = true;',
      '  }',
      '  function _settle(address token, address maker, address taker, uint256 amount) internal {',
      '    IERC20(token).transferFrom(maker, taker, amount);',
      '  }',
      '}',
    ].join('\n');
    const guardedExchangeFiles: FileContent[] = [{
      path: 'contracts/GuardedExchange.sol',
      content: guardedExchangeSource,
      chars: guardedExchangeSource.length,
    }];
    const fillId = 'contracts/GuardedExchange.sol::Exchange::fill(bytes32,bytes,address,address,uint256)';
    const keeperFillId = 'contracts/GuardedExchange.sol::Exchange::keeperFill(bytes32,bytes,address,address,address,uint256)';
    const verifyId = 'contracts/GuardedExchange.sol::Exchange::_verifyAndConsume(bytes32,bytes)';
    const settleId = 'contracts/GuardedExchange.sol::Exchange::_settle(address,address,address,uint256)';
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: {
        extractor: 'slither',
        semanticStats: {
          schemaVersion: '1.0',
          extractor: 'slither-semantic',
          functions: 4,
          operations: 7,
          valueMovements: 1,
          guards: 2,
          stateTransitions: 0,
          diagnostics: [],
        },
        nodes: new Map([
          [fillId, {
            id: fillId,
            file: 'contracts/GuardedExchange.sol',
            contract: 'Exchange',
            name: 'fill',
            kind: 'function',
            line: 4,
            visibility: 'external',
            signature: 'fill(bytes32,bytes,address,address,uint256)',
            reads: [],
            writes: [],
            calls: ['_verifyAndConsume', '_settle'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 3,
              operationCount: 2,
              externalCallCount: 0,
              lowLevelCallCount: 0,
              valueMovementCount: 0,
              guardCount: 0,
              transitionCount: 0,
              operations: [
                { id: `${fillId}::node:0:ir:0`, kind: 'call', callType: 'internal', target: '_verifyAndConsume', method: '_verifyAndConsume', line: 5 },
                { id: `${fillId}::node:1:ir:0`, kind: 'call', callType: 'internal', target: '_settle', method: '_settle', line: 6 },
              ],
            },
          }],
          [keeperFillId, {
            id: keeperFillId,
            file: 'contracts/GuardedExchange.sol',
            contract: 'Exchange',
            name: 'keeperFill',
            kind: 'function',
            line: 8,
            visibility: 'external',
            signature: 'keeperFill(bytes32,bytes,address,address,address,uint256)',
            modifiers: ['onlyKeeper'],
            requires: ['taker != address(0)'],
            reads: [],
            writes: [],
            calls: ['_verifyAndConsume', '_settle'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 4,
              operationCount: 3,
              externalCallCount: 0,
              lowLevelCallCount: 0,
              valueMovementCount: 0,
              guardCount: 1,
              transitionCount: 0,
              operations: [
                { id: `${keeperFillId}::node:0:guard`, kind: 'guard', guardCondition: 'taker != address(0)', line: 9 },
                { id: `${keeperFillId}::node:1:ir:0`, kind: 'call', callType: 'internal', target: '_verifyAndConsume', method: '_verifyAndConsume', line: 10 },
                { id: `${keeperFillId}::node:2:ir:0`, kind: 'call', callType: 'internal', target: '_settle', method: '_settle', line: 11 },
              ],
              guards: [{ id: `${keeperFillId}::node:0:guard`, kind: 'require', condition: 'taker != address(0)', line: 9 }],
            },
          }],
          [verifyId, {
            id: verifyId,
            file: 'contracts/GuardedExchange.sol',
            contract: 'Exchange',
            name: '_verifyAndConsume',
            kind: 'function',
            line: 13,
            visibility: 'internal',
            signature: '_verifyAndConsume(bytes32,bytes)',
            reads: ['used'],
            writes: ['used'],
            calls: [],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 2,
              operationCount: 2,
              externalCallCount: 0,
              lowLevelCallCount: 0,
              valueMovementCount: 0,
              guardCount: 1,
              transitionCount: 0,
              operations: [
                { id: `${verifyId}::node:0:guard`, kind: 'guard', guardCondition: '!used[orderHash]', line: 14 },
                { id: `${verifyId}::node:1:write:used`, kind: 'write', target: 'used', writes: ['used'], line: 15 },
              ],
              guards: [{ id: `${verifyId}::node:0:guard`, kind: 'require', condition: '!used[orderHash]', line: 14, dominatesOperationIds: [`${verifyId}::node:1:write:used`] }],
            },
          }],
          [settleId, {
            id: settleId,
            file: 'contracts/GuardedExchange.sol',
            contract: 'Exchange',
            name: '_settle',
            kind: 'function',
            line: 17,
            visibility: 'internal',
            signature: '_settle(address,address,address,uint256)',
            reads: [],
            writes: [],
            calls: ['IERC20(token).transferFrom'],
            semanticSummary: {
              extractor: 'slither-semantic',
              cfgNodeCount: 1,
              operationCount: 1,
              externalCallCount: 1,
              lowLevelCallCount: 0,
              valueMovementCount: 1,
              guardCount: 0,
              transitionCount: 0,
              operations: [{
                id: `${settleId}::node:0:ir:0`,
                kind: 'call',
                callType: 'external',
                target: 'IERC20(token).transferFrom',
                method: 'transferFrom',
                line: 18,
                movement: {
                  sink: 'IERC20(token).transferFrom',
                  method: 'transferFrom',
                  kind: 'transferFrom',
                  args: ['maker', 'taker', 'amount'],
                  line: 18,
                },
              }],
            },
          }],
        ]),
        edges: [
          { from: fillId, to: '_verifyAndConsume', kind: 'calls', callType: 'internal', line: 5 },
          { from: fillId, to: '_settle', kind: 'calls', callType: 'internal', line: 6 },
          { from: keeperFillId, to: '_verifyAndConsume', kind: 'calls', callType: 'internal', line: 10 },
          { from: keeperFillId, to: '_settle', kind: 'calls', callType: 'internal', line: 11 },
        ],
        stateMachines: [],
      } satisfies Partial<RelationalGraph>,
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, guardedExchangeFiles, { maxTasks: 12, maxTasksPerFile: 12 });
    const reuseTask = tasks.find((task) => task.id.startsWith('semantic-reuse-') && task.attackQuestion.includes('_settle'));

    expect(reuseTask).toBeDefined();
    expect(reuseTask?.source).toBe('semantic-depth');
    expect(reuseTask?.hunter).toBe('token-behavior');
    expect(reuseTask?.attackQuestion).toContain('weaker public path reuse');
    expect(reuseTask?.proofObligations.map((item) => item.kind)).toContain('cross-entrypoint-reuse');
    expect(reuseTask?.sourceSlices.some((slice) => slice.content.includes('function fill'))).toBe(true);
    expect(reuseTask?.sourceSlices.some((slice) => slice.content.includes('function keeperFill'))).toBe(true);
    expect(reuseTask?.sourceSlices.some((slice) => slice.content.includes('transferFrom'))).toBe(true);
  });

  it('falls back to relational line slices when function matching misses in a large file', () => {
    const paddedSource = [
      'contract Weird {',
      ...Array.from({ length: 1500 }, (_, index) => `  // filler ${index}`),
      '  function initialize /* unusual generated formatting */ (address next) external {',
      '    owner = next;',
      '  }',
      '}',
    ].join('\n');
    const largeFiles: FileContent[] = [{
      path: 'contracts/Weird.sol',
      content: paddedSource,
      chars: paddedSource.length,
    }];
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: {
        extractor: 'fallback',
        nodes: new Map([
          ['contracts/Weird.sol::Weird::initialize(address)', {
            id: 'contracts/Weird.sol::Weird::initialize(address)',
            file: 'contracts/Weird.sol',
            contract: 'Weird',
            name: 'initialize',
            kind: 'function',
            line: 1502,
            visibility: 'external',
            writes: ['owner'],
            reads: [],
            calls: [],
          }],
        ]),
        edges: [
          { from: 'contracts/Weird.sol::Weird::initialize(address)', to: 'owner', kind: 'writes', line: 1503 },
        ],
        stateMachines: [],
      },
      guardAsymmetryLeads: [{
        sinkKind: 'slot',
        sinkId: 'owner',
        sinkName: 'owner',
        weak: { id: 'contracts/Weird.sol::Weird::initialize(address)', name: 'initialize', file: 'contracts/Weird.sol', visibility: 'external', guards: [] },
        strong: { id: 'contracts/Weird.sol::Weird::setOwner(address)', name: 'setOwner', guards: ['mod:onlyowner'] },
        missingGuards: ['mod:onlyowner'],
        score: 0.9,
        rationale: 'guard mismatch',
      }],
    } as unknown as AuditContext;

    const tasks = buildTargetedDiscoveryTasks(context, largeFiles);

    expect(tasks).toHaveLength(1);
    expect(tasks[0].sourceSlices[0].reason).toContain('relational graph line');
    expect(tasks[0].sourceSlices[0].content).toContain('unusual generated formatting');
  });

  it('formats a strict targeted prompt instead of a broad audit request', () => {
    const context = {
      profile: { language: 'solidity' },
      relationalGraph: graph(),
      guardAsymmetryLeads: [{
        sinkKind: 'slot',
        sinkId: 'owner',
        sinkName: 'owner',
        weak: { id: 'contracts/Vault.sol::Vault::initialize(address)', name: 'initialize', file: 'contracts/Vault.sol', visibility: 'external', guards: [] },
        strong: { id: 'contracts/Vault.sol::Vault::setOwner(address)', name: 'setOwner', guards: ['mod:onlyowner'] },
        missingGuards: ['mod:onlyowner'],
        score: 0.9,
        rationale: 'owner written by initialize and setOwner, but only setOwner is guarded',
      }],
    } as unknown as AuditContext;
    const [task] = buildTargetedDiscoveryTasks(context, files);
    const prompt = formatDiscoveryTaskPrompt(task, 'solidity');

    expect(prompt).toContain('This is NOT a broad audit');
    expect(prompt).toContain('Proof obligations');
    expect(prompt).toContain('Kill condition');
    expect(prompt).toContain('function initialize');
  });
});
