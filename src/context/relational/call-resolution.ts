import type { RelationalEdge, RelationalGraph, RelationalNode } from '../../types/index.js';

export type CallResolutionMode =
  | 'qualified-exact'
  | 'qualified-interface-implementer'
  | 'qualified-this'
  | 'qualified-super'
  | 'qualified-contract-member-type'
  | 'qualified-function-member-type'
  | 'qualified-using-library'
  | 'bare-ancestor'
  | 'bare-free'
  | 'unresolved-qualified'
  | 'unresolved-bare';

export interface CallResolutionResult {
  targets: string[];
  mode: CallResolutionMode;
}

export interface CallResolutionIndex {
  nodeIds: Set<string>;
  fnByQualified: Map<string, RelationalNode[]>;
  fnByContract: Map<string, Map<string, RelationalNode[]>>;
  freeFunctionsByName: Map<string, RelationalNode[]>;
  memberTypesByContract: Map<string, Map<string, string>>;
  memberTypesByFunction: Map<string, Map<string, string>>;
  returnTypesByContract: Map<string, Map<string, Set<string>>>;
  usingLibrariesByContract: Map<string, Map<string, string[]>>;
  contractTypeByName: Map<string, 'contract' | 'library' | 'interface' | undefined>;
  implementersByInterface: Map<string, Set<string>>;
  sourceContractOf: Map<string, string | undefined>;
  ancestorsOf: (contract: string) => Set<string>;
}

export function buildCallResolutionIndex(graph: RelationalGraph): CallResolutionIndex {
  const fnByQualified = new Map<string, RelationalNode[]>();
  const fnByContract = new Map<string, Map<string, RelationalNode[]>>();
  const freeFunctionsByName = new Map<string, RelationalNode[]>();
  const memberTypesByContract = new Map<string, Map<string, string>>();
  const memberTypesByFunction = new Map<string, Map<string, string>>();
  const returnTypesByContract = new Map<string, Map<string, Set<string>>>();
  const usingLibrariesByContract = new Map<string, Map<string, string[]>>();
  const contractTypeByName = new Map<string, 'contract' | 'library' | 'interface' | undefined>();

  for (const node of graph.nodes.values()) {
    if (node.kind === 'contract' && node.contract) {
      contractTypeByName.set(node.contract, node.contractType);
    }

    if (node.kind === 'function' && node.contract) {
      const qualifiedKey = `${node.contract}::${node.name}`;
      const qualifiedList = fnByQualified.get(qualifiedKey) ?? [];
      qualifiedList.push(node);
      fnByQualified.set(qualifiedKey, qualifiedList);

      const contractMap = fnByContract.get(node.contract) ?? new Map<string, RelationalNode[]>();
      const contractList = contractMap.get(node.name) ?? [];
      contractList.push(node);
      contractMap.set(node.name, contractList);
      fnByContract.set(node.contract, contractMap);

      if (node.memberTypes && Object.keys(node.memberTypes).length > 0) {
        memberTypesByFunction.set(node.id, new Map(Object.entries(node.memberTypes)));
      }
      if (node.returnTypes && node.returnTypes.length > 0) {
        const returnMap = returnTypesByContract.get(node.contract) ?? new Map<string, Set<string>>();
        const returnTypes = returnMap.get(node.name) ?? new Set<string>();
        returnTypes.add(node.returnTypes[0]);
        returnMap.set(node.name, returnTypes);
        returnTypesByContract.set(node.contract, returnMap);
      }
      continue;
    }

    if (node.kind === 'function' && !node.contract) {
      const freeList = freeFunctionsByName.get(node.name) ?? [];
      freeList.push(node);
      freeFunctionsByName.set(node.name, freeList);

      if (node.memberTypes && Object.keys(node.memberTypes).length > 0) {
        memberTypesByFunction.set(node.id, new Map(Object.entries(node.memberTypes)));
      }
      continue;
    }

    if (node.kind === 'variable' && node.contract) {
      const declType = normalizeDeclaredType(node.declType);
      const contractMembers = memberTypesByContract.get(node.contract) ?? new Map<string, string>();
      if (declType) contractMembers.set(node.name, declType);
      if (node.memberTypes) {
        for (const [memberKey, memberType] of Object.entries(node.memberTypes)) {
          contractMembers.set(memberKey, memberType);
        }
      }
      memberTypesByContract.set(node.contract, contractMembers);
      continue;
    }

    if (node.kind === 'contract' && node.contract && node.usingFor) {
      usingLibrariesByContract.set(
        node.contract,
        new Map(Object.entries(node.usingFor).map(([typeKey, libraries]) => [typeKey, [...libraries]])),
      );
    }
  }

  const ancestorsOf = buildAncestors(graph);
  const implementersByInterface = new Map<string, Set<string>>();
  for (const node of graph.nodes.values()) {
    if (node.kind !== 'contract' || !node.contract) continue;
    if (node.contractType === 'interface' || node.contractType === 'library') continue;
    for (const ancestor of ancestorsOf(node.contract)) {
      if (ancestor === node.contract) continue;
      if (contractTypeByName.get(ancestor) !== 'interface') continue;
      const implementers = implementersByInterface.get(ancestor) ?? new Set<string>();
      implementers.add(node.contract);
      implementersByInterface.set(ancestor, implementers);
    }
  }

  const sourceContractOf = new Map<string, string | undefined>();
  for (const node of graph.nodes.values()) {
    if (node.kind === 'function') {
      sourceContractOf.set(node.id, node.contract ?? undefined);
    }
  }

  return {
    nodeIds: new Set(graph.nodes.keys()),
    fnByQualified,
    fnByContract,
    freeFunctionsByName,
    memberTypesByContract,
    memberTypesByFunction,
    returnTypesByContract,
    usingLibrariesByContract,
    contractTypeByName,
    implementersByInterface,
    sourceContractOf,
    ancestorsOf,
  };
}

export function resolveCallEdgeTargets(
  edge: RelationalEdge,
  index: CallResolutionIndex,
): CallResolutionResult {
  if (edge.kind !== 'calls') {
    return { targets: [], mode: 'unresolved-bare' };
  }

  const fromContract = index.sourceContractOf.get(edge.from);
  const memberTypes = index.memberTypesByFunction.get(edge.from);

  if (index.nodeIds.has(edge.to)) {
    return { targets: [edge.to], mode: 'qualified-exact' };
  }

  const resolveQualifiedTargets = (contractName: string, method: string): { targets: string[]; viaImplementer: boolean } => {
    const targets = new Set<string>();
    let viaImplementer = false;
    for (const declarationScope of index.ancestorsOf(contractName)) {
      for (const direct of index.fnByQualified.get(`${declarationScope}::${method}`) ?? []) {
        targets.add(direct.id);
      }
    }
    if (index.contractTypeByName.get(contractName) === 'interface') {
      for (const implementer of index.implementersByInterface.get(contractName) ?? []) {
        for (const implementerScope of index.ancestorsOf(implementer)) {
          for (const target of index.fnByQualified.get(`${implementerScope}::${method}`) ?? []) {
            targets.add(target.id);
            viaImplementer = true;
          }
        }
      }
    }
    return { targets: [...targets], viaImplementer };
  };

  const resolveUsingLibraries = (receiverType: string | undefined): string[] => {
    if (!receiverType || !fromContract) return [];
    const libraries = new Set<string>();
    for (const scope of index.ancestorsOf(fromContract)) {
      const scoped = index.usingLibrariesByContract.get(scope);
      if (!scoped) continue;
      for (const library of scoped.get(receiverType) ?? []) libraries.add(library);
      for (const library of scoped.get('*') ?? []) libraries.add(library);
    }
    return [...libraries];
  };

  const resolveInheritedFunctionReturnTypes = (functionName: string): string[] => {
    if (!fromContract) return [];
    const returnTypes = new Set<string>();
    for (const scope of index.ancestorsOf(fromContract)) {
      for (const returnType of index.returnTypesByContract.get(scope)?.get(functionName) ?? []) {
        returnTypes.add(returnType);
      }
    }
    return [...returnTypes];
  };

  if (edge.to.includes('.')) {
    const splitAt = edge.to.lastIndexOf('.');
    const maybeContract = edge.to.slice(0, splitAt);
    const method = edge.to.slice(splitAt + 1);

    const exactTargets = resolveQualifiedTargets(maybeContract, method);
    if (exactTargets.targets.length > 0) {
      return {
        targets: exactTargets.targets,
        mode: exactTargets.viaImplementer ? 'qualified-interface-implementer' : 'qualified-exact',
      };
    }

    if (maybeContract === 'this' && fromContract) {
      const selfTargets = index.fnByQualified.get(`${fromContract}::${method}`) ?? [];
      if (selfTargets.length > 0) {
        return { targets: selfTargets.map((node) => node.id), mode: 'qualified-this' };
      }
    }

    if (maybeContract === 'super' && fromContract) {
      const targets: string[] = [];
      for (const ancestor of index.ancestorsOf(fromContract)) {
        if (ancestor === fromContract) continue;
        for (const target of index.fnByQualified.get(`${ancestor}::${method}`) ?? []) {
          targets.push(target.id);
        }
      }
      if (targets.length > 0) return { targets, mode: 'qualified-super' };
    }

    if (fromContract) {
      for (const scope of index.ancestorsOf(fromContract)) {
        const memberType = index.memberTypesByContract.get(scope)?.get(maybeContract);
        if (!memberType) continue;
        const typedTargets = resolveQualifiedTargets(memberType, method);
        if (typedTargets.targets.length > 0) {
          return {
            targets: typedTargets.targets,
            mode: typedTargets.viaImplementer ? 'qualified-interface-implementer' : 'qualified-contract-member-type',
          };
        }
        const usingTargets: string[] = [];
        for (const libraryName of resolveUsingLibraries(memberType)) {
          for (const target of index.fnByQualified.get(`${libraryName}::${method}`) ?? []) {
            usingTargets.push(target.id);
          }
        }
        if (usingTargets.length > 0) {
          return { targets: usingTargets, mode: 'qualified-using-library' };
        }
      }
    }

    const functionScopedMemberType = memberTypes?.get(maybeContract);
    if (functionScopedMemberType) {
      const typedTargets = resolveQualifiedTargets(functionScopedMemberType, method);
      if (typedTargets.targets.length > 0) {
        return {
          targets: typedTargets.targets,
          mode: typedTargets.viaImplementer ? 'qualified-interface-implementer' : 'qualified-function-member-type',
        };
      }
      const usingTargets: string[] = [];
      for (const libraryName of resolveUsingLibraries(functionScopedMemberType)) {
        for (const target of index.fnByQualified.get(`${libraryName}::${method}`) ?? []) {
          usingTargets.push(target.id);
        }
      }
      if (usingTargets.length > 0) {
        return { targets: usingTargets, mode: 'qualified-using-library' };
      }
    }

    const returnedReceiverTypes = resolveInheritedFunctionReturnTypes(maybeContract.replace(/\(\)$/, ''));
    if (returnedReceiverTypes.length > 0) {
      const returnedTargets = new Set<string>();
      let viaImplementer = false;
      for (const returnedReceiverType of returnedReceiverTypes) {
        const typedTargets = resolveQualifiedTargets(returnedReceiverType, method);
        for (const target of typedTargets.targets) returnedTargets.add(target);
        viaImplementer ||= typedTargets.viaImplementer;
        for (const libraryName of resolveUsingLibraries(returnedReceiverType)) {
          for (const target of index.fnByQualified.get(`${libraryName}::${method}`) ?? []) {
            returnedTargets.add(target.id);
          }
        }
      }
      if (returnedTargets.size > 0) {
        return {
          targets: [...returnedTargets],
          mode: viaImplementer ? 'qualified-interface-implementer' : 'qualified-function-member-type',
        };
      }
    }

    return { targets: [], mode: 'unresolved-qualified' };
  }

  if (fromContract) {
    const targets: string[] = [];
    for (const contractName of index.ancestorsOf(fromContract)) {
      const contractMap = index.fnByContract.get(contractName);
      if (!contractMap) continue;
      for (const candidate of contractMap.get(edge.to) ?? []) {
        targets.push(candidate.id);
      }
    }
    if (targets.length > 0) {
      return { targets, mode: 'bare-ancestor' };
    }
  }

  const freeTargets = index.freeFunctionsByName.get(edge.to) ?? [];
  if (freeTargets.length > 0) {
    return { targets: freeTargets.map((node) => node.id), mode: 'bare-free' };
  }

  return { targets: [], mode: 'unresolved-bare' };
}

function buildAncestors(
  graph: RelationalGraph,
): (contract: string) => Set<string> {
  const cache = new Map<string, Set<string>>();

  function ancestorsOf(contract: string, visited = new Set<string>()): Set<string> {
    const cached = cache.get(contract);
    if (cached) return cached;
    const out = new Set<string>();
    out.add(contract);
    if (visited.has(contract)) return out;
    visited.add(contract);
    for (const node of graph.nodes.values()) {
      if (node.kind === 'contract' && node.contract === contract) {
        for (const base of node.inherits ?? []) {
          for (const ancestor of ancestorsOf(base, visited)) out.add(ancestor);
        }
      }
    }
    cache.set(contract, out);
    return out;
  }

  return ancestorsOf;
}

function normalizeDeclaredType(value: string | undefined): string | null {
  if (!value) return null;
  const normalized = value
    .replace(/\b(payable|memory|storage|calldata|public|private|internal|external|immutable|constant)\b/g, ' ')
    .replace(/\[\]/g, '')
    .trim();
  if (!normalized || normalized.startsWith('mapping')) return null;
  return normalized.split(/\s+/)[0] ?? null;
}
