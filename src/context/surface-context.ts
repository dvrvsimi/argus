import type { HunterType } from '../agents/hunters.js';
import type { CallGraph } from './deterministic.js';
import type { StateDependency } from './context-expander.js';
import type {
  ChainType,
  EvidenceClass,
  FileContent,
  HunterSurfaceIntent,
  SurfaceContext,
} from '../types/index.js';

export interface ScopeSufficiencyMetrics {
  implementationFiles: number;
  artifactFiles: number;
  docsAndConfigFiles: number;
  artifactHeavy: boolean;
}

export function assessScopeSufficiency(files: FileContent[]): ScopeSufficiencyMetrics {
  let implementationFiles = 0;
  let artifactFiles = 0;
  let docsAndConfigFiles = 0;

  for (const f of files) {
    if (/\.(sol|rs|vy)$/i.test(f.path)) implementationFiles++;
    else if (/\babis?\//i.test(f.path) && f.path.endsWith('.json')) artifactFiles++;
    else if (/\.(json|ya?ml|graphql|ts|js|md)$/i.test(f.path)) docsAndConfigFiles++;
  }

  const artifactHeavy =
    implementationFiles === 0 &&
    (artifactFiles > 0 || docsAndConfigFiles > 0);

  return { implementationFiles, artifactFiles, docsAndConfigFiles, artifactHeavy };
}

export function classifyEvidenceClass(path: string): EvidenceClass {
  if (/\.(sol|rs|vy)$/i.test(path)) return 'implementation';
  if (/\babis?\//i.test(path) && path.endsWith('.json')) return 'abi';
  if (/\bsubgraph\b/i.test(path) || path.endsWith('.graphql') || path.endsWith('.yaml') || path.endsWith('.yml')) return 'subgraph';
  if (/\.(json|toml)$/i.test(path)) return 'config';
  return 'docs';
}

export function inferFileSurfaceFamilies(path: string): string[] {
  const normalized = path.replace(/\\/g, '/').toLowerCase();
  const surfaces = new Set<string>();
  const push = (name: string): void => { surfaces.add(name); };

  if (/(^|\/)(subgraphs?)(\/|$)|\.graphql$|subgraph/i.test(normalized)) push('subgraph');
  if (/(light-bridge|lightbridge)/.test(normalized)) push('lightbridge');
  if (/(portal|messenger|standardbridge|messagepasser|bedrock)/.test(normalized)) push('bedrock-core');
  if (/(cgt|gaspayingtoken|l1blockcgt)/.test(normalized)) push('cgt-mode');
  if (/(proxy|upgrade|initializ)/.test(normalized)) push('proxy');
  if (/(govern|timelock|quorum|vote)/.test(normalized)) push('governance');
  if (/(oracle|price|twap|pyth|chainlink)/.test(normalized)) push('oracle');
  if (/(rewarder|rewardlib|reward)/.test(normalized)) push('rewarder');
  if (/(staking)/.test(normalized)) push('staking');
  if (/(feelib|fee)/.test(normalized)) push('feelib');
  if (/(tokenmessaging|creditmessaging|messaging)/.test(normalized)) push('messaging');
  if (/(treasurer)/.test(normalized)) push('treasurer');
  if (/(pathlib|credit)/.test(normalized)) push('path-credit');
  if (/(poolnative)/.test(normalized)) push('native-pool');
  if (/(pool|vault|erc4626|reserve)/.test(normalized)) push('pool');
  if (/(token|erc20|erc721|erc1155|weth)/.test(normalized)) push('token');
  if (/(docs?|readme)/.test(normalized)) push('docs');
  if (/\.(json|toml|yaml|yml)$/i.test(normalized) || /(config|networks?)/.test(normalized)) push('config');

  return [...surfaces];
}

export function inferGenericSurfaceContext(
  files: FileContent[],
  sufficiency: ScopeSufficiencyMetrics,
  profileSurfaces: string[] = [],
): SurfaceContext {
  const evidenceClassesPresent = new Set<EvidenceClass>();
  const familyCounts = new Map<string, number>();

  for (const file of files) {
    evidenceClassesPresent.add(classifyEvidenceClass(file.path));
    for (const family of inferFileSurfaceFamilies(file.path)) {
      familyCounts.set(family, (familyCounts.get(family) ?? 0) + 1);
    }
  }

  const inferredFamilies = [...familyCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .filter(([, count]) => count >= 1)
    .map(([family]) => family);

  const familySet = new Set<string>([...profileSurfaces, ...inferredFamilies]);
  const notes: string[] = [];
  const scopeSufficiency =
    sufficiency.artifactHeavy ? 'artifact-heavy'
      : (sufficiency.implementationFiles > 0 && (sufficiency.artifactFiles > 0 || sufficiency.docsAndConfigFiles > 0))
        ? 'mixed'
        : 'implementation-bearing';

  if (scopeSufficiency === 'artifact-heavy') {
    notes.push('Implementation source is absent or minimal; artifact/config/indexing reasoning should dominate over direct exploit confirmation.');
  } else if (scopeSufficiency === 'mixed') {
    notes.push('Some implementation is present, but the scoped surface still depends on ABI/config/docs context.');
  } else {
    notes.push('Loaded scope is implementation-bearing; broad exploit hunting is supported.');
  }

  return {
    surfaceFamilies: [...familySet],
    evidenceClassesPresent: [...evidenceClassesPresent],
    scopeSufficiency,
    notes,
  };
}

function isImplementationFile(path: string): boolean {
  return /\.(sol|rs|vy)$/i.test(path);
}

function findFileForFunction(funcName: string, callGraph: CallGraph): string | null {
  const match = callGraph.functions.find((f) => f.name === funcName);
  if (match) return match.file;

  const dotIdx = funcName.indexOf('.');
  if (dotIdx > 0) {
    const contractName = funcName.slice(0, dotIdx).toLowerCase();
    const byContract = callGraph.functions.find((f) => f.file.toLowerCase().includes(contractName));
    if (byContract) return byContract.file;
  }

  return null;
}

const PREFERRED_SURFACES_BY_HUNTER: Partial<Record<HunterType, string[]>> = {
  'reentrancy': ['pool', 'native-pool', 'staking', 'rewarder', 'messaging', 'bridge', 'lightbridge', 'vault'],
  'flash-loan': ['pool', 'vault', 'oracle', 'governance', 'feelib', 'rewarder', 'staking', 'lightbridge', 'bedrock-core'],
  'access-control': ['proxy', 'governance', 'lightbridge', 'bedrock-core', 'cgt-mode', 'messaging', 'rewarder', 'staking', 'treasurer', 'config', 'docs', 'subgraph'],
  'proxy-upgrade': ['proxy', 'bedrock-core', 'cgt-mode', 'governance', 'config'],
  'token-behavior': ['token', 'pool', 'native-pool', 'rewarder', 'staking', 'lightbridge', 'messaging', 'subgraph', 'config'],
  'path-hunter': ['pool', 'native-pool', 'staking', 'rewarder', 'messaging', 'lightbridge', 'bedrock-core', 'treasurer', 'feelib', 'path-credit'],
  'adversarial': ['pool', 'native-pool', 'staking', 'rewarder', 'messaging', 'lightbridge', 'bedrock-core', 'treasurer', 'feelib', 'oracle', 'governance'],
};

export function routeHuntersBySurface(
  requestedHunters: string[],
  chain: ChainType,
  surfaceContext: SurfaceContext,
  hasExplicitScope: boolean,
): { hunters: string[]; strict: boolean } {
  if (chain !== 'evm') {
    return { hunters: requestedHunters, strict: false };
  }

  const evidence = new Set(surfaceContext.evidenceClassesPresent);
  const surfaces = new Set(surfaceContext.surfaceFamilies);
  const implementationBearing = evidence.has('implementation');
  const routed = new Set<string>();

  routed.add('access-control');

  if (implementationBearing) {
    routed.add('reentrancy');
  }

  if (
    implementationBearing &&
    [...surfaces].some((surface) =>
      ['pool', 'vault', 'oracle', 'governance', 'lightbridge', 'bedrock-core', 'feelib', 'rewarder', 'staking'].includes(surface),
    )
  ) {
    routed.add('flash-loan');
  }

  if (
    implementationBearing &&
    [...surfaces].some((surface) =>
      ['proxy', 'governance', 'bedrock-core', 'cgt-mode'].includes(surface),
    )
  ) {
    routed.add('proxy-upgrade');
  }

  if (
    implementationBearing ||
    [...surfaces].some((surface) =>
      ['token', 'pool', 'rewarder', 'staking', 'lightbridge', 'messaging'].includes(surface),
    )
  ) {
    routed.add('token-behavior');
  }

  const strict =
    surfaceContext.scopeSufficiency === 'artifact-heavy' ||
    (hasExplicitScope && surfaceContext.scopeSufficiency !== 'implementation-bearing');
  return { hunters: [...routed], strict };
}

export function selectFilesForHunter(
  files: FileContent[],
  surfaceContext: SurfaceContext | undefined,
  hunterType: HunterType,
  callGraph?: CallGraph,
  stateDependencies?: StateDependency[],
): FileContent[] {
  const scopeSufficiency = surfaceContext?.scopeSufficiency ?? 'implementation-bearing';
  const artifactHeavy = scopeSufficiency === 'artifact-heavy';
  const preferred = new Set(PREFERRED_SURFACES_BY_HUNTER[hunterType] ?? []);

  const candidates = files.filter((file) => {
    const isImpl = isImplementationFile(file.path);
    const fileSurfaces = inferFileSurfaceFamilies(file.path);

    if (hunterType === 'proxy-upgrade') {
      return isImpl && (fileSurfaces.some((surface) => preferred.has(surface)) || /proxy|upgrade|initializ/i.test(file.path));
    }
    if (hunterType === 'reentrancy' || hunterType === 'flash-loan') {
      return isImpl && fileSurfaces.some((surface) => preferred.has(surface));
    }
    if (hunterType === 'token-behavior') {
      return (isImpl || artifactHeavy) && fileSurfaces.some((surface) => preferred.has(surface));
    }
    if (hunterType === 'access-control') {
      return fileSurfaces.some((surface) => preferred.has(surface)) || isImpl;
    }
    if (hunterType === 'path-hunter' || hunterType === 'adversarial') {
      return fileSurfaces.some((surface) => preferred.has(surface)) || isImpl;
    }
    return true;
  });

  const baseSelection = candidates.length > 0 ? candidates : files;
  const basePaths = new Set(baseSelection.map((file) => file.path));
  const expanded = new Map(baseSelection.map((file) => [file.path, file]));

  if (callGraph) {
    const selectedFunctions = new Set(
      callGraph.functions
        .filter((fn) => basePaths.has(fn.file))
        .map((fn) => fn.name),
    );

    for (const edge of callGraph.edges) {
      let adjacentPath: string | null = null;
      if (basePaths.has(edge.caller.file)) {
        adjacentPath = findFileForFunction(edge.callee, callGraph);
      } else if (selectedFunctions.has(edge.callee)) {
        adjacentPath = edge.caller.file;
      }

      if (!adjacentPath || basePaths.has(adjacentPath)) continue;
      const adjacentFile = files.find((file) => file.path === adjacentPath);
      if (!adjacentFile) continue;
      const adjacentSurfaces = inferFileSurfaceFamilies(adjacentPath);
      const allow =
        preferred.size === 0 ||
        adjacentSurfaces.some((surface) => preferred.has(surface)) ||
        (scopeSufficiency !== 'artifact-heavy' && isImplementationFile(adjacentPath));
      if (allow) expanded.set(adjacentPath, adjacentFile);
    }
  }

  if (stateDependencies) {
    for (const dep of stateDependencies) {
      const writerIn = basePaths.has(dep.writer.file);
      const readerIn = basePaths.has(dep.reader.file);
      if (writerIn === readerIn) continue;

      const adjacentPath = writerIn ? dep.reader.file : dep.writer.file;
      if (basePaths.has(adjacentPath)) continue;

      const adjacentFile = files.find((file) => file.path === adjacentPath);
      if (!adjacentFile) continue;
      const adjacentSurfaces = inferFileSurfaceFamilies(adjacentPath);
      const allow =
        preferred.size === 0 ||
        adjacentSurfaces.some((surface) => preferred.has(surface)) ||
        (dep.writerIsExternal && scopeSufficiency !== 'artifact-heavy');
      if (allow) expanded.set(adjacentPath, adjacentFile);
    }
  }

  return [...expanded.values()];
}

function preferredEvidenceByHunter(
  hunterType: HunterType,
  surfaceContext: SurfaceContext | undefined,
): EvidenceClass[] {
  const implementationBearing = surfaceContext?.evidenceClassesPresent.includes('implementation') ?? true;

  if (hunterType === 'proxy-upgrade' || hunterType === 'reentrancy' || hunterType === 'flash-loan') {
    return implementationBearing ? ['implementation'] : ['abi', 'config', 'docs'];
  }
  if (hunterType === 'token-behavior') {
    return implementationBearing ? ['implementation', 'abi', 'config'] : ['abi', 'subgraph', 'config', 'docs'];
  }
  if (hunterType === 'access-control') {
    return implementationBearing ? ['implementation', 'config'] : ['abi', 'config', 'docs', 'subgraph'];
  }
  return implementationBearing ? ['implementation', 'abi', 'config'] : ['abi', 'subgraph', 'config', 'docs'];
}

export function buildHunterSurfaceIntent(
  hunterType: HunterType,
  selectedFiles: FileContent[],
  surfaceContext: SurfaceContext | undefined,
): HunterSurfaceIntent {
  const preferredSurfaces = PREFERRED_SURFACES_BY_HUNTER[hunterType] ?? [];
  const selectedSurfaceSet = new Set<string>();
  for (const file of selectedFiles) {
    for (const family of inferFileSurfaceFamilies(file.path)) {
      if (preferredSurfaces.includes(family)) selectedSurfaceSet.add(family);
    }
  }

  const evidenceFocus = preferredEvidenceByHunter(hunterType, surfaceContext);
  const scopePolicy =
    hunterType === 'access-control'
      ? 'broad-operational'
      : hunterType === 'token-behavior' || surfaceContext?.scopeSufficiency === 'artifact-heavy'
        ? 'artifacts-allowed'
        : 'implementation-first';

  const rationale: string[] = [];
  if (scopePolicy === 'implementation-first') {
    rationale.push('Only implementation-bearing evidence should drive concrete exploit claims for this hunter.');
  }
  if (scopePolicy === 'artifacts-allowed') {
    rationale.push('Artifact/config/subgraph evidence can shape hypotheses, but implementation-dependent claims still need code-level support.');
  }
  if (scopePolicy === 'broad-operational') {
    rationale.push('This hunter may inspect operational and deployment-facing surfaces because authority and control often span code and configuration.');
  }
  if (selectedSurfaceSet.size > 0) {
    rationale.push(`Selected files concentrate on these surfaces: ${[...selectedSurfaceSet].join(', ')}`);
  }
  if (surfaceContext?.scopeSufficiency === 'artifact-heavy') {
    rationale.push('Current scope is artifact-heavy, so confirmation standards should remain conservative.');
  }

  return {
    targetSurfaces: selectedSurfaceSet.size > 0 ? [...selectedSurfaceSet] : preferredSurfaces,
    evidenceFocus,
    scopePolicy,
    rationale,
  };
}
