import { VALID_HUNTERS_BY_CHAIN, type HunterType } from '../agents/hunters.js';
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
  if (/(^|\/)(test|tests|__tests__|spec|specs)(\/|$)/i.test(path)) return 'tests';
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
  if (/(proxy|uups|erc1967|proxyadmin|beacon)/.test(normalized)) push('proxy');
  if (/(govern|timelock|quorum|vote)/.test(normalized)) push('governance');
  if (/(oracle|price|twap|pyth|chainlink)/.test(normalized)) push('oracle');
  if (/(accountant|settl(e|ement)|surplus|backing|shortfall|pnl)/.test(normalized)) { push('accountant'); push('settlement'); }
  if (/(precompile|hypercore|oraclepx|tokeninfo|perpassetinfo|accountmarginsummary|suppliedbalance|spotbalance|vaultequity)/.test(normalized)) { push('precompile-reader'); push('external-reader'); }
  if (/(actionencoder)/.test(normalized)) { push('action-encoding'); push('encoding'); }
  if (/(escrow|redeem|redemption)/.test(normalized)) { push('redemption'); push('escrow'); }
  if (/(redeemescrow|redeem-escrow|redemptionescrow)/.test(normalized)) { push('redeem-escrow'); push('liability-escrow'); }
  if (/(yieldescrow|insurancefund|foundation|distribut(e|ion)|yield)/.test(normalized)) { push('yield-distribution'); push('distribution'); }
  if (/(bridge|bridg(e|ing))/.test(normalized)) push('bridge');
  if (/(cooldown|unstake)/.test(normalized)) push('staking');
  if (/(decimal|precision|scale|scal(e|ing)|cast|safecast|math|wei|bps)/.test(normalized)) push('precision');
  if (/(rewarder|rewardlib|reward)/.test(normalized)) push('rewarder');
  if (/(staking)/.test(normalized)) push('staking');
  if (/(feelib|fee)/.test(normalized)) push('feelib');
  if (/(tokenmessaging|creditmessaging|messaging)/.test(normalized)) push('messaging');
  if (/(treasurer)/.test(normalized)) push('treasurer');
  if (/(pathlib|credit)/.test(normalized)) push('path-credit');
  if (/(poolnative)/.test(normalized)) push('native-pool');
  if (/(pool|vault|erc4626|reserve)/.test(normalized)) push('pool');
  if (/(vault)/.test(normalized)) push('vault');
  if (/(stablecoin|usdc|usdt|dai|frax|usde|usdm|susdm)/.test(normalized)) push('stablecoin');
  if (/(token|erc20|erc721|erc1155|weth)/.test(normalized)) push('token');
  if (/(docs?|readme)/.test(normalized)) push('docs');
  if (/\.(json|toml|yaml|yml)$/i.test(normalized) || /(config|networks?)/.test(normalized)) push('config');

  return [...surfaces];
}

function surfaceSet(surfaceContext: SurfaceContext | undefined): Set<string> {
  return new Set(surfaceContext?.surfaceFamilies ?? []);
}

export function isAccountingHeavySurfaceContext(surfaceContext: SurfaceContext | undefined): boolean {
  const surfaces = surfaceSet(surfaceContext);
  return [
    'accountant',
    'settlement',
    'vault',
    'redemption',
    'escrow',
    'redeem-escrow',
    'yield-distribution',
    'distribution',
    'bridge',
    'stablecoin',
  ].some((surface) => surfaces.has(surface));
}

export function isPrecisionHeavySurfaceContext(surfaceContext: SurfaceContext | undefined): boolean {
  const surfaces = surfaceSet(surfaceContext);
  return [
    'precompile-reader',
    'external-reader',
    'action-encoding',
    'encoding',
    'precision',
    'accountant',
    'settlement',
    'bridge',
    'oracle',
  ].some((surface) => surfaces.has(surface));
}

function hasPrecisionBoundarySignals(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    /(?:SafeCast|toUint64|toUint128|int256|uint256|bytes32|abi\.encode|abi\.decode|oraclePx|tokenInfo|perpAssetInfo|spotBalance|suppliedBalance|vaultEquity|convertToAssets|convertToShares|preview(?:Deposit|Mint|Redeem|Withdraw)|decimals\s*\()/i.test(file.content),
  );
}

export function shouldOpenMetaHunters(surfaceContext: SurfaceContext | undefined): boolean {
  const surfaces = surfaceSet(surfaceContext);
  return [
    // DeFi / bridge surfaces — original cross-state-heavy seed.
    'accountant',
    'settlement',
    'precompile-reader',
    'external-reader',
    'action-encoding',
    'encoding',
    'redeem-escrow',
    'escrow',
    'redemption',
    'yield-distribution',
    'distribution',
    'bridge',
    'vault',
    // Identity / naming / authority surfaces — also cross-state-heavy:
    // role propagation, registry hierarchy, migration translation, recursive
    // resolution, sender-equivalence overrides. Originally this gate was
    // tuned only for DeFi and silently skipped meta-hunters on naming /
    // identity protocols where multi-step authority chains and migration
    // translation are the dominant attack vectors.
    'registry',
    'registry-authority',
    'registrar',
    'registrar-pricing',
    'migration',
    'universal-resolution',
    'dns-resolution',
    'hca',
    'access-control',
    'upgradeability',
  ].some((surface) => surfaces.has(surface));
}

function hasAccountingStateSignals(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    (
      /(?:totalBackingSigned|distributableSurplus|surplus\s*\(|shortfall\s*\(|totalOwed|pendingClaims|pendingClaim|claimUnstake|fundRedemptions|redeemEscrow|yieldEscrow|injectYield|reclaimFromRedeemEscrow)/i.test(file.content) ||
      (
        /totalAssets\s*\(/i.test(file.content) &&
        /totalSupply\s*\(/i.test(file.content) &&
        /(?:claim|cooldown|share|asset|escrow|yield)/i.test(file.content)
      )
    ),
  );
}

function hasCrossStateDependencySignals(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    (
      /(?:settleDailyPnL|notifyVaultSupply|claimRedeem|requestRedeem|keeperBridge|reclaimFromRedeemEscrow|cooldownAssets|cooldownShares|claimUnstake)/i.test(file.content) ||
      (
        /(?:escrow|bridge)/i.test(file.content) &&
        /(?:claim|redeem|yield|surplus|pending|obligation|reserve|settle)/i.test(file.content)
      ) ||
      // Identity / naming / authority cross-state signals: role propagation,
      // migration translation, registry-hierarchy traversal, sender-equivalence.
      // These create multi-function value-control chains that meta-hunters
      // are designed to chase — e.g., role X granted in fn A flows into role
      // check in fn B which then authorizes mutation in fn C.
      /(?:_regenerate|_transferRoles|_onRolesGranted|_onRolesRevoked|setSubregistry|setResolver|migrationController|wrapperReceiver|_msgSenderWithHcaEquivalence|findCanonicalName|getResolverCallback|_inject)\s*\(/i.test(file.content)
    ),
  );
}

export function hasConcreteUpgradeSurface(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    (
      /(proxy|uups|erc1967|proxyadmin|beacon)/i.test(file.path) ||
      /(TransparentUpgradeableProxy|ERC1967|UUPS|ProxyAdmin|upgradeTo(?:AndCall)?\s*\(|_authorizeUpgrade\s*\(|proxiableUUID\s*\(|implementation\s*\(|delegatecall\s*\()/i.test(file.content)
    ),
  );
}

function hasReentrancyRelevantPrimitive(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    /(?:\.call\{value:|\.call\(|\.delegatecall\(|\.transfer\(|\.send\(|safeTransferFrom\s*\(|safeTransfer\s*\(|transferFrom\s*\(|transfer\s*\(|onERC721Received|onERC1155Received|tokensReceived)/i.test(file.content) &&
    /(?:withdraw|redeem|claim|deposit|mint|burn|settle|balance|shares|debt|owed|pending|escrow)/i.test(file.content),
  );
}

function hasFlashLoanRelevantPrimitive(files: FileContent[]): boolean {
  return files.some((file) =>
    isImplementationFile(file.path) &&
    (
      (
        /(?:getReserves|slot0|observe\s*\(|consult\s*\(|reserve0|reserve1|sqrtPriceX96|uniswap|curve|balancer|velodrome)/i.test(file.content) &&
        /(?:borrow|liquidat|swap|redeem|withdraw|mint|collateral)/i.test(file.content)
      ) ||
      (
        /(?:getVotes\s*\(|votingPower|balanceOf\s*\(\s*msg\.sender\s*\))/i.test(file.content) &&
        /(?:castVote|vote\s*\(|propose\s*\(|proposalThreshold|quorum\s*\()/i.test(file.content)
      )
    )
  );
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

// Lending-family surfaces. Added across every hunter that historically
// indexed only against bridge/staking/messaging keywords — the 2026-06-02
// Morpho-Midnight run produced 0 findings because lending / liquidation /
// market / collateral-management / fee-management never matched any
// trigger or preferred-surface list. Same root cause class as the ENS-v2
// regression noted in ens-v2.json:1494 (naming-protocol surfaces silently
// skipped path-hunter + adversarial).
const LENDING_FAMILY_SURFACES = [
  'lending',
  'liquidation',
  'market',
  'collateral-management',
  'fee-management',
  'authorization',
  'oracle',
] as const;

const PREFERRED_SURFACES_BY_HUNTER: Partial<Record<HunterType, string[]>> = {
  'reentrancy': ['pool', 'native-pool', 'rewarder', 'messaging', 'bridge', 'lightbridge', ...LENDING_FAMILY_SURFACES],
  'flash-loan': ['pool', 'oracle', 'governance', 'feelib', 'rewarder', 'lightbridge', 'bedrock-core', ...LENDING_FAMILY_SURFACES],
  'access-control': ['proxy', 'governance', 'lightbridge', 'bedrock-core', 'cgt-mode', 'messaging', 'rewarder', 'staking', 'treasurer', 'config', 'docs', 'subgraph', ...LENDING_FAMILY_SURFACES],
  'proxy-upgrade': ['proxy', 'bedrock-core', 'cgt-mode', 'governance', 'config'],
  'token-behavior': ['token', 'pool', 'native-pool', 'rewarder', 'staking', 'lightbridge', 'messaging', 'subgraph', 'config', ...LENDING_FAMILY_SURFACES],
  'accounting-invariants': ['accountant', 'settlement', 'vault', 'stablecoin', 'redemption', 'escrow', 'redeem-escrow', 'yield-distribution', 'distribution', 'staking', 'bridge', ...LENDING_FAMILY_SURFACES],
  'precision-boundaries': ['precompile-reader', 'external-reader', 'action-encoding', 'encoding', 'precision', 'bridge', 'accountant', 'settlement', 'oracle', 'vault', ...LENDING_FAMILY_SURFACES],
  'path-hunter': ['pool', 'native-pool', 'staking', 'rewarder', 'messaging', 'lightbridge', 'bedrock-core', 'treasurer', 'feelib', 'path-credit', 'accountant', 'settlement', 'precompile-reader', 'external-reader', 'action-encoding', 'encoding', 'vault', 'redemption', 'escrow', 'redeem-escrow', 'yield-distribution', 'distribution', 'bridge', ...LENDING_FAMILY_SURFACES],
  'adversarial': ['pool', 'native-pool', 'staking', 'rewarder', 'messaging', 'lightbridge', 'bedrock-core', 'treasurer', 'feelib', 'oracle', 'governance', 'accountant', 'settlement', 'precompile-reader', 'external-reader', 'action-encoding', 'encoding', 'vault', 'redemption', 'escrow', 'redeem-escrow', 'yield-distribution', 'distribution', 'bridge', 'stablecoin', ...LENDING_FAMILY_SURFACES],
};

export function routeHuntersBySurface(
  requestedHunters: string[],
  chain: ChainType,
  surfaceContext: SurfaceContext,
  hasExplicitScope: boolean,
  files: FileContent[] = [],
): { hunters: string[]; selectionMode: 'default' | 'guided' | 'strict' } {
  if (chain !== 'evm') {
    return { hunters: requestedHunters, selectionMode: 'default' };
  }

  const evidence = new Set(surfaceContext.evidenceClassesPresent);
  const surfaces = new Set(surfaceContext.surfaceFamilies);
  const implementationBearing = evidence.has('implementation');
  const concreteUpgradeSurface = hasConcreteUpgradeSurface(files);
  const reentrancyRelevantPrimitive = hasReentrancyRelevantPrimitive(files);
  const flashLoanRelevantPrimitive = hasFlashLoanRelevantPrimitive(files);
  const accountingHeavy =
    isAccountingHeavySurfaceContext(surfaceContext) ||
    hasAccountingStateSignals(files);
  const precisionHeavy =
    isPrecisionHeavySurfaceContext(surfaceContext) ||
    hasPrecisionBoundarySignals(files);
  const crossStateHeavy =
    shouldOpenMetaHunters(surfaceContext) ||
    hasCrossStateDependencySignals(files);
  const routed = new Set<string>();

  // EXPLICIT SCOPE BYPASS: when the caller said "audit exactly these files"
  // (via --include, --scope, or --immunefi), trust the curated scope and
  // run every hunter that the chain supports. Surface-aware narrowing is
  // only justified for AUTO-DETECTED scopes where over-coverage burns
  // tokens on irrelevant code. Explicit scope = the user has already paid
  // the curation cost; missing a hunter here means missing real bugs.
  //
  // Two protocol-agnostic guards still apply:
  //   - proxy-upgrade only added when the corpus has a concrete upgrade
  //     surface — running it on a non-upgradeable corpus guarantees zero
  //     output and wastes tokens.
  //   - path-hunter NOT added — it is a fallback for barren round-1 runs
  //     and is auto-injected by the coordinator when chain-hunter is
  //     present and round 1 produces nothing. Adding both eagerly would
  //     double-spend the meta budget in the normal flow.
  //
  // Hunter list is the canonical VALID_HUNTERS_BY_CHAIN — single source
  // of truth. If hunters.ts adds a new EVM hunter, it flows here for free.
  if (hasExplicitScope && implementationBearing) {
    const validForChain = VALID_HUNTERS_BY_CHAIN[chain] ?? VALID_HUNTERS_BY_CHAIN.evm;
    for (const h of validForChain) {
      if (h === 'path-hunter') continue;
      if (h === 'proxy-upgrade' && !concreteUpgradeSurface) continue;
      routed.add(h);
    }
    const selectionMode: 'guided' | 'strict' =
      surfaceContext.scopeSufficiency === 'implementation-bearing'
        ? 'guided'
        : 'strict';
    return { hunters: [...routed], selectionMode };
  }

  routed.add('access-control');

  if (
    implementationBearing &&
    reentrancyRelevantPrimitive &&
    [...surfaces].some((surface) =>
      ['pool', 'native-pool', 'rewarder', 'messaging', 'bridge', 'lightbridge', ...LENDING_FAMILY_SURFACES].includes(surface),
    )
  ) {
    routed.add('reentrancy');
  }

  if (
    implementationBearing &&
    flashLoanRelevantPrimitive &&
    [...surfaces].some((surface) =>
      ['pool', 'oracle', 'governance', 'lightbridge', 'bedrock-core', 'feelib', 'rewarder', ...LENDING_FAMILY_SURFACES].includes(surface),
    )
  ) {
    routed.add('flash-loan');
  }

  if (
    implementationBearing &&
    concreteUpgradeSurface &&
    [...surfaces].some((surface) =>
      ['proxy', 'governance', 'bedrock-core', 'cgt-mode'].includes(surface),
    )
  ) {
    routed.add('proxy-upgrade');
  }

  if (
    implementationBearing ||
    [...surfaces].some((surface) =>
      ['token', 'pool', 'rewarder', 'staking', 'lightbridge', 'messaging', ...LENDING_FAMILY_SURFACES].includes(surface),
    )
  ) {
    routed.add('token-behavior');
  }

  if (implementationBearing && (accountingHeavy || [...surfaces].some((s) => LENDING_FAMILY_SURFACES.includes(s as typeof LENDING_FAMILY_SURFACES[number])))) {
    routed.add('accounting-invariants');
  }

  if (implementationBearing && precisionHeavy) {
    routed.add('precision-boundaries');
  }

  if (implementationBearing && (crossStateHeavy || [...surfaces].some((s) => LENDING_FAMILY_SURFACES.includes(s as typeof LENDING_FAMILY_SURFACES[number])))) {
    routed.add('path-hunter');
    routed.add('adversarial');
  }

  const selectionMode =
    surfaceContext.scopeSufficiency === 'artifact-heavy' ||
    (hasExplicitScope && surfaceContext.scopeSufficiency !== 'implementation-bearing')
      ? 'strict'
      : (hasExplicitScope || accountingHeavy || precisionHeavy || crossStateHeavy)
        ? 'guided'
        : 'default';
  return { hunters: [...routed], selectionMode };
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

  // EXPLICIT SCOPE BYPASS: when the caller curated the scope via --include /
  // --scope / --immunefi, surface-keyword narrowing is the wrong tool. The
  // Midnight 2026-06-02 run was the smoking gun — precision-boundaries
  // received 1 file (188 chars) because only the IOracle interface matched
  // the preferred-surface keywords, even though Midnight.sol's actual
  // oracle-call sites were the targets the hunter needed to see.
  //
  // When the caller curated the scope, EVERY hunter sees EVERY implementation
  // file — surface-keyword narrowing is never applied to explicit scope,
  // regardless of corpus size. The previous 75-file cap meant any explicit
  // corpus larger than 75 files silently fell back to keyword narrowing, which
  // re-introduced the exact starvation bug for the protocols most likely to hit
  // it (large lending/monorepo scopes). Curated scope is authoritative; trusting
  // it on eligibility is correct. Token-budget concerns are the BATCHER's job
  // (batchFilesSemantically), not this eligibility filter — capping eligibility
  // by file count drops in-scope code the hunter must read while the relational
  // graph still references it.
  //
  // proxy-upgrade is the one guarded exception: running it without a concrete
  // upgrade surface produces zero output and wastes tokens.
  if (surfaceContext?.explicitScope) {
    if (hunterType === 'proxy-upgrade' && !hasConcreteUpgradeSurface(files)) {
      return [];
    }
    return files.filter((file) => isImplementationFile(file.path) || artifactHeavy);
  }

  if (hunterType === 'proxy-upgrade' && !hasConcreteUpgradeSurface(files)) {
    return [];
  }

  const candidates = files.filter((file) => {
    const isImpl = isImplementationFile(file.path);
    const fileSurfaces = inferFileSurfaceFamilies(file.path);

    if (hunterType === 'proxy-upgrade') {
      return isImpl && (
        fileSurfaces.some((surface) => preferred.has(surface)) ||
        /(proxy|uups|erc1967|proxyadmin|beacon)/i.test(file.path) ||
        /(TransparentUpgradeableProxy|ERC1967|UUPS|ProxyAdmin|upgradeTo(?:AndCall)?\s*\(|_authorizeUpgrade\s*\(|proxiableUUID\s*\(|implementation\s*\()/i.test(file.content)
      );
    }
    if (
      hunterType === 'reentrancy' ||
      hunterType === 'flash-loan' ||
      hunterType === 'accounting-invariants' ||
      hunterType === 'precision-boundaries'
    ) {
      return isImpl && fileSurfaces.some((surface) => preferred.has(surface));
    }
    if (hunterType === 'token-behavior') {
      return (isImpl || artifactHeavy) && fileSurfaces.some((surface) => preferred.has(surface));
    }
    if (hunterType === 'access-control') {
      if (isAccountingHeavySurfaceContext(surfaceContext)) {
        return fileSurfaces.some((surface) => preferred.has(surface)) || (
          isImpl &&
          fileSurfaces.some((surface) =>
            ['vault', 'accountant', 'settlement', 'token', 'stablecoin', 'redemption', 'escrow', 'redeem-escrow', 'yield-distribution', 'distribution', 'bridge'].includes(surface),
          )
        );
      }
      return fileSurfaces.some((surface) => preferred.has(surface)) || isImpl;
    }
    if (hunterType === 'path-hunter' || hunterType === 'adversarial') {
      return fileSurfaces.some((surface) => preferred.has(surface)) || (isImpl && fileSurfaces.length === 0);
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

  if (
    hunterType === 'proxy-upgrade' ||
    hunterType === 'reentrancy' ||
    hunterType === 'flash-loan' ||
    hunterType === 'accounting-invariants' ||
    hunterType === 'precision-boundaries'
  ) {
    return implementationBearing ? ['implementation', 'tests'] : ['abi', 'config', 'docs', 'audit-history'];
  }
  if (hunterType === 'token-behavior') {
    return implementationBearing ? ['implementation', 'tests', 'abi', 'config'] : ['abi', 'subgraph', 'config', 'docs', 'audit-history'];
  }
  if (hunterType === 'access-control') {
    return implementationBearing ? ['implementation', 'tests', 'config'] : ['abi', 'config', 'docs', 'subgraph', 'audit-history'];
  }
  return implementationBearing ? ['implementation', 'tests', 'abi', 'config'] : ['abi', 'subgraph', 'config', 'docs', 'audit-history'];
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
