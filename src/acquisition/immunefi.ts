import { mkdir, writeFile } from 'fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'path';
import { posix } from 'path';

import {
  completeScopedContractFamilies,
  expandArtifactBackedScope,
  fetchImmunefiAssets,
  isLikelyNonCodeImmunefiAsset,
  matchContractNamesToFiles,
  type DetectedScope,
  type ImmunefiProgramAsset,
  type SealedScopeInventory,
} from '../context/scope-detector.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import { combineAbortSignals, isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';
import { acquiredCodeDir } from '../runtime/paths.js';
import { getExplorerOriginCandidates } from './explorer-host-aliases.js';

export interface ImmunefiResolvedAsset {
  assetName: string;
  contractNames: string[];
  mode: 'local' | 'verified-explorer';
  files: string[];
  source: string;
  sourceKind?: ExplorerSourceBundle['sourceKind'];
  resolutionOrigin?: string;
  implementationAddress?: string;
  matchedNames?: string[];
}

export interface ImmunefiUnresolvedAsset {
  assetName: string;
  contractNames: string[];
  source?: string;
  reason: string;
}

export interface ImmunefiAcquisitionResult {
  effectiveRepoPath: string;
  detectedScope: DetectedScope;
  manifestPath: string;
  mode: 'local-only' | 'hybrid' | 'remote-only';
  resolvedAssets: ImmunefiResolvedAsset[];
  unresolvedAssets: ImmunefiUnresolvedAsset[];
}

interface ExplorerResolvedFile {
  relativePath: string;
  content: string;
}

interface ExplorerSourceBundle {
  address: string;
  origin: string;
  contractName: string;
  sourceKind: 'etherscan-api' | 'blockscout-v2' | 'explorer-page-html';
  files: ExplorerResolvedFile[];
  abi?: string;
  compilerVersion?: string;
  proxy?: boolean;
  implementationAddress?: string;
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'asset';
}

function normalizeAddress(value: string): string {
  return value.trim().toLowerCase();
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

function assetDisplayName(asset: ImmunefiProgramAsset): string {
  return asset.description.trim() || asset.contractNames[0] || asset.id || 'unknown-asset';
}

function parseExplorerAddress(url: string): { origin: string; address: string } | null {
  try {
    const parsed = new URL(url);
    const match = parsed.pathname.match(/\/address\/(0x[a-fA-F0-9]{40})/);
    if (!match) return null;
    return {
      origin: parsed.origin,
      address: match[1],
    };
  } catch {
    return null;
  }
}

function tryParseJsonObject<T>(raw: string): T | null {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function parseEtherscanSourceCode(
  contractName: string,
  sourceCode: string,
): ExplorerResolvedFile[] {
  const trimmed = sourceCode.trim();
  const candidates = [
    trimmed,
    trimmed.startsWith('{{') && trimmed.endsWith('}}') ? trimmed.slice(1, -1) : '',
  ].filter(Boolean);

  for (const candidate of candidates) {
    const parsed = tryParseJsonObject<{
      sources?: Record<string, { content?: string } | string>;
    }>(candidate);
    if (!parsed?.sources) continue;

    const files = Object.entries(parsed.sources)
      .map(([path, value]) => ({
        relativePath: path,
        content: typeof value === 'string' ? value : value.content ?? '',
      }))
      .filter((file) => file.content.length > 0);
    if (files.length > 0) return files;
  }

  return [{
    relativePath: `${contractName || 'Contract'}.sol`,
    content: sourceCode,
  }];
}

function parseBlockscoutSourceCode(payload: Record<string, unknown>): ExplorerResolvedFile[] {
  const sourceCode = typeof payload.source_code === 'string' ? payload.source_code : '';
  const filePath = typeof payload.file_path === 'string' && payload.file_path.trim().length > 0
    ? payload.file_path
    : '';
  const contractName = typeof payload.name === 'string' ? payload.name : 'Contract';

  const additionalSources = payload.additional_sources;
  if (Array.isArray(additionalSources)) {
    const files = additionalSources
      .map((entry) => {
        if (!entry || typeof entry !== 'object') return null;
        const record = entry as Record<string, unknown>;
        const path = typeof record.file_path === 'string' ? record.file_path : '';
        const content = typeof record.source_code === 'string' ? record.source_code : '';
        if (!path || !content) return null;
        return { relativePath: path, content };
      })
      .filter((entry): entry is ExplorerResolvedFile => Boolean(entry));
    if (files.length > 0) {
      if (sourceCode) {
        files.unshift({
          relativePath: filePath || `${contractName}.sol`,
          content: sourceCode,
        });
      }
      return uniqueByPath(files);
    }
  }

  if (!sourceCode) return [];
  return [{
    relativePath: filePath || `${contractName}.sol`,
    content: sourceCode,
  }];
}

function uniqueByPath(files: ExplorerResolvedFile[]): ExplorerResolvedFile[] {
  const seen = new Set<string>();
  const deduped: ExplorerResolvedFile[] = [];
  for (const file of files) {
    if (seen.has(file.relativePath)) continue;
    seen.add(file.relativePath);
    deduped.push(file);
  }
  return deduped;
}

const EXPLORER_FETCH_TIMEOUT_MS = 20_000;
const REMOTE_ACQUISITION_CONCURRENCY = 4;

async function mapWithConcurrency<T, R>(
  values: T[],
  concurrency: number,
  mapper: (value: T, index: number) => Promise<R>,
  signal?: AbortSignal,
): Promise<R[]> {
  if (values.length === 0) return [];

  const results = new Array<R>(values.length);
  let cursor = 0;

  const workers = Array.from({ length: Math.min(concurrency, values.length) }, async () => {
    while (true) {
      throwIfAuditCancelled(signal);
      const index = cursor++;
      if (index >= values.length) break;
      results[index] = await mapper(values[index], index);
    }
  });

  const settledWorkers = await Promise.allSettled(workers);
  throwIfAuditCancelled(signal);
  const rejectedWorker = settledWorkers.find((result): result is PromiseRejectedResult => result.status === 'rejected');
  if (rejectedWorker) throw rejectedWorker.reason;
  return results;
}

async function fetchWithTimeout(url: string, signal?: AbortSignal): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), EXPLORER_FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, {
      signal: combineAbortSignals(controller.signal, signal, getAuditRuntimeState()?.signal),
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchJson(url: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetchWithTimeout(url, signal);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${url}`);
  }
  return response.json();
}

async function fetchText(url: string, signal?: AbortSignal): Promise<string> {
  const response = await fetchWithTimeout(url, signal);
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} from ${url}`);
  }
  return response.text();
}

// [SEC-1] Decode a single-quoted JS string literal scraped from block-explorer HTML
// (e.g. `var editor_contractJsonData = '...'`). NEVER use Function()/eval here — the
// captured content is attacker-influenceable (anyone can verify a contract whose
// source embeds `'; <payload>; '`), so executing it is remote code execution. This is a
// pure escape-sequence decoder matching the escapes explorers emit.
function decodeEmbeddedJsString(raw: string): string {
  return raw.replace(/\\(u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[\s\S])/g, (_m, esc: string) => {
    if (esc[0] === 'u' || esc[0] === 'x') return String.fromCharCode(parseInt(esc.slice(1), 16));
    switch (esc) {
      case 'n': return '\n';
      case 'r': return '\r';
      case 't': return '\t';
      case 'b': return '\b';
      case 'f': return '\f';
      case 'v': return '\v';
      case '0': return '\0';
      default: return esc; // \' \" \\ \/ and any other escaped char → the literal char
    }
  });
}

function decodeHtmlEntities(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, '\'')
    .replace(/&apos;/g, '\'')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function extractEmbeddedJsString(html: string, variableName: string): string | null {
  const pattern = new RegExp(`var\\s+${variableName}\\s*=\\s*'([\\s\\S]*?)';`);
  const match = html.match(pattern);
  if (!match) return null;
  return decodeEmbeddedJsString(match[1]);
}

function extractAbiFromExplorerHtml(html: string): string | undefined {
  const match = html.match(/<pre id='js-copytextarea2'[^>]*>([\s\S]*?)<\/pre>/i);
  if (!match) return undefined;
  return decodeHtmlEntities(match[1].trim());
}

function extractImplementationAddressFromHtml(html: string): string | undefined {
  const match = html.match(/id=['"]divImplementationAddress['"][\s\S]*?href=['"]\/address\/(0x[a-fA-F0-9]{40})/i);
  return match?.[1];
}

function extractSimilarMatchAddressFromHtml(html: string): string | undefined {
  const match = html.match(/Similar Match:[\s\S]*?href=['"]\/address\/(0x[a-fA-F0-9]{40})(?:#code)?['"]/i);
  return match?.[1];
}

function extractContractNameFromHtml(html: string, address: string): string {
  const titleMatch = html.match(/<title>\s*([^|<]+?)\s*\|/i);
  const fromTitle = titleMatch?.[1]?.trim();
  if (fromTitle && !/^address:/i.test(fromTitle)) {
    return fromTitle.replace(/^.*:\s*/, '').trim();
  }

  const headingMatch = html.match(/Contract Source Code[\s\S]*?<h6[^>]*>.*?\(([^)<]+)\)<\/span>/i);
  if (headingMatch?.[1]) {
    return headingMatch[1].trim();
  }

  return `Contract-${address.slice(2, 10)}`;
}

function parseEmbeddedSourceFiles(contractName: string, payload: string): ExplorerResolvedFile[] {
  const trimmed = payload.trim();
  if (!trimmed || trimmed === '{}') return [];

  const parsed = tryParseJsonObject<{
    sources?: Record<string, { content?: string } | string>;
  }>(payload);
  if (!parsed?.sources) {
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) return [];
    return [{
      relativePath: `${contractName}.sol`,
      content: payload,
    }];
  }

  const files = Object.entries(parsed.sources)
    .map(([relativePath, value]) => ({
      relativePath,
      content: typeof value === 'string' ? value : value.content ?? '',
    }))
    .filter((file) => file.content.length > 0);

  return files.length > 0 ? uniqueByPath(files) : [];
}

function isProxyLikeContractName(name: string): boolean {
  const normalized = name.trim().toLowerCase();
  return normalized === 'transparentupgradeableproxy'
    || normalized === 'erc1967proxy'
    || normalized === 'proxy'
    || normalized.endsWith('proxy')
    || normalized === 'uupsupgradeable'
    || normalized.endsWith('proxyadmin')
    || normalized === 'beaconproxy'
    || normalized === 'upgradeablebeacon';
}

function isProxyInfrastructurePath(relativePath: string): boolean {
  const normalizedPath = relativePath.replace(/\\/g, '/').toLowerCase();
  const name = basename(normalizedPath);
  if (
    name === 'transparentupgradeableproxy.sol'
    || name === 'erc1967proxy.sol'
    || name === 'proxy.sol'
    || name === 'proxyadmin.sol'
    || name === 'erc1967upgrade.sol'
    || name === 'erc1967utils.sol'
    || name === 'uupsupgradeable.sol'
    || name === 'beaconproxy.sol'
    || name === 'upgradeablebeacon.sol'
    || name === 'itransparentupgradeableproxy.sol'
    || name === 'ierc1967.sol'
    || name === 'ibeacon.sol'
    || name === 'storageslot.sol'
    || name === 'address.sol'
    || name === 'errors.sol'
    || name === 'initializable.sol'
    || name === 'context.sol'
    || name === 'ownable.sol'
    || name === 'ownableupgradeable.sol'
  ) {
    return true;
  }

  return normalizedPath.includes('/proxy/')
    || normalizedPath.includes('/erc1967/')
    || normalizedPath.includes('/beacon/');
}

function isSourceCodePath(relativePath: string): boolean {
  return /\.(sol|vy|vyi|rs)$/iu.test(relativePath);
}

function bundleLooksLikeProxyBoilerplate(
  files: ExplorerResolvedFile[],
  contractName?: string,
): boolean {
  const sourceFiles = files.filter((file) => isSourceCodePath(file.relativePath));
  if (sourceFiles.length === 0) return false;
  const proxyNamed = contractName ? isProxyLikeContractName(contractName) : false;
  const allInfrastructure = sourceFiles.every((file) => isProxyInfrastructurePath(file.relativePath));
  if (allInfrastructure) return true;

  if (!proxyNamed) return false;
  return sourceFiles.every((file) => isProxyInfrastructurePath(file.relativePath));
}

function bundleProvidesImplementationLogic(bundle: ExplorerSourceBundle): boolean {
  const sourceFiles = bundle.files.filter((file) => isSourceCodePath(file.relativePath));
  return sourceFiles.length > 0 && !bundleLooksLikeProxyBoilerplate(bundle.files, bundle.contractName);
}

async function fetchEtherscanLikeBundle(
  origin: string,
  address: string,
  visited = new Set<string>(),
  signal?: AbortSignal,
): Promise<ExplorerSourceBundle | null> {
  const normalizedAddress = normalizeAddress(address);
  if (visited.has(normalizedAddress)) return null;
  visited.add(normalizedAddress);
  const url = `${origin}/api?module=contract&action=getsourcecode&address=${address}`;
  const payload = await fetchJson(url, signal) as {
    result?: Array<Record<string, unknown>>;
    status?: string;
  };
  const record = Array.isArray(payload.result) ? payload.result[0] : null;
  if (!record) return null;

  const sourceCode = typeof record.SourceCode === 'string' ? record.SourceCode : '';
  const contractName = typeof record.ContractName === 'string' ? record.ContractName : 'Contract';
  const implementationAddress = typeof record.Implementation === 'string' ? record.Implementation : '';
  const proxy = String(record.Proxy ?? '') === '1';

  if (!sourceCode.trim() && !implementationAddress) return null;

  if (proxy && implementationAddress && normalizeAddress(implementationAddress) !== normalizeAddress(address)) {
    const implementationBundle = await fetchEtherscanLikeBundle(origin, implementationAddress, visited, signal);
    if (implementationBundle && bundleProvidesImplementationLogic(implementationBundle)) {
      return {
        ...implementationBundle,
        proxy: true,
        implementationAddress,
      };
    }
  }

  if (!sourceCode.trim()) return null;

  const files = parseEtherscanSourceCode(contractName, sourceCode);
  if (bundleLooksLikeProxyBoilerplate(files, contractName)) return null;

  return {
    address,
    origin,
    contractName,
    sourceKind: 'etherscan-api',
    files,
    abi: typeof record.ABI === 'string' ? record.ABI : undefined,
    compilerVersion: typeof record.CompilerVersion === 'string' ? record.CompilerVersion : undefined,
    proxy,
    implementationAddress: implementationAddress || undefined,
  };
}

async function fetchBlockscoutBundle(
  origin: string,
  address: string,
  visited = new Set<string>(),
  signal?: AbortSignal,
): Promise<ExplorerSourceBundle | null> {
  const normalizedAddress = normalizeAddress(address);
  if (visited.has(normalizedAddress)) return null;
  visited.add(normalizedAddress);
  const url = `${origin}/api/v2/smart-contracts/${address}`;
  const payload = await fetchJson(url, signal) as Record<string, unknown>;
  const files = parseBlockscoutSourceCode(payload);
  const implementationAddress = typeof payload.implementation_address === 'string'
    ? payload.implementation_address
    : Array.isArray(payload.implementations) && payload.implementations.length > 0
      ? (() => {
          const first = payload.implementations?.[0];
          if (!first || typeof first !== 'object') return '';
          return typeof (first as Record<string, unknown>).address === 'string'
            ? String((first as Record<string, unknown>).address)
            : '';
        })()
      : '';
  const isProxy = Boolean(payload.is_proxy) || Boolean(implementationAddress);

  if (isProxy && implementationAddress && normalizeAddress(implementationAddress) !== normalizeAddress(address)) {
    const implementationBundle = await fetchBlockscoutBundle(origin, implementationAddress, visited, signal);
    if (implementationBundle && bundleProvidesImplementationLogic(implementationBundle)) {
      return {
        ...implementationBundle,
        proxy: true,
        implementationAddress,
      };
    }
  }

  if (files.length === 0) return null;
  const contractName = typeof payload.name === 'string' ? payload.name : 'Contract';
  if (bundleLooksLikeProxyBoilerplate(files, contractName)) return null;
  return {
    address,
    origin,
    contractName,
    sourceKind: 'blockscout-v2',
    files,
    abi: payload.abi ? JSON.stringify(payload.abi) : undefined,
    compilerVersion: typeof payload.compiler_version === 'string' ? payload.compiler_version : undefined,
    proxy: isProxy,
    implementationAddress: implementationAddress || undefined,
  };
}

async function fetchExplorerHtmlBundle(
  pageOrigin: string,
  address: string,
  visited = new Set<string>(),
  signal?: AbortSignal,
): Promise<ExplorerSourceBundle | null> {
  const normalizedAddress = normalizeAddress(address);
  if (visited.has(normalizedAddress)) return null;
  visited.add(normalizedAddress);

  const html = await fetchText(`${pageOrigin}/address/${address}#code`, signal);
  const implementationAddress = extractImplementationAddressFromHtml(html);
  const similarMatchAddress = extractSimilarMatchAddressFromHtml(html);
  const normalizedImplementationAddress = implementationAddress
    ? normalizeAddress(implementationAddress)
    : '';
  const isProxy = Boolean(implementationAddress)
    && normalizedImplementationAddress !== normalizedAddress;

  if (isProxy && implementationAddress) {
    const implementationBundle = await fetchExplorerHtmlBundle(pageOrigin, implementationAddress, visited, signal);
    if (implementationBundle && bundleProvidesImplementationLogic(implementationBundle)) {
      return {
        ...implementationBundle,
        proxy: true,
        implementationAddress,
      };
    }
  }

  const sourcePayload = extractEmbeddedJsString(html, 'editor_contractJsonData');
  const contractName = extractContractNameFromHtml(html, address);
  const files = sourcePayload
    ? parseEmbeddedSourceFiles(contractName, sourcePayload)
    : [];

  if (files.length === 0 && similarMatchAddress && normalizeAddress(similarMatchAddress) !== normalizedAddress) {
    const similarBundle = await fetchExplorerHtmlBundle(pageOrigin, similarMatchAddress, visited, signal);
    if (similarBundle) {
      if (!bundleProvidesImplementationLogic(similarBundle)) {
        return null;
      }
      return {
        ...similarBundle,
        proxy: isProxy || similarBundle.proxy,
        implementationAddress: implementationAddress || similarBundle.implementationAddress,
      };
    }
  }

  if (files.length === 0) return null;

  if (bundleLooksLikeProxyBoilerplate(files, contractName)) {
    return null;
  }

  return {
    address,
    origin: pageOrigin,
    contractName: basename(files[0].relativePath).replace(/\.[^.]+$/u, '') || contractName,
    sourceKind: 'explorer-page-html',
    files,
    abi: extractAbiFromExplorerHtml(html),
    proxy: isProxy,
    implementationAddress: implementationAddress || undefined,
  };
}

async function fetchVerifiedExplorerBundle(asset: ImmunefiProgramAsset, signal?: AbortSignal): Promise<ExplorerSourceBundle | null> {
  if (!asset.url) return null;
  const parsed = parseExplorerAddress(asset.url);
  if (!parsed) return null;

  for (const candidate of getExplorerOriginCandidates(parsed.origin)) {
    const apiOrigin = candidate.apiOrigin ?? candidate.pageOrigin;
    const attempts = [
      () => fetchEtherscanLikeBundle(apiOrigin, parsed.address, new Set(), signal),
      () => fetchBlockscoutBundle(apiOrigin, parsed.address, new Set(), signal),
      () => fetchExplorerHtmlBundle(candidate.pageOrigin, parsed.address, new Set(), signal),
    ];

    for (const attempt of attempts) {
      try {
        const result = await attempt();
        if (result && bundleProvidesImplementationLogic(result)) return result;
      } catch (error) {
        if (isAuditCancellation(error, signal)) {
          throwIfAuditCancelled(signal);
          throw error;
        }
        // Try the next backend.
      }
    }
  }

  return null;
}

async function writeCorpusFile(root: string, relativePath: string, content: string): Promise<void> {
  const normalized = normalizeAcquisitionRelativePath(relativePath);
  if (!normalized) {
    throw new Error(`Refusing acquisition path outside corpus: ${JSON.stringify(relativePath)}`);
  }
  const rootAbs = resolve(root);
  const fullPath = resolve(rootAbs, normalized);
  const fromRoot = relative(rootAbs, fullPath);
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
    throw new Error(`Refusing acquisition path outside corpus: ${JSON.stringify(relativePath)}`);
  }
  await mkdir(dirname(fullPath), { recursive: true });
  await writeFile(fullPath, content, 'utf-8');
}

/** Normalize an explorer/local source path while keeping it inside its corpus root. */
export function normalizeAcquisitionRelativePath(value: string): string | null {
  if (!value || value.includes('\0')) return null;
  // Explorer metadata occasionally emits source-root paths with a leading
  // slash. Treat those as corpus-relative, but never permit parent traversal.
  const slashPath = value.replace(/\\/g, '/').replace(/^\/+/, '');
  const normalized = posix.normalize(slashPath);
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    return null;
  }
  return normalized;
}

async function copyLocalFilesToCorpus(
  corpusRoot: string,
  paths: string[],
  inspection: SealedScopeInventory,
): Promise<string[]> {
  const copied: string[] = [];
  for (const relativePath of unique(paths)) {
    const normalized = normalizeAcquisitionRelativePath(relativePath);
    if (!normalized) continue;
    if (!inspection.files.includes(normalized)) continue;
    const content = await inspection.readText(normalized, 4 * 1024 * 1024);
    if (content === null) continue;
    await writeCorpusFile(corpusRoot, normalized, content);
    copied.push(normalized);
  }
  return copied;
}

async function materializeRemoteBundle(
  corpusRoot: string,
  asset: ImmunefiProgramAsset,
  bundle: ExplorerSourceBundle,
): Promise<string[]> {
  const assetSlug = `${slugify(assetDisplayName(asset))}-${normalizeAddress(bundle.address).slice(2)}`;
  const root = join('remote', assetSlug);
  const written: string[] = [];
  for (const file of bundle.files) {
    const normalized = normalizeAcquisitionRelativePath(file.relativePath);
    if (!normalized) continue;
    const relativePath = join(root, normalized);
    await writeCorpusFile(corpusRoot, relativePath, file.content);
    written.push(relativePath);
  }

  if (written.length === 0) {
    throw new Error(`Verified source bundle for ${assetDisplayName(asset)} contained no safe source paths`);
  }

  const metadataPath = join(root, 'argus-acquisition.metadata.json');
  await writeCorpusFile(corpusRoot, metadataPath, JSON.stringify({
    assetName: assetDisplayName(asset),
    assetUrl: asset.url,
    contractName: bundle.contractName,
    address: bundle.address,
    implementationAddress: bundle.implementationAddress,
    sourceKind: bundle.sourceKind,
    compilerVersion: bundle.compilerVersion,
    proxy: bundle.proxy,
  }, null, 2));
  written.push(metadataPath);

  if (bundle.abi) {
    const abiPath = join(root, `${slugify(bundle.contractName || 'contract')}.abi.json`);
    await writeCorpusFile(corpusRoot, abiPath, bundle.abi);
    written.push(abiPath);
  }

  return written;
}

interface AcquisitionIndexEntry {
  canonicalUrl: string;
  acquiredCommit: string | null;
  sourceKind: 'immunefi-scope' | ExplorerSourceBundle['sourceKind'];
  materializedPath: string | null;
  implementationAddress?: string;
}

async function writeAcquisitionIndex(
  auditId: string,
  immunefiUrl: string,
  materializedPath: string,
  assets: readonly ImmunefiResolvedAsset[],
): Promise<string> {
  const groupRoot = acquiredCodeDir(auditId);
  const indexPath = join(groupRoot, 'acquisition-index.json');
  const relativeMaterializedPath = relative(groupRoot, resolve(materializedPath)).split('\\').join('/');
  const materializedInsideGroup = relativeMaterializedPath === '' || (
    relativeMaterializedPath !== '..' &&
    !relativeMaterializedPath.startsWith('../') &&
    !isAbsolute(relativeMaterializedPath)
  );
  const indexedMaterializedPath = materializedInsideGroup
    ? (relativeMaterializedPath || '.')
    : null;
  const entries: AcquisitionIndexEntry[] = [
    {
      canonicalUrl: new URL(immunefiUrl).toString(),
      acquiredCommit: null,
      sourceKind: 'immunefi-scope',
      materializedPath: indexedMaterializedPath,
    },
    ...assets
      .filter((asset) => asset.mode === 'verified-explorer')
      .map((asset) => ({
        canonicalUrl: new URL(asset.source).toString(),
        acquiredCommit: null,
        sourceKind: asset.sourceKind ?? 'explorer-page-html',
        materializedPath: indexedMaterializedPath,
        ...(asset.implementationAddress ? { implementationAddress: asset.implementationAddress } : {}),
      })),
  ];
  await mkdir(groupRoot, { recursive: true });
  await writeFile(indexPath, JSON.stringify({
    schemaVersion: 1,
    auditId,
    acquisitionRoot: relative(acquiredCodeDir(), groupRoot).split('\\').join('/'),
    ...(materializedInsideGroup ? {} : { suppliedRepositoryPath: resolve(materializedPath) }),
    entries,
  }, null, 2), 'utf-8');
  return indexPath;
}

function dedupeScopePaths(paths: string[]): string[] {
  return unique(paths.map((path) => path.replace(/\\/g, '/')));
}

async function resolveAssetLocally(
  asset: ImmunefiProgramAsset,
  repoPath: string,
  inspection: SealedScopeInventory,
): Promise<{ matchedFiles: string[]; matchedNames: string[]; unresolvedNames: string[] }> {
  const matchedFiles: string[] = [];
  const matchedNames: string[] = [];
  const unresolvedNames: string[] = [];

  for (const contractName of asset.contractNames) {
    const files = await matchContractNamesToFiles([contractName], repoPath, inspection);
    if (files.length > 0) {
      matchedFiles.push(...files);
      matchedNames.push(contractName);
    } else {
      unresolvedNames.push(contractName);
    }
  }

  return {
    matchedFiles: unique(matchedFiles),
    matchedNames: unique(matchedNames),
    unresolvedNames: unique(unresolvedNames),
  };
}

export async function prepareImmunefiCodebase(
  immunefiUrl: string,
  repoPath: string,
  auditId: string,
  logger?: (message: string) => void,
  localInspection?: SealedScopeInventory,
  signal?: AbortSignal,
): Promise<ImmunefiAcquisitionResult> {
  if (!localInspection) {
    throw new Error('Immunefi acquisition requires a sealed local target inventory and bounded reader');
  }
  const assets = (await fetchImmunefiAssets(immunefiUrl, signal))
    .filter((asset) => !isLikelyNonCodeImmunefiAsset(asset));
  const contractNames = unique(assets.flatMap((asset) => asset.contractNames));
  const locallyResolved: ImmunefiResolvedAsset[] = [];
  const unresolvedAssets: ImmunefiProgramAsset[] = [];
  const unresolved: ImmunefiUnresolvedAsset[] = [];
  const localMatchedFiles: string[] = [];

  for (const asset of assets) {
    throwIfAuditCancelled(signal);
    const localResolution = await resolveAssetLocally(asset, repoPath, localInspection);
    if (localResolution.matchedFiles.length > 0) {
      localMatchedFiles.push(...localResolution.matchedFiles);
    }

    const fullyMatchedLocally =
      asset.contractNames.length > 0 &&
      localResolution.unresolvedNames.length === 0;

    if (fullyMatchedLocally) {
      locallyResolved.push({
        assetName: assetDisplayName(asset),
        contractNames: asset.contractNames,
        matchedNames: localResolution.matchedNames,
        mode: 'local',
        files: localResolution.matchedFiles,
        source: repoPath,
      });
    } else {
      unresolvedAssets.push(asset);
      unresolved.push({
        assetName: assetDisplayName(asset),
        contractNames: asset.contractNames,
        source: asset.url,
        reason:
          asset.contractNames.length === 0
            ? 'asset has no parseable contract names; local resolution requires verified source URL'
            : localResolution.matchedNames.length > 0
              ? `only partially matched locally (${localResolution.matchedNames.join(', ')}); unresolved: ${localResolution.unresolvedNames.join(', ')}`
              : 'not found in local repository',
      });
    }
  }

  const completedLocalFiles = await completeScopedContractFamilies(contractNames, unique(localMatchedFiles), repoPath, localInspection);
  const expandedLocalFiles = await expandArtifactBackedScope(completedLocalFiles, repoPath, localInspection);

  if (unresolved.length === 0) {
    const manifestPath = join(acquiredCodeDir(auditId), 'manifest.local.json');
    await mkdir(dirname(manifestPath), { recursive: true });
    await writeFile(manifestPath, JSON.stringify({
      immunefiUrl,
      repoPath: resolve(repoPath),
      mode: 'local-only',
      resolvedAssets: locallyResolved,
      unresolvedAssets: [],
      scopeFiles: dedupeScopePaths(expandedLocalFiles),
    }, null, 2), 'utf-8');
    await writeAcquisitionIndex(auditId, immunefiUrl, repoPath, locallyResolved);
    return {
      effectiveRepoPath: repoPath,
      detectedScope: {
        platform: 'immunefi',
        source: immunefiUrl,
        inScope: dedupeScopePaths(expandedLocalFiles),
        outOfScope: [],
        explicit: expandedLocalFiles.length > 0,
      },
      manifestPath,
      mode: 'local-only',
      resolvedAssets: locallyResolved,
      unresolvedAssets: [],
    };
  }

  const corpusRoot = join(acquiredCodeDir(auditId), 'corpus');
  await mkdir(corpusRoot, { recursive: true });
  const copiedLocalFiles = await copyLocalFilesToCorpus(corpusRoot, expandedLocalFiles, localInspection);
  const remoteOutcomes = await mapWithConcurrency(
    unresolvedAssets.map((asset, index) => ({ asset, unresolved: unresolved[index] })),
    REMOTE_ACQUISITION_CONCURRENCY,
    async ({ asset, unresolved: item }) => {
      const bundle = await fetchVerifiedExplorerBundle(asset, signal);
      if (!bundle) {
        return {
          unresolved: {
            ...item,
            reason: item.reason.includes('partially matched locally')
              ? item.reason
              : asset.url
                ? 'verified deployed source could not be fetched from the asset URL'
                : item.reason.includes('parseable contract names')
                  ? item.reason
                  : 'asset has no acquisition URL and is not present in the local repository',
          } satisfies ImmunefiUnresolvedAsset,
        };
      }

      const files = await materializeRemoteBundle(corpusRoot, asset, bundle);
      logger?.(`[ACQUIRE] Resolved ${assetDisplayName(asset)} from verified deployed source (${bundle.sourceKind})`);

      return {
        resolved: {
          assetName: assetDisplayName(asset),
          contractNames: asset.contractNames,
          mode: 'verified-explorer',
          files,
          source: asset.url ?? bundle.origin,
          sourceKind: bundle.sourceKind,
          resolutionOrigin: bundle.origin,
          implementationAddress: bundle.implementationAddress,
        } satisfies ImmunefiResolvedAsset,
        scopeFiles: files.filter((path) => path.endsWith('.sol') || path.endsWith('.vy') || path.endsWith('.rs')),
      };
    },
    signal,
  );

  const remotelyResolved = remoteOutcomes
    .flatMap((outcome) => outcome.resolved ? [outcome.resolved] : []);
  const stillUnresolved = remoteOutcomes
    .flatMap((outcome) => outcome.unresolved ? [outcome.unresolved] : []);
  const remoteScopeFiles = remoteOutcomes
    .flatMap((outcome) => outcome.scopeFiles ?? []);

  const scopeFiles = dedupeScopePaths([...copiedLocalFiles, ...remoteScopeFiles]);
  const manifestPath = join(acquiredCodeDir(auditId), 'manifest.json');
  await writeFile(manifestPath, JSON.stringify({
    immunefiUrl,
    originalRepoPath: resolve(repoPath),
    effectiveRepoPath: resolve(corpusRoot),
    mode: copiedLocalFiles.length > 0 && remoteScopeFiles.length > 0
      ? 'hybrid'
      : copiedLocalFiles.length > 0
        ? 'local-only'
        : 'remote-only',
    resolvedAssets: [...locallyResolved, ...remotelyResolved],
    unresolvedAssets: stillUnresolved,
    scopeFiles,
  }, null, 2), 'utf-8');
  await writeAcquisitionIndex(
    auditId,
    immunefiUrl,
    corpusRoot,
    [...locallyResolved, ...remotelyResolved],
  );

  // Soft-skip assets whose source URL points at a bare GitHub repo / off-bundle
  // surface that the acquisition pipeline cannot fetch as "verified deployed
  // bytecode" anyway. Programs like Polygon legitimately list separate-repo
  // assets (POS Bridge & Staking, POL LST: sPOL, POL Token) that live outside
  // the Instascope bundle. Hard-aborting strands the in-bundle assets the user
  // intends to audit. Hard abort is preserved when ANY unresolved asset is
  // not in this off-bundle category (so genuine acquisition regressions still
  // fail loudly).
  const isOffBundleGitHubAsset = (asset: ImmunefiUnresolvedAsset): boolean => {
    if (!asset.source) return false;
    try {
      const parsed = new URL(asset.source);
      // bare github.com URLs; explorer URLs would've fetched
      return parsed.hostname === 'github.com';
    } catch {
      return false;
    }
  };
  const offBundleSkipped = stillUnresolved.filter(isOffBundleGitHubAsset);
  const hardUnresolved = stillUnresolved.filter((a) => !isOffBundleGitHubAsset(a));

  if (offBundleSkipped.length > 0) {
    const names = offBundleSkipped.map((a) => a.assetName).join(', ');
    logger?.(
      `[ACQUIRE] Soft-skipped ${offBundleSkipped.length} off-bundle GitHub-repo asset(s): ${names}. ` +
      `These assets live in separate repos (not in this corpus); they remain in-scope per Immunefi but are out of this audit pass.`,
    );
  }

  if (hardUnresolved.length > 0) {
    const summary = hardUnresolved
      .map((asset) => `${asset.assetName}: ${asset.reason}`)
      .slice(0, 3)
      .join(' | ');
    throw new Error(
      `Immunefi acquisition is incomplete: ${hardUnresolved.length} in-scope smart contract asset(s) could not be resolved. ` +
      `Argus aborts rather than audit a partial corpus. ${summary}${summary ? '. ' : ''}Manifest: ${manifestPath}`,
    );
  }

  return {
    effectiveRepoPath: corpusRoot,
    detectedScope: {
      platform: 'immunefi',
      source: immunefiUrl,
      inScope: scopeFiles,
      outOfScope: [],
      explicit: scopeFiles.length > 0,
    },
    manifestPath,
    mode: copiedLocalFiles.length > 0 && remoteScopeFiles.length > 0 ? 'hybrid' : 'remote-only',
    resolvedAssets: [...locallyResolved, ...remotelyResolved],
    unresolvedAssets: [],
  };
}
