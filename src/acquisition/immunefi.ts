import { createHash } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { mkdir, writeFile } from 'fs/promises';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'path';
import { posix } from 'path';

import {
  completeScopedContractFamilies,
  expandArtifactBackedScope,
  fetchImmunefiAssets,
  isLikelyNonCodeImmunefiAsset,
  matchContractNamesToFiles,
  normalizeImmunefiAssets,
  type DetectedScope,
  type ImmunefiProgramAsset,
  type SealedScopeInventory,
} from '../context/scope-detector.js';
import {
  assertImmunefiPolicyMatchesUrl,
  type ImmunefiProgramPolicy,
} from '../context/immunefi-program.js';
import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';
import { combineAbortSignals, isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';
import { acquiredCodeDir } from '../runtime/paths.js';
import { getExplorerOriginCandidates } from './explorer-host-aliases.js';
import { writeAcquiredCorpusManifest } from './acquisition-manifest.js';

export interface ImmunefiResolvedAsset {
  assetId?: string;
  assetName: string;
  assetUrl?: string;
  contractNames: string[];
  mode: 'local' | 'verified-explorer';
  files: string[];
  source: string;
  sourceKind?: ExplorerSourceBundle['sourceKind'];
  resolutionOrigin?: string;
  implementationAddress?: string;
  matchedNames?: string[];
  localSourceSha256?: Record<string, string>;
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
  /** Bundle dependencies are supporting context, never originating targets. */
  evidenceFiles: string[];
  programPolicy?: ImmunefiProgramPolicy;
  programPolicyPath?: string;
}

interface ExplorerResolvedFile {
  relativePath: string;
  content: string;
}

interface ExplorerSourceBundle {
  address: string;
  origin: string;
  contractName: string;
  /** Exact paths declared by explorer/compiler metadata, never inferred filenames. */
  entryPaths?: string[];
  sourceKind: 'etherscan-api' | 'blockscout-v2' | 'explorer-page-html';
  files: ExplorerResolvedFile[];
  abi?: string;
  compilerVersion?: string;
  proxy?: boolean;
  implementationAddress?: string;
}

class ExplorerEntryIdentityError extends Error {}

function explicitEntryPath(value: unknown): string[] {
  if (value === undefined || value === null || value === '') return [];
  if (typeof value !== 'string') throw new ExplorerEntryIdentityError('Verified source entry path metadata is malformed');
  return value.trim() ? [value.trim()] : [];
}

function sourceJson(source: string): Record<string, unknown> | null {
  const trimmed = source.trim();
  return tryParseJsonObject<Record<string, unknown>>(trimmed)
    ?? (trimmed.startsWith('{{') && trimmed.endsWith('}}')
      ? tryParseJsonObject<Record<string, unknown>>(trimmed.slice(1, -1))
      : null);
}

function compilationEntryPaths(source: string, contractName: string): string[] {
  const parsed = sourceJson(source);
  const settings = parsed?.settings;
  if (!settings || typeof settings !== 'object') return [];
  const target = (settings as Record<string, unknown>).compilationTarget;
  if (target === undefined) return [];
  if (!target || typeof target !== 'object' || Array.isArray(target)) {
    throw new ExplorerEntryIdentityError('Verified source compilation target metadata is malformed');
  }
  const entries = Object.entries(target);
  if (entries.length !== 1 || entries[0]![1] !== contractName) {
    throw new ExplorerEntryIdentityError('Verified source compilation target conflicts with deployed contract identity');
  }
  return [entries[0]![0]];
}

function compilationContractName(source: string): string {
  const settings = sourceJson(source)?.settings;
  if (!settings || typeof settings !== 'object') return '';
  const target = (settings as Record<string, unknown>).compilationTarget;
  if (!target || typeof target !== 'object' || Array.isArray(target)) return '';
  const names = Object.values(target);
  return names.length === 1 && typeof names[0] === 'string' ? names[0] : '';
}

/** Tokenize declarations while excluding comments, strings and nested code. */
function solidityContractDeclarations(source: string): string[] | null {
  const tokens: string[] = [];
  let offset = 0;
  while (offset < source.length) {
    const rest = source.slice(offset);
    const whitespace = /^\s+/u.exec(rest);
    if (whitespace) { offset += whitespace[0].length; continue; }
    if (rest.startsWith('//')) {
      const end = source.indexOf('\n', offset + 2);
      offset = end < 0 ? source.length : end + 1;
      continue;
    }
    if (rest.startsWith('/*')) {
      const end = source.indexOf('*/', offset + 2);
      if (end < 0) return null;
      offset = end + 2;
      continue;
    }
    const quote = source[offset];
    if (quote === '"' || quote === "'") {
      offset++;
      let closed = false;
      while (offset < source.length) {
        if (source[offset] === '\\') { offset += 2; continue; }
        if (source[offset++] === quote) { closed = true; break; }
      }
      if (!closed) return null;
      tokens.push('string-literal');
      continue;
    }
    const identifier = /^[A-Za-z_$][A-Za-z0-9_$]*/u.exec(rest);
    if (identifier) { tokens.push(identifier[0]); offset += identifier[0].length; }
    else tokens.push(source[offset++]!);
  }
  const declarations: string[] = [];
  let depth = 0;
  for (let index = 0; index < tokens.length; index++) {
    const token = tokens[index];
    if (depth === 0 && (token === 'contract' || token === 'library')) {
      const name = tokens[index + 1];
      const header = tokens[index + 2];
      const storageLayoutHeader = token === 'contract' && header === 'layout' &&
        tokens[index + 3] === 'at' && tokens[index + 4] !== undefined &&
        !['{', '}', 'string-literal'].includes(tokens[index + 4]!);
      if (!name || !/^[A-Za-z_$][A-Za-z0-9_$]*$/u.test(name) ||
        (!['{', 'is'].includes(header ?? '') && !storageLayoutHeader)) return null;
      declarations.push(name);
    }
    if (token === '{') depth++;
    if (token === '}' && --depth < 0) return null;
  }
  return depth === 0 ? declarations : null;
}

function selectBundleEntry(bundle: ExplorerSourceBundle, files: ExplorerResolvedFile[]): string {
  if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/u.test(bundle.contractName)) {
    throw new ExplorerEntryIdentityError('Verified source bundle has no authoritative deployed contract identity');
  }
  const explicit = (bundle.entryPaths ?? []).map(normalizeAcquisitionRelativePath);
  if (explicit.some((path) => path === null) || new Set(explicit).size > 1) {
    throw new ExplorerEntryIdentityError('Verified source bundle has conflicting or unsafe deployed entry metadata');
  }
  const candidates = files.filter((file) => {
    if (/\.sol$/iu.test(file.relativePath)) {
      const names = solidityContractDeclarations(file.content);
      if (names === null) throw new ExplorerEntryIdentityError('Verified source contains uncertain Solidity declaration syntax');
      if (new Set(names).size !== names.length) {
        throw new ExplorerEntryIdentityError('Verified source contains duplicate Solidity declarations');
      }
      return names.filter((name) => name === bundle.contractName).length === 1;
    }
    // Languages without Solidity-style declarations require an explicit file identity.
    return explicit.length > 0 && file.relativePath === explicit[0] && /\.(vy|rs)$/iu.test(file.relativePath);
  });
  if (explicit.length > 0) {
    if (!candidates.some((file) => file.relativePath === explicit[0])) {
      throw new ExplorerEntryIdentityError('Verified source entry metadata does not identify the deployed declaration');
    }
    return explicit[0]!;
  }
  if (candidates.length !== 1) {
    throw new ExplorerEntryIdentityError('Verified source bundle does not identify a unique deployed entry; supply an explicit scoped source bundle');
  }
  return candidates[0]!.relativePath;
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

function isPrivateIpv4(hostname: string): boolean {
  const parts = hostname.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return false;
  }
  return parts[0] === 10 || parts[0] === 127 || parts[0] === 0 ||
    (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) ||
    (parts[0] === 169 && parts[1] === 254) ||
    (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
    (parts[0] === 192 && parts[1] === 0 && (parts[2] === 0 || parts[2] === 2)) ||
    (parts[0] === 192 && parts[1] === 88 && parts[2] === 99) ||
    (parts[0] === 192 && parts[1] === 168) ||
    (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) ||
    (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) ||
    (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) ||
    parts[0] >= 224;
}

function isPrivateExplorerHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  if (
    normalized === 'localhost' || normalized.endsWith('.localhost') ||
    normalized.endsWith('.local') || normalized.endsWith('.internal')
  ) return true;
  const ipVersion = isIP(normalized);
  if (ipVersion === 4) return isPrivateIpv4(normalized);
  if (ipVersion === 6) {
    return normalized === '::' || normalized === '::1' ||
      normalized.startsWith('fc') || normalized.startsWith('fd') ||
      /^fe[89ab]/u.test(normalized) || normalized.startsWith('::ffff:');
  }
  return !normalized.includes('.');
}

async function assertPublicExplorerUrl(url: string): Promise<void> {
  const parsed = new URL(url);
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/gu, '');
  if (isPrivateExplorerHost(hostname)) {
    throw new Error(`Explorer URL is not on a public host: ${hostname}`);
  }
  if (isIP(hostname) !== 0) return;
  const addresses = await lookup(hostname, { all: true, verbatim: true });
  if (addresses.length === 0 || addresses.some(({ address }) => isPrivateExplorerHost(address))) {
    throw new Error(`Explorer hostname does not resolve exclusively to public addresses: ${hostname}`);
  }
}

function parseExplorerAddress(url: string): { origin: string; address: string } | null {
  try {
    const parsed = new URL(url);
    if (
      parsed.protocol !== 'https:' || parsed.username || parsed.password ||
      (parsed.port && parsed.port !== '443') || isPrivateExplorerHost(parsed.hostname)
    ) return null;
    const match = parsed.pathname.match(/\/(?:address|token)\/(0x[a-fA-F0-9]{40})(?:\/|$)/u);
    if (!match) return null;
    return {
      origin: parsed.origin,
      address: match[1],
    };
  } catch {
    return null;
  }
}

function declaresDeployedAddress(url: string | undefined): boolean {
  if (!url) return false;
  try {
    return /\/(?:address|token)\/0x[a-fA-F0-9]{40}(?:\/|$)/u.test(new URL(url).pathname);
  } catch {
    return false;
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
      return files;
    }
  }

  if (!sourceCode) return [];
  return [{
    relativePath: filePath || `${contractName}.sol`,
    content: sourceCode,
  }];
}

const EXPLORER_FETCH_TIMEOUT_MS = 20_000;
const MAX_EXPLORER_RESPONSE_BYTES = 16 * 1024 * 1024;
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
  await assertPublicExplorerUrl(url);
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), EXPLORER_FETCH_TIMEOUT_MS);
  try {
    return await fetch(url, {
      signal: combineAbortSignals(controller.signal, signal, getAuditRuntimeState()?.signal),
      redirect: 'error',
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function readResponseTextBounded(response: Response): Promise<string> {
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const reader = response.body?.getReader();
  if (reader) {
    const chunks: Buffer[] = [];
    let bytes = 0;
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > MAX_EXPLORER_RESPONSE_BYTES) {
        await reader.cancel().catch(() => {});
        throw new Error(`Explorer response exceeds ${MAX_EXPLORER_RESPONSE_BYTES} bytes`);
      }
      chunks.push(Buffer.from(chunk.value));
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  const fallback = typeof response.text === 'function'
    ? await response.text()
    : JSON.stringify(await response.json());
  if (Buffer.byteLength(fallback) > MAX_EXPLORER_RESPONSE_BYTES) {
    throw new Error(`Explorer response exceeds ${MAX_EXPLORER_RESPONSE_BYTES} bytes`);
  }
  return fallback;
}

async function fetchJson(url: string, signal?: AbortSignal): Promise<unknown> {
  const response = await fetchWithTimeout(url, signal);
  let raw: string;
  try {
    raw = await readResponseTextBounded(response);
    return JSON.parse(raw);
  } catch (error) {
    throw new Error(`Invalid explorer JSON from ${url}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

async function fetchText(url: string, signal?: AbortSignal): Promise<string> {
  const response = await fetchWithTimeout(url, signal);
  return readResponseTextBounded(response);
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

function extractContractNameFromHtml(html: string): string {
  // Explorer page titles are display labels, not verified contract identities.
  // Remove embedded source/script content before reading the explicit field.
  const fields = html
    .replace(/<(script|style|pre|textarea)\b[^>]*>[\s\S]*?<\/\1\s*>/giu, ' ')
    .replace(/<!--[\s\S]*?-->/gu, ' ');
  const names = [...fields.matchAll(/<(h[1-6]|div|span|td|dt|label)\b[^>]*>\s*Contract\s+Name\s*:?\s*<\/\1\s*>\s*<(h[1-6]|div|span|td|dd)\b[^>]*>\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*<\/\2\s*>/giu)]
    .map((match) => match[3]!);
  if (new Set(names).size > 1) {
    throw new ExplorerEntryIdentityError('Explorer HTML has conflicting deployed contract identity fields');
  }
  return names[0] ?? '';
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

  return files;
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
  const contractName = (typeof record.ContractName === 'string' ? record.ContractName.trim() : '')
    || compilationContractName(sourceCode);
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
    entryPaths: [
      ...explicitEntryPath(record.FileName),
      ...explicitEntryPath(record.ContractFileName),
      ...compilationEntryPaths(sourceCode, contractName),
    ],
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
  if (payload.is_verified !== true || payload.is_changed_bytecode === true) return null;
  const files = parseBlockscoutSourceCode(payload);
  const implementationAddress = typeof payload.implementation_address === 'string'
    ? payload.implementation_address
    : Array.isArray(payload.implementations) && payload.implementations.length > 0
      ? (() => {
          const first = payload.implementations?.[0];
          if (!first || typeof first !== 'object') return '';
          const implementation = first as Record<string, unknown>;
          return typeof implementation.address_hash === 'string'
            ? implementation.address_hash
            : typeof implementation.address === 'string'
              ? implementation.address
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
  const contractName = typeof payload.name === 'string' ? payload.name.trim() : '';
  if (bundleLooksLikeProxyBoilerplate(files, contractName)) return null;
  return {
    address,
    origin,
    contractName,
    entryPaths: explicitEntryPath(payload.file_path),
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
  const contractName = extractContractNameFromHtml(html)
    || (sourcePayload ? compilationContractName(sourcePayload) : '');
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
    contractName,
    entryPaths: sourcePayload ? compilationEntryPaths(sourcePayload, contractName) : [],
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
        if (error instanceof ExplorerEntryIdentityError) throw error;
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
  await writeFile(fullPath, content, { encoding: 'utf-8', flag: 'wx' });
}

/** Normalize an explorer/local source path while keeping it inside its corpus root. */
export function normalizeAcquisitionRelativePath(value: string): string | null {
  if (!value || /\p{Cc}/u.test(value)) return null;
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
): Promise<{ files: string[]; primaryFiles: string[]; evidenceFiles: string[] }> {
  const assetSlug = `${slugify(assetDisplayName(asset))}-${normalizeAddress(bundle.address).slice(2)}`;
  const root = join('remote', assetSlug);
  const normalizedFiles = bundle.files.map((file) => {
    const relativePath = normalizeAcquisitionRelativePath(file.relativePath);
    if (!relativePath) throw new Error('Verified source bundle has unsafe or aliased source paths');
    return { ...file, relativePath };
  });
  const metadataName = 'argus-acquisition.metadata.json';
  const abiName = bundle.abi ? `${slugify(bundle.contractName || 'contract')}.abi.json` : undefined;
  // Validate every written file before choosing the entry or writing any bytes.
  // Include generated files and conservatively reject case/Unicode aliases for
  // corpora materialized on case-insensitive, normalization-insensitive volumes.
  const namespace = [...normalizedFiles.map((file) => file.relativePath), metadataName, ...(abiName ? [abiName] : [])]
    .map((path) => path.normalize('NFC').toLowerCase());
  const names = new Set(namespace);
  if (names.size !== namespace.length || namespace.some((path) => {
    const parts = path.split('/');
    return parts.slice(0, -1).some((_part, index) => names.has(parts.slice(0, index + 1).join('/')));
  })) throw new Error('Verified source bundle has unsafe or aliased source paths');
  const sources = normalizedFiles.filter((file) => isSourceCodePath(file.relativePath));
  const safeSources = sources.map((file) => file.relativePath);
  const entry = selectBundleEntry(bundle, sources);
  const written: string[] = [];
  for (const file of normalizedFiles) {
    const relativePath = join(root, file.relativePath);
    await writeCorpusFile(corpusRoot, relativePath, file.content);
    written.push(relativePath);
  }

  if (written.length === 0) {
    throw new Error(`Verified source bundle for ${assetDisplayName(asset)} contained no safe source paths`);
  }

  const metadataPath = join(root, metadataName);
  await writeCorpusFile(corpusRoot, metadataPath, JSON.stringify({
    assetName: assetDisplayName(asset),
    assetUrl: asset.url,
    contractName: bundle.contractName,
    entry,
    entryPaths: bundle.entryPaths,
    address: bundle.address,
    implementationAddress: bundle.implementationAddress,
    sourceKind: bundle.sourceKind,
    compilerVersion: bundle.compilerVersion,
    proxy: bundle.proxy,
  }, null, 2));
  written.push(metadataPath);

  if (bundle.abi && abiName) {
    const abiPath = join(root, abiName);
    await writeCorpusFile(corpusRoot, abiPath, bundle.abi);
    written.push(abiPath);
  }

  const primaryFiles = [join(root, entry)];
  return {
    files: written,
    primaryFiles,
    evidenceFiles: safeSources.filter((path) => path !== entry).map((path) => join(root, path)),
  };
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

async function writeProgramPolicySnapshot(
  auditId: string,
  policy: ImmunefiProgramPolicy | undefined,
): Promise<string | undefined> {
  if (!policy) return undefined;
  const path = join(acquiredCodeDir(auditId), 'program-policy.json');
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, `${JSON.stringify(policy, null, 2)}\n`, { encoding: 'utf8', flag: 'wx' });
  return path;
}

async function resolveAssetLocally(
  asset: ImmunefiProgramAsset,
  repoPath: string,
  inspection: SealedScopeInventory,
): Promise<{
  matchedFiles: string[];
  matchedNames: string[];
  unresolvedNames: string[];
  sourceSha256: Record<string, string>;
}> {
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

  const uniqueFiles = unique(matchedFiles);
  const sourceSha256: Record<string, string> = {};
  for (const file of uniqueFiles) {
    const content = await inspection.readText(file, 4 * 1024 * 1024);
    if (content === null) continue;
    sourceSha256[file] = createHash('sha256').update(content).digest('hex');
  }
  return {
    matchedFiles: uniqueFiles,
    matchedNames: unique(matchedNames),
    unresolvedNames: unique(unresolvedNames),
    sourceSha256,
  };
}

export async function prepareImmunefiCodebase(
  immunefiUrl: string,
  repoPath: string,
  auditId: string,
  logger?: (message: string) => void,
  localInspection?: SealedScopeInventory,
  signal?: AbortSignal,
  programPolicy?: ImmunefiProgramPolicy,
): Promise<ImmunefiAcquisitionResult> {
  if (!localInspection) {
    throw new Error('Immunefi acquisition requires a sealed local target inventory and bounded reader');
  }
  if (programPolicy) assertImmunefiPolicyMatchesUrl(programPolicy, immunefiUrl);
  const assets = (programPolicy
    ? normalizeImmunefiAssets(programPolicy.assets)
    : await fetchImmunefiAssets(immunefiUrl, signal))
    .filter((asset) => !isLikelyNonCodeImmunefiAsset(asset));
  if (assets.length === 0) {
    throw new Error('Immunefi acquisition resolved zero code-backed smart-contract assets');
  }
  const contractNames = unique(assets.flatMap((asset) => asset.contractNames));
  const locallyResolved: ImmunefiResolvedAsset[] = [];
  const unresolvedAssets: ImmunefiProgramAsset[] = [];
  const unresolved: ImmunefiUnresolvedAsset[] = [];
  const localMatchedFiles: string[] = [];

  for (const asset of assets) {
    throwIfAuditCancelled(signal);
    const localResolution = await resolveAssetLocally(asset, repoPath, localInspection);
    const deployedAddressBacked = declaresDeployedAddress(asset.url);
    if (!deployedAddressBacked && localResolution.matchedFiles.length > 0) {
      localMatchedFiles.push(...localResolution.matchedFiles);
    }

    const fullyMatchedLocally =
      !deployedAddressBacked &&
      asset.contractNames.length > 0 &&
      localResolution.unresolvedNames.length === 0;

    if (fullyMatchedLocally) {
      locallyResolved.push({
        ...(asset.id ? { assetId: asset.id } : {}),
        assetName: assetDisplayName(asset),
        ...(asset.url ? { assetUrl: asset.url } : {}),
        contractNames: asset.contractNames,
        matchedNames: localResolution.matchedNames,
        mode: 'local',
        files: localResolution.matchedFiles,
        source: repoPath,
        localSourceSha256: localResolution.sourceSha256,
      });
    } else {
      unresolvedAssets.push(asset);
      unresolved.push({
        assetName: assetDisplayName(asset),
        contractNames: asset.contractNames,
        source: asset.url,
        reason:
            deployedAddressBacked
              ? 'deployed address requires verified explorer source identity'
              : asset.contractNames.length === 0
            ? 'asset has no parseable contract names; local resolution requires verified source URL'
            : localResolution.matchedNames.length > 0
              ? `only partially matched locally (${localResolution.matchedNames.join(', ')}); unresolved: ${localResolution.unresolvedNames.join(', ')}`
              : 'not found in local repository',
      });
    }
  }

  const completedLocalFiles = await completeScopedContractFamilies(contractNames, unique(localMatchedFiles), repoPath, localInspection);
  const expandedLocalFiles = await expandArtifactBackedScope(completedLocalFiles, repoPath, localInspection);
  const programPolicyPath = await writeProgramPolicySnapshot(auditId, programPolicy);

  if (unresolved.length === 0) {
    const manifestPath = join(acquiredCodeDir(auditId), 'manifest.local.json');
    await mkdir(dirname(manifestPath), { recursive: true });
    await writeFile(manifestPath, JSON.stringify({
      immunefiUrl,
      repoPath: resolve(repoPath),
      mode: 'local-only',
      resolvedAssets: locallyResolved,
      unresolvedAssets: [],
      evidenceFiles: [],
      ...(programPolicyPath ? { programPolicyPath } : {}),
      scopeFiles: dedupeScopePaths(expandedLocalFiles),
    }, null, 2), 'utf-8');
    await writeAcquisitionIndex(auditId, immunefiUrl, repoPath, locallyResolved);
    return {
      effectiveRepoPath: repoPath,
      detectedScope: {
        platform: 'immunefi',
        source: immunefiUrl,
        ...(programPolicy ? { sourceSha256: programPolicy.sources.scopeSha256 } : {}),
        inScope: dedupeScopePaths(expandedLocalFiles),
        outOfScope: [],
        explicit: expandedLocalFiles.length > 0,
      },
      manifestPath,
      mode: 'local-only',
      resolvedAssets: locallyResolved,
      unresolvedAssets: [],
      evidenceFiles: [],
      ...(programPolicy ? { programPolicy } : {}),
      ...(programPolicyPath ? { programPolicyPath } : {}),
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

      const materialized = await materializeRemoteBundle(corpusRoot, asset, bundle);
      logger?.(`[ACQUIRE] Resolved ${assetDisplayName(asset)} from verified deployed source (${bundle.sourceKind})`);

      return {
        resolved: {
          ...(asset.id ? { assetId: asset.id } : {}),
          assetName: assetDisplayName(asset),
          ...(asset.url ? { assetUrl: asset.url } : {}),
          contractNames: asset.contractNames,
          mode: 'verified-explorer',
          files: materialized.files,
          source: asset.url ?? bundle.origin,
          sourceKind: bundle.sourceKind,
          resolutionOrigin: bundle.origin,
          implementationAddress: bundle.implementationAddress,
        } satisfies ImmunefiResolvedAsset,
        scopeFiles: materialized.primaryFiles,
        evidenceFiles: materialized.evidenceFiles,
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
  const evidenceFiles = dedupeScopePaths(remoteOutcomes.flatMap((outcome) => outcome.evidenceFiles ?? []))
    .filter((path) => !scopeFiles.includes(path));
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
    evidenceFiles,
    ...(programPolicyPath ? { programPolicyPath } : {}),
  }, null, 2), 'utf-8');
  await writeAcquisitionIndex(
    auditId,
    immunefiUrl,
    corpusRoot,
    [...locallyResolved, ...remotelyResolved],
  );

  // The URL's hosting service does not authorize silently omitting an asset.
  if (stillUnresolved.length > 0) {
    const summary = stillUnresolved
      .map((asset) => `${asset.assetName}: ${asset.reason}`)
      .slice(0, 3)
      .join(' | ');
    throw new Error(
      `Immunefi acquisition is incomplete: ${stillUnresolved.length} in-scope smart contract asset(s) could not be resolved. ` +
      `Argus aborts rather than audit a partial corpus. ${summary}${summary ? '. ' : ''}Manifest: ${manifestPath}`,
    );
  }

  await writeAcquiredCorpusManifest(corpusRoot, {
    source: immunefiUrl,
    primaryFiles: scopeFiles,
    evidenceFiles,
  });

  return {
    effectiveRepoPath: corpusRoot,
    detectedScope: {
      platform: 'immunefi',
      source: immunefiUrl,
      ...(programPolicy ? { sourceSha256: programPolicy.sources.scopeSha256 } : {}),
      inScope: scopeFiles,
      outOfScope: [],
      explicit: scopeFiles.length > 0,
    },
    manifestPath,
    mode: copiedLocalFiles.length > 0 && remoteScopeFiles.length > 0 ? 'hybrid' : 'remote-only',
    resolvedAssets: [...locallyResolved, ...remotelyResolved],
    unresolvedAssets: [],
    evidenceFiles,
    ...(programPolicy ? { programPolicy } : {}),
    ...(programPolicyPath ? { programPolicyPath } : {}),
  };
}
