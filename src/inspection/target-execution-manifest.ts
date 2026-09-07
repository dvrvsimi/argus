/** Prepare an explicitly pinned, native-sandboxed target execution harness. */

import { createHash, randomUUID } from 'node:crypto';
import { chmod, lstat, mkdir, mkdtemp, readFile, readdir, readlink, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import { z } from 'zod';

import { acquisitionGroupRootFor, vulnerableReposDir } from '../runtime/paths.js';
import type { SandboxExecutionHarness } from '../verify/execution.js';
import type { SandboxedProcessInvoker } from '../static-analysis/slot-graph-loader.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';
import { TargetInspectionBroker } from './target-inspection.js';
import { assertCompleteSourceInventory, EXECUTION_SOURCE_EXCLUSIONS } from './source-inventory.js';
import {
  createMacTargetSandboxBackend,
  type MacTargetSandboxOptions,
  type TargetSandboxBackend,
} from './target-sandbox.js';

const SHA256 = /^[a-f0-9]{64}$/u;
const GIT_OBJECT_ID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const COMPILER_VERSION = /^\d+\.\d+\.\d+(?:[+.-][0-9A-Za-z.-]+)?$/u;
const MAX_JSON_BYTES = 1024 * 1024;
const MAX_IDENTITY_FILE_BYTES = 4 * 1024 * 1024;
const MAX_HARNESS_FILE_BYTES = 128 * 1024 * 1024;
const MAX_HARNESS_BYTES = 512 * 1024 * 1024;
const MAX_HARNESS_ENTRIES = 10_000;
const ANALYZER_BOUNDARY_VERSION = 2;

const relativePathSchema = z.string().min(1).max(4_096).refine((value) => {
  if (isAbsolute(value) || /\p{Cc}/u.test(value)) return false;
  const normalized = value.replaceAll('\\', '/');
  return normalized !== '.' && !normalized.startsWith('/') &&
    !normalized.split('/').some((part) => part === '' || part === '.' || part === '..');
}, 'must be a normalized relative path');
const relativePrefixSchema = z.union([z.literal('.'), relativePathSchema]);

const sha256Schema = z.string().regex(SHA256);
const identityFileSchema = z.object({
  path: relativePathSchema,
  bytes: z.number().int().nonnegative().max(MAX_IDENTITY_FILE_BYTES),
  sha256: sha256Schema,
}).strict();

const sourceIdentitySchema = z.object({
  schemaVersion: z.literal(1),
  auditedSnapshot: z.object({
    commit: z.string().regex(GIT_OBJECT_ID),
    gitMetadataSha256: sha256Schema,
    files: z.array(identityFileSchema).min(1).max(MAX_HARNESS_ENTRIES),
    directories: z.array(relativePathSchema).max(MAX_HARNESS_ENTRIES).optional(),
  }).passthrough(),
  dependencyClosure: z.object({
    files: z.array(identityFileSchema.extend({ package: z.string().min(1).max(512) }))
      .max(MAX_HARNESS_ENTRIES),
  }).passthrough(),
  targetBuildProfile: z.object({
    path: relativePathSchema.optional(),
    foundryTomlSha256: sha256Schema,
    files: z.array(identityFileSchema).max(64).optional(),
  }).passthrough(),
  localToolchain: z.object({
    forge: z.object({ sha256: sha256Schema }).passthrough(),
    exactSolc: z.object({ sha256: sha256Schema }).passthrough(),
  }).passthrough(),
}).passthrough();

const executionManifestSchema = z.object({
  schemaVersion: z.literal(1),
  targetRoot: z.string().min(1).max(4_096),
  harnessRoot: z.string().min(1).max(4_096),
  sourceIdentityPath: z.string().min(1).max(4_096),
  targetBuildProfilePath: relativePathSchema.optional(),
  dependencyRoots: z.record(z.string().min(1).max(512), z.string().min(1).max(4_096)),
  /** Denied namespaces, not content pins: exact dependency-root .git entries may
   * be absent, regular files, or directories, but never symlink/hardlink aliases. */
  dependencyGitMetadataExclusions: z.array(z.string().min(1).max(512)).max(MAX_HARNESS_ENTRIES).optional(),
  expectedHarnessSha256: sha256Schema,
  foundry: z.object({
    forgePath: z.string().min(1).max(4_096),
    forgeSha256: sha256Schema,
    compilerPath: z.string().min(1).max(4_096),
    compilerSha256: sha256Schema,
  }).strict(),
  analyzer: z.object({
    compilerVersion: z.string().regex(COMPILER_VERSION),
    projectRoot: z.string().min(1).max(4_096),
    scopePathMappings: z.array(z.object({
      targetPrefix: relativePrefixSchema,
      projectPrefix: relativePrefixSchema,
    }).strict()).min(1).max(32),
    pythonPath: z.string().min(1).max(4_096),
    pythonSha256: sha256Schema,
    pythonLauncherPath: z.string().min(1).max(4_096),
    pythonLauncherSha256: sha256Schema,
    sitePackagesPath: z.string().min(1).max(4_096),
    slitherPath: z.string().min(1).max(4_096),
    slitherSha256: sha256Schema,
    solcPath: z.string().min(1).max(4_096),
    solcSha256: sha256Schema,
    solcSelectPath: z.string().min(1).max(4_096),
    solcSelectSha256: sha256Schema,
    runtimeRoots: z.array(z.string().min(1).max(4_096)).min(1).max(8),
    runtimeSha256: sha256Schema,
    scriptPaths: z.array(z.string().min(1).max(4_096)).min(2).max(8),
    scriptSha256: z.record(z.string().min(1).max(4_096), sha256Schema),
  }).strict().optional(),
}).strict();

type SourceIdentity = z.infer<typeof sourceIdentitySchema>;
export interface PreparedTargetExecution {
  backend: TargetSandboxBackend;
  harness: SandboxExecutionHarness;
  analyzer?: {
    compilerVersion: string;
    projectRoot: string;
    scopePathMappings: ReadonlyArray<{ targetPrefix: string; projectPrefix: string }>;
    pythonPath: string;
    pythonLauncherPath: string;
    sitePackagesPath: string;
    slitherPath: string;
    solcPath: string;
    solcSelectPath: string;
    scriptPaths: string[];
    runtimeRoots: string[];
    runtimeSha256: string;
    scriptPins: Readonly<Record<string, string>>;
    scriptPathsByName: Readonly<Record<string, string>>;
    identitySha256: string;
  };
  createAnalyzerInvoker?(context: TargetExecutionContext): SandboxedProcessInvoker;
  dispose(): Promise<void>;
}

export interface PrepareTargetExecutionOptions {
  createBackend?: (options: MacTargetSandboxOptions) => Promise<TargetSandboxBackend | undefined>;
  forbiddenTargetRoots?: readonly string[];
}

function containedBy(path: string, root: string): boolean {
  const child = resolve(path);
  const parent = resolve(root);
  return child === parent || child.startsWith(parent + sep);
}

function mapScopePath(
  value: string,
  mappings: ReadonlyArray<{ targetPrefix: string; projectPrefix: string }>,
): string | undefined {
  const normalized = value.replaceAll('\\', '/');
  const match = [...mappings]
    .sort((left, right) => right.targetPrefix.length - left.targetPrefix.length)
    .find(({ targetPrefix }) => targetPrefix === '.' || normalized === targetPrefix || normalized.startsWith(`${targetPrefix}/`));
  if (!match) return undefined;
  const suffix = match.targetPrefix === '.' ? normalized : normalized.slice(match.targetPrefix.length).replace(/^\//u, '');
  return match.projectPrefix === '.' ? suffix : [match.projectPrefix, suffix].filter(Boolean).join('/');
}

function sha256(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex');
}

async function readBoundedJson(path: string): Promise<unknown> {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_JSON_BYTES) {
    throw new Error('target execution manifest input must be a bounded regular JSON file');
  }
  return JSON.parse(await readFile(path, 'utf8')) as unknown;
}

async function hashRegularFile(path: string): Promise<string> {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_HARNESS_FILE_BYTES) {
    throw new Error('target execution toolchain entry must be a bounded regular file');
  }
  return sha256(await readFile(path));
}

function resolveManifestPath(manifestDir: string, value: string): string {
  return resolve(manifestDir, value);
}

function targetIdentityPayload(value: {
  commit: string;
  gitMetadataSha256: string;
  buildProfilePath: string;
  foundryTomlSha256: string;
  buildProfileFiles: Array<{ path: string; bytes: number; sha256: string }>;
  sources: Array<{ path: string; bytes: number; sha256: string }>;
  dependencies: Array<{ package: string; path: string; bytes: number; sha256: string }>;
  directories?: readonly string[];
  deniedMetadataPaths?: readonly string[];
}): string {
  return sha256(JSON.stringify({
    commit: value.commit,
    gitMetadataSha256: value.gitMetadataSha256,
    buildProfilePath: value.buildProfilePath,
    foundryTomlSha256: value.foundryTomlSha256,
    buildProfileFiles: [...value.buildProfileFiles]
      .sort((a, b) => a.path.localeCompare(b.path))
      .map(({ path, bytes, sha256 }) => ({ path, bytes, sha256 })),
    sources: [...value.sources]
      .sort((a, b) => a.path.localeCompare(b.path))
      .map(({ path, bytes, sha256 }) => ({ path, bytes, sha256 })),
    dependencies: [...value.dependencies]
      .sort((a, b) => `${a.package}/${a.path}`.localeCompare(`${b.package}/${b.path}`))
      .map(({ package: packageName, path, bytes, sha256 }) => ({ package: packageName, path, bytes, sha256 })),
    ...((value.directories?.length ?? 0) > 0 ? { directories: [...value.directories!].sort() } : {}),
    ...((value.deniedMetadataPaths?.length ?? 0) > 0 ? { deniedMetadataPaths: [...value.deniedMetadataPaths!].sort() } : {}),
  }));
}

export async function hashExecutionHarnessTree(harnessRoot: string, targetRoot: string): Promise<string> {
  const canonicalHarness = await realpath(harnessRoot);
  const canonicalTarget = await realpath(targetRoot);
  const hash = createHash('sha256');
  let entriesSeen = 0;
  let bytesSeen = 0;

  const visit = async (directory: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      entriesSeen += 1;
      if (entriesSeen > MAX_HARNESS_ENTRIES) throw new Error('execution harness exceeds the entry limit');
      const path = join(directory, entry.name);
      const display = relative(canonicalHarness, path).split(sep).join('/');
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const resolvedLink = await realpath(path).catch(() => '');
        if (!resolvedLink || (!containedBy(resolvedLink, canonicalHarness) && !containedBy(resolvedLink, canonicalTarget))) {
          throw new Error(`execution harness symlink escapes its declared roots: ${display}`);
        }
        hash.update('link\0').update(display).update('\0').update(await readlink(path)).update('\n');
      } else if (info.isDirectory()) {
        hash.update('dir\0').update(display).update('\n');
        await visit(path);
      } else if (info.isFile()) {
        if (info.nlink !== 1) throw new Error(`execution harness contains a hardlink alias: ${display}`);
        if (info.size > MAX_HARNESS_FILE_BYTES) throw new Error(`execution harness file exceeds the byte limit: ${display}`);
        bytesSeen += info.size;
        if (bytesSeen > MAX_HARNESS_BYTES) throw new Error('execution harness exceeds the aggregate byte limit');
        hash.update('file\0').update(display).update('\0').update(await readFile(path)).update('\n');
      } else {
        throw new Error(`execution harness contains an unsupported entry: ${display}`);
      }
    }
  };

  await visit(canonicalHarness);
  return hash.digest('hex');
}

/** Derive Solidity declaration names without treating comments or strings as code. */
function solidityDeclarationNames(source: string): string[] {
  let code = '';
  let state: 'code' | 'line-comment' | 'block-comment' | 'single-string' | 'double-string' = 'code';
  let escaped = false;

  for (let index = 0; index < source.length; index++) {
    const char = source[index]!;
    const next = source[index + 1];
    if (state === 'line-comment') {
      if (char === '\n') {
        code += '\n';
        state = 'code';
      } else code += ' ';
      continue;
    }
    if (state === 'block-comment') {
      if (char === '*' && next === '/') {
        code += '  ';
        index++;
        state = 'code';
      } else code += char === '\n' ? '\n' : ' ';
      continue;
    }
    if (state === 'single-string' || state === 'double-string') {
      code += char === '\n' ? '\n' : ' ';
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if ((state === 'single-string' && char === "'") || (state === 'double-string' && char === '"')) {
        state = 'code';
      }
      continue;
    }
    if (char === '/' && next === '/') {
      code += '  ';
      index++;
      state = 'line-comment';
    } else if (char === '/' && next === '*') {
      code += '  ';
      index++;
      state = 'block-comment';
    } else {
      code += char;
      if (char === "'") state = 'single-string';
      else if (char === '"') state = 'double-string';
    }
  }

  const declaration = /(?:abstract\s+)?(?:contract|library|interface)\s+([A-Za-z_]\w*)/gu;
  return [...code.matchAll(declaration)].map((match) => match[1]!);
}

async function inventoryExecutionHarness(harnessRoot: string, targetRoot: string): Promise<{
  files: string[];
  foundryTestContracts: string[];
}> {
  const canonicalHarness = await realpath(harnessRoot);
  const canonicalTarget = await realpath(targetRoot);
  const files: string[] = [];
  const contracts = new Set<string>();
  let entriesSeen = 0;

  const visit = async (directory: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries.sort((left, right) => left.name.localeCompare(right.name))) {
      entriesSeen += 1;
      if (entriesSeen > MAX_HARNESS_ENTRIES) throw new Error('execution harness exceeds the entry limit');
      const path = join(directory, entry.name);
      const display = relative(canonicalHarness, path).split(sep).join('/');
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const resolvedLink = await realpath(path).catch(() => '');
        if (!resolvedLink || (!containedBy(resolvedLink, canonicalHarness) && !containedBy(resolvedLink, canonicalTarget))) {
          throw new Error(`execution harness symlink escapes its declared roots: ${display}`);
        }
        const resolvedInfo = await stat(resolvedLink);
        if (!resolvedInfo.isFile() || !display.endsWith('.sol')) continue;
        if (resolvedInfo.size > MAX_HARNESS_FILE_BYTES) {
          throw new Error(`execution harness source link exceeds the byte limit: ${display}`);
        }
        const source = await readFile(resolvedLink, 'utf8');
        for (const name of solidityDeclarationNames(source)) contracts.add(name);
        continue;
      }
      if (info.isDirectory()) {
        await visit(path);
        continue;
      }
      if (!info.isFile()) continue;
      files.push(display);
      if (!display.endsWith('.sol')) continue;
      const source = await readFile(path, 'utf8');
      for (const name of solidityDeclarationNames(source)) contracts.add(name);
    }
  };

  await visit(canonicalHarness);
  return { files, foundryTestContracts: [...contracts].sort() };
}

/** Hash a pinned tool/runtime tree without admitting its contents as target data. */
export async function hashPinnedRuntimeTree(runtimeRoot: string): Promise<string> {
  return hashPinnedRuntimeTrees([runtimeRoot]);
}

export async function hashPinnedRuntimeTrees(runtimeRoots: readonly string[]): Promise<string> {
  const canonicalRoots = await Promise.all(runtimeRoots.map((root) => realpath(root)));
  const canonicalRoot = canonicalRoots[0]!;
  const hash = createHash('sha256');
  let entriesSeen = 0;
  const visit = async (directory: string): Promise<void> => {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      entriesSeen += 1;
      if (entriesSeen > MAX_HARNESS_ENTRIES * 4) throw new Error('analyzer runtime exceeds the entry limit');
      const path = join(directory, entry.name);
      const display = relative(canonicalRoot, path).split(sep).join('/');
      const info = await lstat(path);
      if (info.isSymbolicLink()) {
        const resolvedLink = await realpath(path).catch(() => '');
        if (!resolvedLink || !canonicalRoots.some((root) => containedBy(resolvedLink, root))) throw new Error('analyzer runtime symlink escapes its roots');
        hash.update('link\0').update(display).update('\0').update(await readlink(path)).update('\n');
      } else if (info.isDirectory()) {
        hash.update('dir\0').update(display).update('\n');
        await visit(path);
      } else if (info.isFile()) {
        if (info.size > MAX_HARNESS_FILE_BYTES) throw new Error('analyzer runtime file exceeds the byte limit');
        hash.update('file\0').update(display).update('\0').update(await readFile(path)).update('\n');
      } else throw new Error('analyzer runtime contains an unsupported entry');
    }
  };
  for (const root of canonicalRoots.sort()) {
    hash.update('root\0').update(root).update('\n');
    await visit(root);
  }
  return hash.digest('hex');
}

function assertUniquePaths(records: ReadonlyArray<{ path: string }>, label: string): void {
  if (new Set(records.map((record) => record.path)).size !== records.length) {
    throw new Error(`${label} contains duplicate paths`);
  }
}

function assertExactDependencyRoots(identity: SourceIdentity, roots: Record<string, string>): void {
  const packages = [...new Set(identity.dependencyClosure.files.map((file) => file.package))].sort();
  const declared = Object.keys(roots).sort();
  if (JSON.stringify(packages) !== JSON.stringify(declared)) {
    throw new Error('execution manifest dependency roots do not exactly match the sealed dependency packages');
  }
}

export async function prepareTargetExecution(
  auditRepoPath: string,
  executionManifestPath: string,
  auditId: string,
  options: PrepareTargetExecutionOptions = {},
): Promise<PreparedTargetExecution> {
  const manifestPath = resolve(executionManifestPath);
  const manifestInfo = await lstat(manifestPath);
  if (!manifestInfo.isFile() || manifestInfo.isSymbolicLink() || manifestInfo.size > MAX_JSON_BYTES) {
    throw new Error('target execution manifest must be a bounded regular JSON file');
  }
  const manifest = executionManifestSchema.parse(await readBoundedJson(manifestPath));
  const manifestDir = dirname(manifestPath);
  const [auditRoot, targetRoot, harnessRoot] = await Promise.all([
    realpath(auditRepoPath),
    realpath(resolveManifestPath(manifestDir, manifest.targetRoot)),
    realpath(resolveManifestPath(manifestDir, manifest.harnessRoot)),
  ]);
  if (auditRoot !== targetRoot) throw new Error('execution manifest targetRoot does not match the audited repository');
  if (containedBy(targetRoot, harnessRoot) || containedBy(harnessRoot, targetRoot)) {
    throw new Error('execution target and harness roots must be disjoint');
  }
  if (containedBy(manifestPath, targetRoot) || containedBy(manifestPath, harnessRoot)) {
    throw new Error('execution manifest must be outside both the target and harness roots');
  }
  const acquisitionGroupRoot = acquisitionGroupRootFor(targetRoot, vulnerableReposDir());
  const forbiddenRoots = options.forbiddenTargetRoots ?? [
    vulnerableReposDir(),
    ...(acquisitionGroupRoot ? [acquisitionGroupRoot] : []),
  ];
  for (const forbidden of forbiddenRoots) {
    const canonicalForbidden = await realpath(forbidden).catch(() => resolve(forbidden));
    if (targetRoot === canonicalForbidden) throw new Error('an acquisition root cannot be used as an execution target');
  }

  const sourceIdentityCandidate = resolveManifestPath(manifestDir, manifest.sourceIdentityPath);
  const sourceIdentityInfo = await lstat(sourceIdentityCandidate);
  if (!sourceIdentityInfo.isFile() || sourceIdentityInfo.isSymbolicLink()) {
    throw new Error('source identity must be a regular file inside the execution harness');
  }
  const sourceIdentityPath = await realpath(sourceIdentityCandidate);
  if (!containedBy(sourceIdentityPath, harnessRoot)) {
    throw new Error('source identity must be a regular file inside the execution harness');
  }
  const expectedHarnessSha256 = manifest.expectedHarnessSha256;
  const observedHarnessSha256 = await hashExecutionHarnessTree(harnessRoot, targetRoot);
  if (observedHarnessSha256 !== expectedHarnessSha256) {
    throw new Error('execution harness identity does not match its manifest pin');
  }
  const sourceIdentity = sourceIdentitySchema.parse(await readBoundedJson(sourceIdentityPath));
  const targetBuildProfilePath = manifest.targetBuildProfilePath ?? 'foundry.toml';
  if (
    sourceIdentity.targetBuildProfile.path !== undefined &&
    sourceIdentity.targetBuildProfile.path !== targetBuildProfilePath
  ) {
    throw new Error('execution manifest build-profile path disagrees with the sealed source identity');
  }
  assertUniquePaths(sourceIdentity.auditedSnapshot.files, 'sealed source identity');
  assertUniquePaths(sourceIdentity.targetBuildProfile.files ?? [], 'sealed build-profile identity');
  assertUniquePaths(sourceIdentity.dependencyClosure.files.map((file) => ({ path: `${file.package}/${file.path}` })), 'sealed dependency identity');
  assertExactDependencyRoots(sourceIdentity, manifest.dependencyRoots);

  const dependencyRootEntries = await Promise.all(Object.entries(manifest.dependencyRoots).map(async ([packageName, rootPath], index) => {
    const candidate = resolveManifestPath(manifestDir, rootPath);
    if ((await lstat(candidate)).isSymbolicLink()) throw new Error('dependency root is a symlink alias');
    const path = await realpath(candidate);
    if (!containedBy(path, targetRoot)) throw new Error(`dependency root escapes the audited target: ${packageName}`);
    return { packageName, id: `dependency-${index}`, path };
  }));
  const dependencyRootsByPackage = new Map(dependencyRootEntries.map((entry) => [entry.packageName, entry]));
  const metadataPackages = manifest.dependencyGitMetadataExclusions ?? [];
  if (new Set(metadataPackages).size !== metadataPackages.length) {
    throw new Error('duplicate dependency metadata exclusion');
  }
  const deniedMetadataPaths = Object.freeze(metadataPackages.map((packageName) => {
    const dependency = dependencyRootsByPackage.get(packageName);
    if (!dependency || dependency.path === targetRoot) {
      throw new Error('metadata exclusion must name a pinned nested dependency root');
    }
    return relative(targetRoot, join(dependency.path, '.git')).split(sep).join('/');
  }).sort());
  if (new Set(deniedMetadataPaths).size !== deniedMetadataPaths.length) {
    throw new Error('dependency metadata exclusions alias the same namespace');
  }
  const sourceExclusions = [...EXECUTION_SOURCE_EXCLUSIONS, ...deniedMetadataPaths];
  const completeTargetFiles = [...new Set([
    ...sourceIdentity.auditedSnapshot.files.map((file) => file.path),
    targetBuildProfilePath,
    ...(sourceIdentity.targetBuildProfile.files ?? []).map((file) => file.path),
    ...sourceIdentity.dependencyClosure.files.map((file) => {
      const dependency = dependencyRootsByPackage.get(file.package)!;
      return relative(targetRoot, join(dependency.path, file.path)).split(sep).join('/');
    }),
  ])];

  const broker = new TargetInspectionBroker({
    auditId: `${auditId}-execution-preflight`,
    roots: [
      {
        id: 'target', path: targetRoot, role: 'target',
        allowedDirectories: [
          ...new Set([
            ...sourceIdentity.auditedSnapshot.files.map((file) => file.path),
            targetBuildProfilePath,
            ...(sourceIdentity.targetBuildProfile.files ?? []).map((file) => file.path),
          ]),
        ],
      },
      ...dependencyRootEntries.map((entry) => ({
        id: entry.id,
        path: entry.path,
        role: 'target' as const,
        allowedDirectories: sourceIdentity.dependencyClosure.files
          .filter((file) => file.package === entry.packageName)
          .map((file) => file.path),
      })),
    ],
    forbiddenRoots,
    maxReadBytes: MAX_IDENTITY_FILE_BYTES,
    maxEntries: MAX_HARNESS_ENTRIES,
  });

  const expectedTargetSha256 = targetIdentityPayload({
    commit: sourceIdentity.auditedSnapshot.commit,
    gitMetadataSha256: sourceIdentity.auditedSnapshot.gitMetadataSha256,
    buildProfilePath: targetBuildProfilePath,
    foundryTomlSha256: sourceIdentity.targetBuildProfile.foundryTomlSha256,
    buildProfileFiles: sourceIdentity.targetBuildProfile.files ?? [],
    sources: sourceIdentity.auditedSnapshot.files,
    dependencies: sourceIdentity.dependencyClosure.files,
    directories: sourceIdentity.auditedSnapshot.directories,
    deniedMetadataPaths,
  });

  const verifyTargetSha256 = async (): Promise<string> => {
    await assertCompleteSourceInventory(targetRoot, completeTargetFiles, {
      directories: sourceIdentity.auditedSnapshot.directories,
      excludedPaths: sourceExclusions,
      maxEntries: MAX_HARNESS_ENTRIES * 4,
    });
    const git = await broker.inspect({ operation: 'check', rootId: 'target', check: 'git-head' });
    const commit = git.facts?.find((fact) => fact.value.startsWith('commit='))?.value.slice(7) ?? '';
    const sources = await Promise.all(sourceIdentity.auditedSnapshot.files.map(async (expected) => {
      const read = await broker.readSource('target', expected.path, MAX_IDENTITY_FILE_BYTES);
      return {
        path: expected.path,
        bytes: read.status === 'ok' ? read.bytes : -1,
        sha256: read.status === 'ok' ? read.sourceHash : `status:${read.status}`,
      };
    }));
    const dependencies = await Promise.all(sourceIdentity.dependencyClosure.files.map(async (expected) => {
      const root = dependencyRootsByPackage.get(expected.package);
      const read = root
        ? await broker.readSource(root.id, expected.path, MAX_IDENTITY_FILE_BYTES)
        : { status: 'rejected' as const };
      return {
        package: expected.package,
        path: expected.path,
        bytes: read.status === 'ok' ? read.bytes : -1,
        sha256: read.status === 'ok' ? read.sourceHash : `status:${read.status}`,
      };
    }));
    const buildProfileFiles = await Promise.all((sourceIdentity.targetBuildProfile.files ?? []).map(async (expected) => {
      const read = await broker.readSource('target', expected.path, MAX_IDENTITY_FILE_BYTES);
      return {
        path: expected.path,
        bytes: read.status === 'ok' ? read.bytes : -1,
        sha256: read.status === 'ok' ? read.sourceHash : `status:${read.status}`,
      };
    }));
    const config = await broker.readSource('target', targetBuildProfilePath, MAX_IDENTITY_FILE_BYTES);
    return targetIdentityPayload({
      commit,
      gitMetadataSha256: git.sourceHash ?? 'missing',
      buildProfilePath: targetBuildProfilePath,
      foundryTomlSha256: config.status === 'ok' ? config.sourceHash : `status:${config.status}`,
      buildProfileFiles,
      sources,
      dependencies,
      directories: sourceIdentity.auditedSnapshot.directories,
      deniedMetadataPaths,
    });
  };

  if (await verifyTargetSha256() !== expectedTargetSha256) {
    throw new Error('audited target identity does not match the sealed source identity');
  }

  const forgePath = await realpath(resolveManifestPath(manifestDir, manifest.foundry.forgePath));
  const compilerPath = await realpath(resolveManifestPath(manifestDir, manifest.foundry.compilerPath));
  if (containedBy(forgePath, targetRoot) || containedBy(compilerPath, targetRoot)) {
    throw new Error('execution toolchain binaries must not come from the audited target');
  }
  if (!containedBy(compilerPath, harnessRoot)) {
    throw new Error('the pinned compiler must be inside the immutable execution harness');
  }
  if (
    manifest.foundry.forgeSha256 !== sourceIdentity.localToolchain.forge.sha256 ||
    manifest.foundry.compilerSha256 !== sourceIdentity.localToolchain.exactSolc.sha256
  ) {
    throw new Error('execution manifest toolchain pins disagree with the sealed source identity');
  }
  const [observedForgeSha256, observedCompilerSha256] = await Promise.all([
    hashRegularFile(forgePath),
    hashRegularFile(compilerPath),
  ]);
  if (observedForgeSha256 !== manifest.foundry.forgeSha256 || observedCompilerSha256 !== manifest.foundry.compilerSha256) {
    throw new Error('execution toolchain identity does not match its manifest pins');
  }

  let analyzer: PreparedTargetExecution['analyzer'];
  let analyzerExecutables: string[] = [];
  let analyzerRuntimeReads: string[] = [];
  let analyzerScripts: string[] = [];
  if (manifest.analyzer) {
    const analyzerPaths = {
      projectRoot: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.projectRoot)),
      pythonPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.pythonPath)),
      pythonLauncherPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.pythonLauncherPath)),
      sitePackagesPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.sitePackagesPath)),
      slitherPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.slitherPath)),
      solcPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.solcPath)),
      solcSelectPath: await realpath(resolveManifestPath(manifestDir, manifest.analyzer.solcSelectPath)),
      runtimeRoots: await Promise.all(manifest.analyzer.runtimeRoots.map((root) => realpath(resolveManifestPath(manifestDir, root)))),
    };
    if (!containedBy(analyzerPaths.projectRoot, harnessRoot)) {
      throw new Error('analyzer project root must be inside the immutable execution harness');
    }
    for (const source of sourceIdentity.auditedSnapshot.files) {
      const mapped = mapScopePath(source.path, manifest.analyzer.scopePathMappings);
      if (!mapped) throw new Error(`analyzer scope mappings do not cover sealed source: ${source.path}`);
      const [targetSource, projectSource] = await Promise.all([
        realpath(join(targetRoot, source.path)),
        realpath(join(analyzerPaths.projectRoot, mapped)).catch(() => ''),
      ]);
      if (!projectSource || projectSource !== targetSource) {
        throw new Error(`analyzer project source does not bind to the sealed target source: ${source.path}`);
      }
    }
    const observedAnalyzerHashes = await Promise.all([
      hashRegularFile(analyzerPaths.pythonPath),
      hashRegularFile(analyzerPaths.pythonLauncherPath),
      hashRegularFile(analyzerPaths.slitherPath),
      hashRegularFile(analyzerPaths.solcPath),
      hashRegularFile(analyzerPaths.solcSelectPath),
      hashPinnedRuntimeTrees(analyzerPaths.runtimeRoots),
    ]);
    const expectedAnalyzerHashes = [
      manifest.analyzer.pythonSha256,
      manifest.analyzer.pythonLauncherSha256,
      manifest.analyzer.slitherSha256,
      manifest.analyzer.solcSha256,
      manifest.analyzer.solcSelectSha256,
      manifest.analyzer.runtimeSha256,
    ];
    if (observedAnalyzerHashes.some((value, index) => value !== expectedAnalyzerHashes[index])) {
      throw new Error('analyzer runtime or toolchain identity does not match its manifest pins');
    }
    if (!analyzerPaths.runtimeRoots.some((root) => containedBy(analyzerPaths.sitePackagesPath, root))) {
      throw new Error('analyzer site-packages path escapes the pinned runtime roots');
    }
    const analyzerScriptPins: Record<string, string> = {};
    analyzerScripts = await Promise.all(manifest.analyzer.scriptPaths.map(async (script) => {
      const resolvedScript = await realpath(resolveManifestPath(manifestDir, script));
      const expected = manifest.analyzer!.scriptSha256[script];
      if (!expected || await hashRegularFile(resolvedScript) !== expected) throw new Error('analyzer script identity does not match its manifest pin');
      analyzerScriptPins[resolvedScript] = expected;
      return resolvedScript;
    }));
    const scriptPathsByName = Object.fromEntries(analyzerScripts.map((path) => [basename(path), path]));
    for (const required of ['slither-slot-graph.py', 'slither-api-probe.py', 'slither-semantic.py', 'slither-callgraph.py']) {
      if (!scriptPathsByName[required]) throw new Error(`analyzer manifest is missing required pinned script: ${required}`);
    }
    // solc-select is identity-pinned for audit provenance but deliberately
    // excluded from PATH/exec admission; the sealed analyzer uses SOLC_PATH
    // to invoke the manifest-pinned compiler and never writes solc-select state.
    // PATH is reconstructed from this ordered list by the sandbox backend.
    // Put the manifest-pinned compiler and Forge first so nested analyzer
    // subprocesses cannot resolve the Slither venv's solc-select shim.
    analyzerExecutables = [analyzerPaths.solcPath, forgePath, analyzerPaths.pythonPath, analyzerPaths.pythonLauncherPath, analyzerPaths.slitherPath];
    analyzerRuntimeReads = [...analyzerPaths.runtimeRoots, ...analyzerScripts];
    analyzer = {
      compilerVersion: manifest.analyzer.compilerVersion,
      projectRoot: analyzerPaths.projectRoot,
      scopePathMappings: manifest.analyzer.scopePathMappings,
      pythonPath: analyzerPaths.pythonPath,
      pythonLauncherPath: analyzerPaths.pythonLauncherPath,
      sitePackagesPath: analyzerPaths.sitePackagesPath,
      slitherPath: analyzerPaths.slitherPath,
      solcPath: analyzerPaths.solcPath,
      solcSelectPath: analyzerPaths.solcSelectPath,
      scriptPaths: analyzerScripts,
      runtimeRoots: analyzerPaths.runtimeRoots,
      runtimeSha256: manifest.analyzer.runtimeSha256,
      scriptPins: analyzerScriptPins,
      scriptPathsByName,
      identitySha256: sha256(JSON.stringify({
        boundaryVersion: ANALYZER_BOUNDARY_VERSION,
        compilerVersion: manifest.analyzer.compilerVersion,
        scopePathMappings: manifest.analyzer.scopePathMappings,
        runtimeSha256: manifest.analyzer.runtimeSha256,
        pythonSha256: manifest.analyzer.pythonSha256,
        pythonLauncherSha256: manifest.analyzer.pythonLauncherSha256,
        slitherSha256: manifest.analyzer.slitherSha256,
        solcSha256: manifest.analyzer.solcSha256,
        scripts: Object.entries(analyzerScriptPins).sort(([left], [right]) => left.localeCompare(right)),
      })),
    };
  }

  const createBackend = options.createBackend ?? createMacTargetSandboxBackend;
  const backend = await createBackend({
    allowedExecutables: {
      foundry: [forgePath, compilerPath],
      ...(analyzerExecutables.length > 0 ? { slither: analyzerExecutables } : {}),
    },
    allowedSlitherScripts: analyzerScripts,
    runtimeReadRoots: analyzerRuntimeReads,
  });
  if (!backend) throw new Error('native macOS target sandbox is unavailable; refusing target execution');

  const disposableRoots = new Set<string>();
  const harnessInventory = await inventoryExecutionHarness(harnessRoot, targetRoot);
  const harness: SandboxExecutionHarness = {
    targetRoot,
    targetIdentity: Object.freeze({ expectedSha256: expectedTargetSha256, verifySha256: verifyTargetSha256, deniedMetadataPaths }),
    harnessRoot,
    harnessIdentity: {
      expectedSha256: expectedHarnessSha256,
      verifySha256: () => hashExecutionHarnessTree(harnessRoot, targetRoot),
    },
    foundry: {
      forgePath,
      forgeSha256: manifest.foundry.forgeSha256,
      compilerPath,
      compilerSha256: manifest.foundry.compilerSha256,
    },
    harnessFiles: harnessInventory.files,
    foundryTestContracts: harnessInventory.foundryTestContracts,
    async createRunRoots() {
      const root = await mkdtemp(join(tmpdir(), 'argus-bound-exec-'));
      disposableRoots.add(root);
      const buildRoot = join(root, 'build');
      const scratchRoot = join(root, 'scratch');
      const evidenceRoot = join(root, 'evidence');
      await Promise.all([buildRoot, scratchRoot, evidenceRoot].map(async (path) => {
        await mkdir(path, { mode: 0o700 });
        await chmod(path, 0o700);
      }));
      const [canonicalBuild, canonicalScratch, canonicalEvidence] = await Promise.all([
        realpath(buildRoot), realpath(scratchRoot), realpath(evidenceRoot),
      ]);
      return { buildRoot: canonicalBuild, scratchRoot: canonicalScratch, evidenceRoot: canonicalEvidence };
    },
  };

  return {
    backend,
    harness,
    ...(analyzer ? { analyzer } : {}),
    ...(analyzer ? {
      createAnalyzerInvoker(context: TargetExecutionContext): SandboxedProcessInvoker {
        return async (request) => {
          const roots = await harness.createRunRoots();
          const runtimeBefore = await hashPinnedRuntimeTrees(analyzer!.runtimeRoots);
          const scriptsBefore = await Promise.all(Object.entries(analyzer!.scriptPins).map(async ([path, expected]) => ({
            path, expected, observed: await hashRegularFile(path),
          })));
          const canonicalAnalyzerArgs = await Promise.all(request.args.map(async (arg) =>
            arg.startsWith('/') ? realpath(resolve(arg)).catch(() => resolve(arg)) : null
          ));
          const analyzerTargetPrefixes = request.args.flatMap((arg, index) => {
            if (!arg.startsWith('/')) return [];
            const absolute = canonicalAnalyzerArgs[index] ?? resolve(arg);
            if (!containedBy(absolute, harness.targetRoot)) return [];
            const targetRelative = relative(harness.targetRoot, absolute).replaceAll('\\', '/');
            if (!targetRelative || analyzer!.scopePathMappings.some(({ targetPrefix }) =>
              targetPrefix === targetRelative || targetPrefix.startsWith(`${targetRelative}/`)
            )) return [targetRelative];
            return [];
          });
          const args = request.args.map((arg, index) => {
            if (!arg.startsWith('/')) return arg;
            const absolute = canonicalAnalyzerArgs[index] ?? resolve(arg);
            if (!containedBy(absolute, harness.targetRoot)) return arg;
            const targetRelative = relative(harness.targetRoot, absolute).replaceAll('\\', '/');
            const mapped = mapScopePath(targetRelative, analyzer!.scopePathMappings);
            if (mapped) return join(analyzer!.projectRoot, mapped);
            if (!targetRelative || analyzerTargetPrefixes.includes(targetRelative)) {
              return analyzer!.projectRoot;
            }
            return join(analyzer!.projectRoot, targetRelative);
          });
          // Crytic Compile imports solc-select even when Slither receives an
          // exact `solc` path. Seed the pinned compiler under the fresh
          // scratch HOME so its installed-version check cannot download or
          // select an ambient compiler.
          const seedFiles: Array<{ source: string; relativeDestination: string }> = [{
            source: analyzer!.solcPath,
            relativeDestination: `.solc-select/artifacts/solc-${analyzer!.compilerVersion}/solc-${analyzer!.compilerVersion}`,
          }];
          const scopeIndex = args.indexOf('--scope-file');
          if (scopeIndex >= 0 && args[scopeIndex + 1]) {
            const original = args[scopeIndex + 1]!;
            const scopeInfo = await lstat(original);
            if (!scopeInfo.isFile() || scopeInfo.isSymbolicLink() || scopeInfo.size > MAX_JSON_BYTES) {
              throw new Error('analyzer scope sidecar must be a bounded regular JSON file');
            }
            const parsedScope = JSON.parse(await readFile(original, 'utf8')) as unknown;
            if (!Array.isArray(parsedScope) || !parsedScope.every((entry): entry is string => typeof entry === 'string')) {
              throw new Error('analyzer scope sidecar must contain a string array');
            }
            const mappedScope = parsedScope.map((entry) => {
              const candidates = [
                entry,
                ...analyzerTargetPrefixes
                  .filter(Boolean)
                  .map((prefix) => `${prefix}/${entry}`),
              ];
              return candidates
                .map((candidate) => mapScopePath(candidate, analyzer!.scopePathMappings))
                .find((candidate): candidate is string => candidate !== undefined);
            });
            if (mappedScope.some((entry) => entry === undefined)) {
              throw new Error('analyzer scope sidecar contains a path outside the manifest mapping');
            }
            const mappedScopePath = join(context.tempDir, `mapped-scope-${randomUUID()}.json`);
            await writeFile(mappedScopePath, JSON.stringify(mappedScope), { mode: 0o600, flag: 'wx' });
            seedFiles.push({ source: mappedScopePath, relativeDestination: 'scope-files.json' });
            args[scopeIndex + 1] = join(roots.scratchRoot, 'scope-files.json');
          }
          const useScratchCwd = request.command === analyzer!.slitherPath || request.command === 'slither' ||
            (args[0] === '-m' && args[1] === 'slither');
          const result = await context.run({
            runner: 'slither',
            command: request.command === 'solc' ? analyzer!.solcPath : request.command,
            args,
            targetRoot: harness.targetRoot,
            harnessRoot: harness.harnessRoot,
            buildRoot: roots.buildRoot,
            scratchRoot: roots.scratchRoot,
            evidenceRoot: roots.evidenceRoot,
            cwd: useScratchCwd ? roots.scratchRoot : harness.harnessRoot,
            env: {
              ...context.envFor('slither'),
              PYTHONPATH: analyzer!.sitePackagesPath,
              SOLC_PATH: analyzer!.solcPath,
              SOLC_VERSION: analyzer!.compilerVersion,
              FOUNDRY_SOLC: analyzer!.solcPath,
              FOUNDRY_OUT: join(roots.buildRoot, 'out'),
              FOUNDRY_CACHE_PATH: join(roots.buildRoot, 'cache'),
              FOUNDRY_BUILD_INFO_PATH: join(roots.buildRoot, 'out', 'build-info'),
              FOUNDRY_OFFLINE: 'true',
              FOUNDRY_AUTO_DETECT_SOLC: 'false',
              PATH: [dirname(analyzer!.solcPath), dirname(harness.foundry.forgePath), dirname(analyzer!.pythonPath), dirname(analyzer!.slitherPath)].join(':')
            },
            timeoutMs: request.timeoutMs,
            signal: request.signal,
            targetIdentity: harness.targetIdentity,
            harnessIdentity: harness.harnessIdentity,
            seedFiles,
            seedSourceRoots: [context.tempDir],
          });
          const runtimeAfter = await hashPinnedRuntimeTrees(analyzer!.runtimeRoots);
          const scriptsAfter = await Promise.all(Object.entries(analyzer!.scriptPins).map(async ([path, expected]) => ({
            path, expected, observed: await hashRegularFile(path),
          })));
          const scriptsChanged = [...scriptsBefore, ...scriptsAfter]
            .some(({ expected, observed }) => observed !== expected);
          if (runtimeBefore !== runtimeAfter || runtimeAfter !== analyzer!.runtimeSha256 || scriptsChanged) {
            return { ...result, status: 'failed', error: 'analyzer runtime identity changed during execution', sandboxOutputRoot: roots.scratchRoot };
          }
          return { ...result, sandboxOutputRoot: roots.scratchRoot };
        };
      },
    } : {}),
    async dispose() {
      await Promise.all([...disposableRoots].map((root) => rm(root, { recursive: true, force: true })));
      disposableRoots.clear();
    },
  };
}
