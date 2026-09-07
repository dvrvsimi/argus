/** Build-capable, fail-closed sandbox boundary for target-derived commands. */

import { createHash, randomUUID } from 'node:crypto';
import { chmod, copyFile, lstat, open, readFile, readdir, realpath, rm, stat, writeFile, mkdir } from 'node:fs/promises';
import { basename, delimiter, dirname, join, resolve, sep } from 'node:path';

import { sanitizedTargetEnvFor } from '../utils/child-env.js';
import {
  resolveExecutable,
  runTargetProcess,
  type TargetProcessResult,
} from '../utils/subprocess.js';
import type { TargetRunner } from '../utils/execution-context.js';
import { isNormalizedSourceInventoryPath } from './source-inventory.js';

const SYSTEM_RUNTIME_READ_ROOTS = ['/System/Library', '/usr/lib'] as const;
const SYSTEM_SANDBOX_PROFILE_DEPENDENCIES = ['/System/Library/Sandbox/Profiles/dyld-support.sb'] as const;
const DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
const SAFE_TOKEN = /^[^\0\r\n]{0,4096}$/u;

export type SandboxRunner = TargetRunner | 'synthetic';

export interface TargetIdentityBinding {
  expectedSha256: string;
  verifySha256(): Promise<string>;
  /** Exact relative metadata namespaces excluded by this identity and denied to subprocesses. */
  deniedMetadataPaths?: readonly string[];
}

export interface TargetSandboxRequest {
  runner: SandboxRunner;
  command: string;
  args: readonly string[];
  targetRoot: string;
  /** Read-only staged project sources. Never the immutable target root. */
  harnessRoot: string;
  /** Writable generated output/tool-home root. */
  buildRoot: string;
  /** Writable subprocess scratch. Contains no broker evidence. */
  scratchRoot: string;
  /** Broker-only evidence directory; excluded from sandbox write permissions. */
  evidenceRoot: string;
  cwd: string;
  env?: NodeJS.ProcessEnv;
  timeoutMs?: number;
  targetIdentity: TargetIdentityBinding;
  harnessIdentity: TargetIdentityBinding;
  signal?: AbortSignal;
  /** Argus-authored immutable files staged into the fresh scratch root after
   * freshness checks, for tools such as crytic-compile's offline compiler registry. */
  seedFiles?: readonly { source: string; relativeDestination: string }[];
  seedSourceRoots?: readonly string[];
}

export interface TargetSandboxEvidence {
  path: string;
  media: 'stdout' | 'stderr';
  sha256: string;
  bytes: number;
}

export interface TargetSandboxResult extends TargetProcessResult {
  sandboxed: true;
  evidence: TargetSandboxEvidence[];
  targetHashBefore: string;
  targetHashAfter: string;
  harnessHashBefore: string;
  harnessHashAfter: string;
  executableSha256: string;
  profileSha256: string;
  invocationSha256: string;
  environmentSha256: string;
  rootManifest: ReadonlyArray<{ role: 'target' | 'harness' | 'build' | 'scratch' | 'evidence'; path: string; dev: number; ino: number }>;
  toolchainManifest: ReadonlyArray<{ path: string; sha256: string; dev: number; ino: number }>;
  profileDependencyManifest: ReadonlyArray<{ path: string; sha256: string; dev: number; ino: number }>;
  diagnostic: 'complete' | 'identity-preflight' | 'root-resolution' | 'executable-policy' |
    'argument-policy' | 'root-policy' | 'writable-root-policy' | 'sandbox-process' | 'sandbox-process-failed' |
    'target-drift' | 'harness-drift' | 'root-drift' | 'toolchain-drift' | 'output-limit' | 'internal-boundary-error';
}

export interface TargetSandboxBackend {
  readonly platform: 'darwin-sandbox-exec';
  run(request: TargetSandboxRequest): Promise<TargetSandboxResult>;
}

export interface MacTargetSandboxOptions {
  sandboxExecPath?: string;
  allowedExecutables: Partial<Record<SandboxRunner, readonly string[]>>;
  /** Exact Argus-owned Python scripts admitted to the slither runner. */
  allowedSlitherScripts?: readonly string[];
  /** Read-only runtime/resource roots required by explicitly allowlisted tools. */
  runtimeReadRoots?: readonly string[];
  maxOutputBytes?: number;
  allowSynthetic?: boolean;
  /** Tests with an injected executor may bypass the native availability probe. */
  skipAvailabilityProbe?: boolean;
}

function containedBy(path: string, root: string): boolean {
  const child = resolve(path);
  const parent = resolve(root);
  return child === parent || child.startsWith(parent + sep);
}

function literal(path: string): string {
  if (/\p{Cc}/u.test(path)) throw new Error('sandbox paths contain control characters');
  return path.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

export function targetSandboxInvocationAllowed(
  runner: SandboxRunner,
  executable: string,
  args: readonly string[],
  allowSynthetic: boolean,
  allowedSlitherScripts: ReadonlySet<string> = new Set(),
): boolean {
  if (args.some((arg) => !SAFE_TOKEN.test(arg))) return false;
  const command = basename(executable);
  if (runner === 'synthetic') return allowSynthetic;
  const first = args[0] ?? '';
  switch (runner) {
    case 'foundry': {
      if (command !== 'forge' || !['build', 'test', 'inspect', '--version'].includes(first)) return false;
      const forbidden = new Set([
        '--ffi', '--rpc-url', '--fork-url', '--fork-block-number', '--fork-retry-backoff',
        '--etherscan-api-key', '--config-path', '--contracts', '--lib-paths', '--remappings',
        '--libraries', '--broadcast', '--resume', '--verify', '--unlocked', '--private-key',
        '--mnemonic', '--keystore', '--sender',
      ]);
      if (args.some((arg) => forbidden.has(arg.split('=', 1)[0] ?? arg))) return false;
      return first === '--version' || first === 'inspect' || args.includes('--offline');
    }
    case 'cargo': return command === 'cargo' && ['build', 'test', 'check', 'metadata', '--version'].includes(first);
    case 'npm':
      return (command === 'npm' && (first === 'test' || first === 'run')) ||
        (command === 'npx' && first === 'hardhat' && ['compile', 'test'].includes(args[1] ?? ''));
    case 'anchor': return command === 'anchor' && ['build', 'test', '--version'].includes(first);
    case 'slither': {
      if (command === 'slither') {
        if (args.length === 1 && args[0] === '--version') return true;
        return args.length === 4 && args[0]?.startsWith('/') === true &&
          args[1] === '--print' && args[2] === 'call-graph' && args[3] === '--disable-color';
      }
      if (command.startsWith('solc')) return args.length === 1 && args[0] === '--version';
      if (command === 'solc-select') return args.length === 1 && args[0] === 'versions';
      if (command === 'python' || command === 'python3' || command === 'python3.14') {
        if (args[0] === '-m' && args[1] === 'slither') {
          if (args.length === 3 && args[2] === '--version') return true;
          return args.length === 6 && args[2]?.startsWith('/') === true &&
            args[3] === '--print' && args[4] === 'call-graph' && args[5] === '--disable-color';
        }
        return args.length > 0 && allowedSlitherScripts.has(resolve(args[0] ?? ''));
      }
      return false;
    }
  }
}

async function canonicalizePathArgument(path: string): Promise<string> {
  let cursor = resolve(path);
  const suffix: string[] = [];
  while (true) {
    try {
      return resolve(await realpath(cursor), ...suffix.reverse());
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      const parent = dirname(cursor);
      if (parent === cursor) throw error;
      suffix.push(basename(cursor));
      cursor = parent;
    }
  }
}

async function normalizePathArguments(args: readonly string[], roots: readonly string[]): Promise<string[] | undefined> {
  const normalized: string[] = [];
  for (const arg of args) {
    const equals = arg.startsWith('-') ? arg.indexOf('=') : -1;
    const prefix = equals >= 0 ? arg.slice(0, equals + 1) : '';
    const value = equals >= 0 ? arg.slice(equals + 1) : arg;
    if (value.split(/[\\/]/u).includes('..')) return undefined;
    if (value.startsWith('/')) {
      const canonical = await canonicalizePathArgument(value);
      if (!roots.some((root) => containedBy(canonical, root))) return undefined;
      normalized.push(prefix + canonical);
    } else {
      normalized.push(arg);
    }
  }
  return normalized;
}

function forbiddenEvidencePath(path: string): boolean {
  const segments = resolve(path).split(sep).map((segment) => segment.toLowerCase());
  return ['reports', 'manual-run', '.argus-runtime', 'memory'].some((segment) => segments.includes(segment));
}

async function hashFile(path: string): Promise<string> {
  const bytes = await readFile(path);
  return createHash('sha256').update(bytes).digest('hex');
}

function hashEnvironment(env: NodeJS.ProcessEnv): string {
  const hash = createHash('sha256');
  for (const key of Object.keys(env).sort()) hash.update(key).update('\0').update(env[key] ?? '').update('\0');
  return hash.digest('hex');
}

/** Create only validated Foundry-owned directories beneath a fresh build root. */
export async function materializeFoundryWritableDirectories(
  env: NodeJS.ProcessEnv,
  buildRoot: string,
): Promise<string[]> {
  const directories = [
    env.FOUNDRY_OUT,
    env.FOUNDRY_CACHE_PATH,
    env.FOUNDRY_BUILD_INFO_PATH,
  ].filter((value): value is string => Boolean(value) && containedBy(value!, buildRoot));
  const unique = [...new Set(directories)].sort((left, right) => left.length - right.length);
  for (const directory of unique) {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    await chmod(directory, 0o700);
  }
  return unique;
}

function hashInvocation(value: unknown): string {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex');
}

function deniedMetadataReadPaths(input: {
  targetRoot: string;
  harnessRoot: string;
  deniedTargetMetadataPaths?: readonly string[];
}): string[] {
  const denied = input.deniedTargetMetadataPaths ?? [];
  if (denied.some((path) =>
    !isNormalizedSourceInventoryPath(path) || (path !== '.git' && !path.endsWith('/.git'))
  )) throw new Error('invalid denied metadata namespace');
  return [...new Set([
    join(input.targetRoot, '.git'), join(input.harnessRoot, '.git'),
    ...denied.map((path) => join(input.targetRoot, path)),
  ])];
}

export function buildMacTargetSandboxProfile(input: {
  executable: string;
  executableFiles: readonly string[];
  allowBuildExecutables?: boolean;
  targetRoot: string;
  harnessRoot: string;
  buildRoot: string;
  scratchRoot: string;
  profilePath: string;
  runtimeReads: readonly { path: string; kind: 'file' | 'directory' }[];
  deniedTargetMetadataPaths?: readonly string[];
}): string {
  const metadataReadsDenied = deniedMetadataReadPaths(input);
  const reads = [
    ...SYSTEM_RUNTIME_READ_ROOTS,
    input.targetRoot,
    input.harnessRoot,
    input.buildRoot,
    input.scratchRoot,
    ...input.runtimeReads.filter((entry) => entry.kind === 'directory').map((entry) => entry.path),
  ];
  const execRules = [
    ...input.executableFiles.map((path) => `(literal "${literal(path)}")`),
    ...(input.allowBuildExecutables ? [`(subpath "${literal(input.buildRoot)}")`] : []),
  ];
  const declaredPaths = [
    input.targetRoot, input.harnessRoot, input.buildRoot, input.scratchRoot,
    input.profilePath, ...input.executableFiles, ...input.runtimeReads.map((entry) => entry.path),
  ];
  return [
    '(version 1)',
    '(deny default)',
    '(import "dyld-support.sb")',
    '(allow process-fork)',
    `(allow process-exec ${execRules.join(' ')})`,
    `(allow file-map-executable ${input.executableFiles.map((path) => `(literal "${literal(path)}")`).join(' ')} ${input.allowBuildExecutables ? `(subpath "${literal(input.buildRoot)}")` : ''} ${SYSTEM_RUNTIME_READ_ROOTS.map((root) => `(subpath "${literal(root)}")`).join(' ')})`,
    '(allow signal process-info-dirtycontrol process-info-pidinfo (target self))',
    '(allow sysctl-read)',
    '(allow mach-lookup (global-name "com.apple.logd") (global-name "com.apple.system.logger"))',
    `(allow file-read* file-test-existence (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (literal "${literal(input.profilePath)}") ${input.executableFiles.map((path) => `(literal "${literal(path)}")`).join(' ')} ${input.runtimeReads.filter((entry) => entry.kind === 'file').map((entry) => `(literal "${literal(entry.path)}")`).join(' ')} ${reads.map((root) => `(subpath "${literal(root)}")`).join(' ')})`,
    `(allow file-read-metadata file-test-existence ${declaredPaths.map((path) => `(path-ancestors "${literal(path)}")`).join(' ')})`,
    // Administrative metadata is excluded from source inventories and must
    // never become executable input through the broad immutable-root grant.
    `(deny file-read* ${metadataReadsDenied.map((path) => `(subpath "${literal(path)}")`).join(' ')})`,
    '(allow file-write-data (literal "/dev/null") (literal "/dev/zero"))',
    `(allow file-write* (subpath "${literal(input.buildRoot)}") (subpath "${literal(input.scratchRoot)}"))`,
    '(deny network*)',
    '',
  ].join('\n');
}

function rejectedResult(
  message: string,
  diagnostic: TargetSandboxResult['diagnostic'],
  before = '',
  harnessBefore = '',
): TargetSandboxResult {
  return {
    sandboxed: true,
    status: 'spawn-error', code: null, signal: null,
    stdout: '', stderr: '', stdoutBytes: 0, stderrBytes: 0,
    stdoutTruncated: false, stderrTruncated: false, durationMs: 0,
    error: message, evidence: [], targetHashBefore: before, targetHashAfter: before,
    harnessHashBefore: harnessBefore, harnessHashAfter: harnessBefore,
    executableSha256: '', profileSha256: '',
    invocationSha256: '', environmentSha256: '', rootManifest: [],
    toolchainManifest: [],
    profileDependencyManifest: [],
    diagnostic,
  };
}

async function writeExclusiveEvidence(
  evidenceRoot: string,
  media: 'stdout' | 'stderr',
  content: string,
): Promise<TargetSandboxEvidence | null> {
  const bytes = Buffer.from(content, 'utf8');
  if (bytes.length === 0) return null;
  const parentBeforePath = await realpath(evidenceRoot);
  const parentBefore = await stat(parentBeforePath);
  const path = join(parentBeforePath, `${randomUUID()}.${media}.bin`);
  const handle = await open(path, 'wx', 0o600);
  try {
    const opened = await handle.stat();
    if (!opened.isFile() || opened.nlink !== 1) throw new Error('unsafe evidence inode');
    await handle.writeFile(bytes);
    await handle.sync();
    const afterWrite = await handle.stat();
    const parentAfterPath = await realpath(evidenceRoot);
    const parentAfter = await stat(parentAfterPath);
    const pathInfo = await lstat(path);
    if (
      parentAfterPath !== parentBeforePath || parentAfter.dev !== parentBefore.dev || parentAfter.ino !== parentBefore.ino ||
      afterWrite.dev !== opened.dev || afterWrite.ino !== opened.ino || afterWrite.nlink !== 1 ||
      !pathInfo.isFile() || pathInfo.isSymbolicLink() || pathInfo.dev !== opened.dev || pathInfo.ino !== opened.ino ||
      await realpath(dirname(path)) !== parentBeforePath
    ) throw new Error('evidence path changed during write');
    return { path, media, sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length };
  } catch (error) {
    await rm(path, { force: true }).catch(() => undefined);
    throw error;
  } finally {
    await handle.close();
  }
}

export async function createMacTargetSandboxBackend(
  options: MacTargetSandboxOptions,
): Promise<TargetSandboxBackend | undefined> {
  if (process.platform !== 'darwin') return undefined;
  const sandboxExecCandidate = options.sandboxExecPath ?? resolveExecutable('sandbox-exec', '/usr/bin:/bin');
  if (!sandboxExecCandidate) return undefined;
  const sandboxExec = await realpath(sandboxExecCandidate).catch(() => '');
  if (!sandboxExec) return undefined;
  if (!options.skipAvailabilityProbe && !await probeMacTargetSandboxAvailability(sandboxExec)) return undefined;
  const maxOutputBytes = Math.min(Math.max(options.maxOutputBytes ?? DEFAULT_MAX_OUTPUT_BYTES, 1), DEFAULT_MAX_OUTPUT_BYTES);
  const canonicalAllowed = new Map<SandboxRunner, string[]>();
  for (const [runner, paths] of Object.entries(options.allowedExecutables) as Array<[SandboxRunner, readonly string[]]>) {
    canonicalAllowed.set(runner, (await Promise.all(paths.map((path) => realpath(path).catch(() => '')))).filter(Boolean));
  }
  const canonicalSlitherScripts = new Set(
    (await Promise.all((options.allowedSlitherScripts ?? []).map((path) => realpath(path).catch(() => '')))).filter(Boolean),
  );
  const runtimeReads = (await Promise.all((options.runtimeReadRoots ?? []).map(async (path) => {
    const canonical = await realpath(path).catch(() => '');
    if (!canonical) return null;
    const info = await stat(canonical).catch(() => null);
    if (!info) return null;
    return { path: canonical, kind: info.isDirectory() ? 'directory' as const : 'file' as const };
  }))).filter((entry): entry is { path: string; kind: 'file' | 'directory' } => entry !== null);
  const profileDependencies = await Promise.all(
    SYSTEM_SANDBOX_PROFILE_DEPENDENCIES.map((path) => realpath(path).catch(() => '')),
  );
  if (profileDependencies.some((path) => path.length === 0)) return undefined;

  return {
    platform: 'darwin-sandbox-exec',
    async run(request) {
      let before = '';
      let harnessBefore = '';
      try {
        before = await request.targetIdentity.verifySha256();
        if (before !== request.targetIdentity.expectedSha256) return rejectedResult('target identity mismatch before execution', 'identity-preflight', before);
        harnessBefore = await request.harnessIdentity.verifySha256();
        if (harnessBefore !== request.harnessIdentity.expectedSha256) return rejectedResult('harness identity mismatch before execution', 'identity-preflight', before, harnessBefore);
        const [targetRoot, harnessRoot, buildRoot, scratchRoot, evidenceRoot, cwd, executable] = await Promise.all([
          realpath(request.targetRoot), realpath(request.harnessRoot), realpath(request.buildRoot), realpath(request.scratchRoot),
          realpath(request.evidenceRoot), realpath(request.cwd),
          realpath(request.command).catch(() => ''),
        ]);
        if (
          resolve(request.targetRoot) !== targetRoot || resolve(request.harnessRoot) !== harnessRoot ||
          resolve(request.buildRoot) !== buildRoot || resolve(request.scratchRoot) !== scratchRoot ||
          resolve(request.evidenceRoot) !== evidenceRoot
        ) return rejectedResult('sandbox roots must use canonical paths', 'root-policy', before, harnessBefore);
        const runnerExecutables = canonicalAllowed.get(request.runner) ?? [];
        const seedSourceRoots = await Promise.all((request.seedSourceRoots ?? []).map(async (root) => realpath(root)));
        if (!executable || !runnerExecutables.includes(executable)) return rejectedResult('executable is not allowlisted', 'executable-policy', before, harnessBefore);
        if (!targetSandboxInvocationAllowed(request.runner, executable, request.args, options.allowSynthetic === true, canonicalSlitherScripts)) return rejectedResult('invocation is not allowed', 'argument-policy', before, harnessBefore);
        if (!containedBy(cwd, harnessRoot) && !containedBy(cwd, scratchRoot)) {
          return rejectedResult('cwd must be inside the read-only harness or fresh scratch root', 'root-policy', before, harnessBefore);
        }
        const roots = [targetRoot, harnessRoot, buildRoot, scratchRoot, evidenceRoot];
        if (roots.some((root, index) => roots.some((other, otherIndex) => index !== otherIndex && (containedBy(root, other) || containedBy(other, root))))) {
          return rejectedResult('target, harness, build, scratch, and evidence roots must be disjoint', 'root-policy', before, harnessBefore);
        }
        const normalizedArgs = await normalizePathArguments(request.args, [targetRoot, harnessRoot, buildRoot, scratchRoot, ...seedSourceRoots, ...runtimeReads.map((entry) => entry.path), ...runnerExecutables]);
        if (!normalizedArgs) {
          return rejectedResult('invocation contains an undeclared or escaping path argument', 'argument-policy', before, harnessBefore);
        }
        for (const [label, writableRoot] of [['build', buildRoot], ['scratch', scratchRoot], ['evidence', evidenceRoot]] as const) {
          if (forbiddenEvidencePath(writableRoot)) return rejectedResult(`${label} root is a forbidden runtime/report/memory path`, 'writable-root-policy', before, harnessBefore);
          await chmod(writableRoot, 0o700);
          const info = await stat(writableRoot);
          if ((typeof process.getuid === 'function' && info.uid !== process.getuid()) || (info.mode & 0o077) !== 0) {
            return rejectedResult(`${label} root is not private to the current user`, 'writable-root-policy', before, harnessBefore);
          }
          if ((await readdir(writableRoot)).length !== 0) return rejectedResult(`${label} root must be fresh and empty`, 'writable-root-policy', before, harnessBefore);
        }
        const metadataReadsDenied = deniedMetadataReadPaths({
          targetRoot, harnessRoot, deniedTargetMetadataPaths: request.targetIdentity.deniedMetadataPaths,
        });
        for (const seed of request.seedFiles ?? []) {
          const source = await realpath(seed.source);
          if (metadataReadsDenied.some((denied) =>
            containedBy(resolve(seed.source), denied) || containedBy(source, denied)
          )) return rejectedResult('seed source belongs to a denied metadata namespace', 'argument-policy', before, harnessBefore);
          if (!runnerExecutables.includes(source) && !runtimeReads.some((entry) => entry.path === source) &&
            !seedSourceRoots.some((root) => containedBy(source, root)) &&
            !containedBy(source, targetRoot) && !containedBy(source, harnessRoot)) {
            return rejectedResult('seed source is outside the declared sandbox roots', 'argument-policy', before, harnessBefore);
          }
          if (seed.relativeDestination.includes('..') || seed.relativeDestination.startsWith('/')) {
            return rejectedResult('seed destination escapes the scratch root', 'argument-policy', before, harnessBefore);
          }
          const destination = join(scratchRoot, seed.relativeDestination);
          await mkdir(dirname(destination), { recursive: true, mode: 0o700 });
          await copyFile(source, destination);
          await chmod(destination, 0o700);
        }
        const profilePath = join(evidenceRoot, `${randomUUID()}.sb`);
        const toolchainManifest = await Promise.all(runnerExecutables.map(async (path) => {
          const info = await stat(path);
          return { path, sha256: await hashFile(path), dev: info.dev, ino: info.ino };
        }));
        const profileDependencyManifest = await Promise.all(profileDependencies.map(async (path) => {
          const info = await stat(path);
          return { path, sha256: await hashFile(path), dev: info.dev, ino: info.ino };
        }));
        const rootEntries = [
          ['target', targetRoot], ['harness', harnessRoot], ['build', buildRoot],
          ['scratch', scratchRoot], ['evidence', evidenceRoot],
        ] as const;
        const rootManifest = await Promise.all(rootEntries.map(async ([role, path]) => {
          const info = await stat(path);
          return { role, path, dev: info.dev, ino: info.ino };
        }));
        const profile = buildMacTargetSandboxProfile({
          deniedTargetMetadataPaths: request.targetIdentity.deniedMetadataPaths,
          executable, executableFiles: runnerExecutables, targetRoot, harnessRoot, buildRoot, scratchRoot,
          profilePath, runtimeReads, allowBuildExecutables: request.runner === 'cargo',
        });
        const profileSha256 = createHash('sha256').update(profile).digest('hex');
        const executableSha256 = await hashFile(executable);
        const childHome = request.runner === 'slither' ? scratchRoot : buildRoot;
        const env = sanitizedTargetEnvFor(
          request.runner === 'synthetic' ? 'npm' : request.runner,
          {}, request.env ?? process.env, childHome,
        );
        // The generic child-env sanitizer intentionally strips Python path
        // injection channels. Analyzer manifests may re-admit only these
        // explicitly named values, and path values must stay inside a pinned
        // immutable root. Writable scratch is intentionally not a virtualenv.
        for (const name of ['PYTHONPATH', 'VIRTUAL_ENV', 'SOLC_PATH', 'SOLC_VERSION'] as const) {
          const value = request.env?.[name];
          if (value && (name === 'SOLC_VERSION'
            ? /^[0-9][0-9A-Za-z.+-]*$/u.test(value)
            : [targetRoot, harnessRoot, ...runtimeReads.map((entry) => entry.path)]
              .some((root) => containedBy(value, root) || root === value))) {
            env[name] = value;
          }
        }
        for (const name of ['FOUNDRY_SOLC', 'FOUNDRY_OUT', 'FOUNDRY_CACHE_PATH', 'FOUNDRY_BUILD_INFO_PATH'] as const) {
          const value = request.env?.[name];
          if (value && (name === 'FOUNDRY_SOLC'
            ? runnerExecutables.includes(await realpath(value).catch(() => ''))
            : containedBy(value, buildRoot))) {
            env[name] = value;
          }
        }
        // Writable roots must be empty at admission, but Foundry/Crytic Compile
        // expects its configured output directories to exist before parsing
        // build-info. Materialize only the already-validated build-root paths,
        // after the freshness check and before the child process starts.
        await materializeFoundryWritableDirectories(env, buildRoot);
        if (request.env?.FOUNDRY_OFFLINE === 'true') env.FOUNDRY_OFFLINE = 'true';
        if (request.env?.FOUNDRY_AUTO_DETECT_SOLC === 'false') env.FOUNDRY_AUTO_DETECT_SOLC = 'false';
        if (request.runner === 'cargo') {
          const cargoHome = request.env?.CARGO_HOME;
          if (cargoHome && runtimeReads.some((entry) => entry.kind === 'directory' && entry.path === cargoHome)) {
            env.CARGO_HOME = cargoHome;
          }
          const cargoTargetDir = request.env?.CARGO_TARGET_DIR;
          if (cargoTargetDir && containedBy(cargoTargetDir, buildRoot)) env.CARGO_TARGET_DIR = cargoTargetDir;
          if (request.env?.CARGO_NET_OFFLINE === 'true') env.CARGO_NET_OFFLINE = 'true';
        }
        env.TMPDIR = scratchRoot; env.TMP = scratchRoot; env.TEMP = scratchRoot;
        env.PATH = [...new Set(runnerExecutables.map(dirname))].join(delimiter);
        const environmentSha256 = hashEnvironment(env);
        const invocationSha256 = hashInvocation({
          runner: request.runner,
          executable,
          args: normalizedArgs,
          environmentSha256,
          roots: rootManifest,
          targetExpectedSha256: request.targetIdentity.expectedSha256,
          harnessExpectedSha256: request.harnessIdentity.expectedSha256,
          executableSha256,
          profileSha256,
          toolchainManifest,
          profileDependencyManifest,
        });
        await writeFile(profilePath, profile, { mode: 0o600, flag: 'wx' });
        let processResult: TargetProcessResult;
        try {
          processResult = await runTargetProcess({
            command: sandboxExec,
            args: ['-f', profilePath, executable, ...normalizedArgs],
            cwd, env, resolvePath: '/usr/bin:/bin', capture: 'full',
            maxCaptureBytes: maxOutputBytes,
            timeoutMs: request.timeoutMs ?? 120_000,
            signal: request.signal,
          });
        } finally {
          await rm(profilePath, { force: true }).catch(() => undefined);
        }
        const after = await request.targetIdentity.verifySha256();
        const harnessAfter = await request.harnessIdentity.verifySha256();
        const toolchainAfter = await Promise.all(toolchainManifest.map(async (entry) => {
          const info = await stat(entry.path);
          return { path: entry.path, sha256: await hashFile(entry.path), dev: info.dev, ino: info.ino };
        }));
        const profileDependenciesAfter = await Promise.all(profileDependencyManifest.map(async (entry) => {
          const info = await stat(entry.path);
          return { path: entry.path, sha256: await hashFile(entry.path), dev: info.dev, ino: info.ino };
        }));
        const evidence = (await Promise.all([
          writeExclusiveEvidence(evidenceRoot, 'stdout', processResult.stdout),
          writeExclusiveEvidence(evidenceRoot, 'stderr', processResult.stderr),
        ])).filter((item): item is TargetSandboxEvidence => item !== null);
        const rootsAfter = await Promise.all(rootManifest.map(async (entry) => {
          const canonical = await realpath(entry.path);
          const info = await stat(canonical);
          return { role: entry.role, path: canonical, dev: info.dev, ino: info.ino };
        }));
        const bindings = {
          targetHashBefore: before, targetHashAfter: after,
          harnessHashBefore: harnessBefore, harnessHashAfter: harnessAfter,
          executableSha256, profileSha256, invocationSha256, environmentSha256,
          rootManifest, toolchainManifest, profileDependencyManifest,
        };
        if (after !== before || after !== request.targetIdentity.expectedSha256) {
          return { ...processResult, sandboxed: true, status: 'failed', error: 'target identity changed during execution', evidence, ...bindings, diagnostic: 'target-drift' };
        }
        if (harnessAfter !== harnessBefore || harnessAfter !== request.harnessIdentity.expectedSha256) {
          return { ...processResult, sandboxed: true, status: 'failed', error: 'harness source identity changed during execution', evidence, ...bindings, diagnostic: 'harness-drift' };
        }
        if (rootsAfter.some((entry, index) => {
          const previous = rootManifest[index];
          return entry.path !== previous?.path || entry.dev !== previous.dev || entry.ino !== previous.ino;
        })) {
          return { ...processResult, sandboxed: true, status: 'failed', error: 'sandbox root identity changed during execution', evidence, ...bindings, diagnostic: 'root-drift' };
        }
        if (toolchainAfter.some((entry, index) => {
          const beforeEntry = toolchainManifest[index];
          return entry.sha256 !== beforeEntry?.sha256 || entry.dev !== beforeEntry.dev || entry.ino !== beforeEntry.ino;
        }) || profileDependenciesAfter.some((entry, index) => {
          const beforeEntry = profileDependencyManifest[index];
          return entry.sha256 !== beforeEntry?.sha256 || entry.dev !== beforeEntry.dev || entry.ino !== beforeEntry.ino;
        })) {
          return { ...processResult, sandboxed: true, status: 'failed', error: 'toolchain or sandbox profile dependency identity changed during execution', evidence, ...bindings, diagnostic: 'toolchain-drift' };
        }
        if (processResult.stdoutTruncated || processResult.stderrTruncated) {
          return { ...processResult, sandboxed: true, status: 'failed', error: 'sandbox output exceeded full-capture limit', evidence, ...bindings, diagnostic: 'output-limit' };
        }
        const diagnostic: TargetSandboxResult['diagnostic'] = processResult.status === 'ok'
          ? 'complete'
          : processResult.status === 'spawn-error'
            ? 'sandbox-process'
            : 'sandbox-process-failed';
        return { ...processResult, sandboxed: true, evidence, ...bindings, diagnostic };
      } catch (error) {
        return rejectedResult('sandbox boundary setup failed', 'internal-boundary-error', before, harnessBefore);
      }
    },
  };
}

export async function probeMacTargetSandboxAvailability(
  sandboxExecPath = '/usr/bin/sandbox-exec',
): Promise<boolean> {
  if (process.platform !== 'darwin') return false;
  const result = await runTargetProcess({
    command: sandboxExecPath,
    args: ['-p', '(version 1)(allow default)', '/usr/bin/true'],
    cwd: '/private/tmp',
    env: sanitizedTargetEnvFor('npm', {}, process.env, '/private/tmp'),
    resolvePath: '/usr/bin:/bin',
    capture: 'full',
    maxCaptureBytes: 64 * 1024,
    timeoutMs: 3_000,
  });
  return result.status === 'ok' && result.code === 0;
}
