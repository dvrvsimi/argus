/** Source-blind native provider transport. This is not the target-job sandbox. */
import { createHash } from 'node:crypto';
import { spawn, execFile } from 'node:child_process';
import { createReadStream, constants } from 'node:fs';
import { chmod, copyFile, lstat, mkdir, mkdtemp, open, readFile, readdir, realpath, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { PassThrough, type Readable, type Writable } from 'node:stream';
import { promisify } from 'node:util';

import { resolveExecutable } from '../utils/subprocess.js';
import { CODEX_GUARDIAN_SOURCE } from './codex-sandbox-guardian.js';

const execFileAsync = promisify(execFile);
const MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024;
const SYSTEM_ROOTS = ['/System/Library', '/usr/lib'] as const;
const SYSTEM_PINS = [
  '/System/Library/CoreServices/SystemVersion.plist',
  '/System/Library/Sandbox/Profiles/dyld-support.sb',
] as const;
// Native optional system policy must be absent, not silently bypassed when present.
// Denying reads as ENOENT prevents the sandbox's EPERM from turning genuine absence
// into a startup failure. Trusted pre/postflight checks never read policy content.
const ABSENT_SYSTEM_CONFIG = ['requirements.toml', 'managed_config.toml', 'config.toml']
  .flatMap((file) => [`/etc/codex/${file}`, `/private/etc/codex/${file}`]);

export async function verifyCodexSystemConfigAbsence(inspect: (path: string) => Promise<unknown> = lstat): Promise<void> {
  for (const path of ABSENT_SYSTEM_CONFIG) {
    try { await inspect(path); } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw boundaryError('managed-config-unverifiable');
    }
    throw boundaryError('unsupported-managed-config');
  }
}

export interface CodexRuntimePin {
  readonly path: string;
  readonly sha256: string;
  readonly bytes: number;
  readonly dev: number;
  readonly ino: number;
}

export interface CodexRuntime {
  readonly platform: 'darwin-sandbox-exec';
  readonly executable: string;
  readonly version: string;
  readonly executablePin: CodexRuntimePin;
  readonly sandboxPin: CodexRuntimePin;
  readonly guardianPin: CodexRuntimePin;
  readonly guardianDependencies: readonly CodexDependencyBinding[];
  readonly systemPins: readonly CodexRuntimePin[];
  /** Only OS-owned shared-cache dependencies are supported, never package-root grants. */
  readonly dependencies: readonly string[];
}

export interface CodexDependencyBinding {
  readonly loadPath: string;
  readonly pin: CodexRuntimePin;
  /** Absent rpath candidates are pinned too: additions cannot redirect loading. */
  readonly absentCandidates: readonly string[];
}

export type CodexWorkerStatus = 'ok' | 'failed' | 'cancelled' | 'timeout' | 'output-limit' |
  'runtime-drift' | 'spawn-error' | 'guardian-lost';

export interface CodexWorkerResult {
  status: CodexWorkerStatus;
  code: number | null;
  signal: string | null;
  stdoutBytes: number;
  stderrBytes: number;
  runtimeSha256: string;
}

export interface CodexWorker {
  readonly stdin: Writable;
  readonly stdout: Readable;
  readonly stderr: Readable;
  readonly cwd: string;
  readonly home: string;
  /** Native PID only, for bounded lifecycle diagnostics. Zero means startup failed. */
  readonly pid: Promise<number>;
  readonly done: Promise<CodexWorkerResult>;
  close(): Promise<CodexWorkerResult>;
}

export interface CodexWorkerOptions {
  runtime: CodexRuntime;
  args: (isolated: { cwd: string; home: string }) => readonly string[];
  /** Exact already-listening trusted IPv4 gateway; null grants no network. */
  gatewayPort: number | null;
  signal?: AbortSignal;
  limits?: { maxOutputBytes?: number; maxStderrBytes?: number; timeoutMs?: number };
}

function boundaryError(code: string): Error { return new Error(`codex-sandbox:${code}`); }
function literal(value: string): string {
  if (!isAbsolute(value) || /[\p{Cc}]/u.test(value)) throw boundaryError('invalid-path');
  return value.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

async function pinFile(path: string, maxBytes = MAX_EXECUTABLE_BYTES): Promise<CodexRuntimePin> {
  const canonical = await realpath(path);
  if (canonical !== resolve(path)) throw boundaryError('runtime-alias');
  const before = await lstat(canonical);
  if (!before.isFile() || before.nlink !== 1 || before.size > maxBytes) throw boundaryError('runtime-file');
  const hash = createHash('sha256');
  let observedBytes = 0;
  for await (const bytes of createReadStream(canonical)) {
    observedBytes += Buffer.byteLength(bytes);
    if (observedBytes > maxBytes || observedBytes > before.size) throw boundaryError('runtime-drift');
    hash.update(bytes);
  }
  const after = await lstat(canonical);
  if (before.dev !== after.dev || before.ino !== after.ino || before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs || before.ctimeMs !== after.ctimeMs) throw boundaryError('runtime-drift');
  return Object.freeze({ path: canonical, sha256: hash.digest('hex'), bytes: after.size, dev: after.dev, ino: after.ino });
}

async function verifyPin(pin: CodexRuntimePin): Promise<void> {
  const observed = await pinFile(pin.path);
  if (observed.sha256 !== pin.sha256 || observed.bytes !== pin.bytes || observed.dev !== pin.dev || observed.ino !== pin.ino) {
    throw boundaryError('runtime-drift');
  }
}

async function absentPath(path: string): Promise<boolean> {
  try { await lstat(path); return false; } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return true;
    throw boundaryError('runtime-resolution');
  }
}

async function verifyDependency(binding: CodexDependencyBinding): Promise<void> {
  if (await realpath(binding.loadPath) !== binding.pin.path) throw boundaryError('runtime-alias');
  for (const path of binding.absentCandidates) if (!await absentPath(path)) throw boundaryError('runtime-drift');
  await verifyPin(binding.pin);
}

/** Bounded transitive Mach-O inventory for the trusted Node guardian, not read grants for its worker. */
export async function discoverCodexGuardianDependencies(executable: string): Promise<readonly CodexDependencyBinding[]> {
  const otool = resolveExecutable('otool', '/usr/bin:/bin');
  if (!otool) throw boundaryError('runtime-inspection-unavailable');
  const entry = await realpath(executable);
  const bindings = new Map<string, CodexDependencyBinding>();
  const inspected = new Set<string>();
  const queue: { path: string; rpaths: string[] }[] = [{ path: entry, rpaths: [] }];
  const system = (path: string): boolean => resolve(path) === path && SYSTEM_ROOTS.some((root) => path.startsWith(`${root}/`));
  const expand = (path: string, loader: string): string => {
    const expanded = path.replace(/^@loader_path(?=\/|$)/u, dirname(loader)).replace(/^@executable_path(?=\/|$)/u, dirname(entry));
    if (!isAbsolute(expanded) || /\p{Cc}/u.test(expanded)) throw boundaryError('unsupported-runtime-dependency');
    return resolve(expanded);
  };
  while (queue.length) {
    const image = queue.shift()!;
    const key = `${image.path}\0${image.rpaths.join('\0')}`;
    if (inspected.has(key)) continue;
    if (inspected.size >= 128) throw boundaryError('runtime-closure-limit');
    inspected.add(key);
    const loaded = await execFileAsync(otool, ['-l', image.path], {
      env: { PATH: '/usr/bin:/bin' }, maxBuffer: 512 * 1024, timeout: 10_000,
    });
    const commands = loaded.stdout.split(/Load command [0-9]+\n/u);
    if (commands.length > 1024) throw boundaryError('runtime-closure-limit');
    if (commands.some((part) => /\bcmd LC_DYLD_ENVIRONMENT\b/u.test(part))) throw boundaryError('unsupported-runtime-loader');
    for (const part of commands.filter((value) => /\bcmd LC_LOAD_DYLINKER\b/u.test(value))) {
      const loader = /\n\s+name (.+) \(offset [0-9]+\)/u.exec(part)?.[1];
      if (!loader || !system(loader)) throw boundaryError('unsupported-runtime-loader');
    }
    const rpaths = [...new Set([...commands.filter((part) => /\bcmd LC_RPATH\b/u.test(part)).map((part) => {
      const path = /\n\s+path (.+) \(offset [0-9]+\)/u.exec(part)?.[1];
      if (!path) throw boundaryError('runtime-resolution');
      return expand(path, image.path);
    }), ...image.rpaths])];
    if (rpaths.length > 32) throw boundaryError('runtime-closure-limit');
    for (const command of commands) {
      if (!/\bcmd LC_(?:LOAD|LOAD_WEAK|REEXPORT|LOAD_UPWARD|LAZY_LOAD)_DYLIB\b/u.test(command)) continue;
      const name = /\n\s+name (.+) \(offset [0-9]+\)/u.exec(command)?.[1];
      if (!name) throw boundaryError('runtime-resolution');
      if (system(name)) continue; // Sealed OS shared-cache libraries are an explicit trusted baseline.
      const candidates = name.startsWith('@rpath/') ? rpaths.map((base) => resolve(base, name.slice(7))) : [expand(name, image.path)];
      const resolved: { loadPath: string; canonical: string }[] = [];
      const absentCandidates: string[] = [];
      for (const path of [...new Set(candidates)]) {
        if (system(path)) throw boundaryError('unsupported-runtime-rpath');
        if (await absentPath(path)) absentCandidates.push(path);
        else resolved.push({ loadPath: path, canonical: await realpath(path) });
      }
      if (resolved.length !== 1) throw boundaryError('ambiguous-runtime-dependency');
      const selected = resolved[0];
      const bindingKey = `${selected.loadPath}\0${absentCandidates.join('\0')}`;
      if (!bindings.has(bindingKey)) {
        if (bindings.size >= 128) throw boundaryError('runtime-closure-limit');
        bindings.set(bindingKey, Object.freeze({ loadPath: selected.loadPath,
          pin: await pinFile(selected.canonical), absentCandidates: Object.freeze(absentCandidates) }));
      }
      queue.push({ path: selected.canonical, rpaths });
    }
  }
  return Object.freeze([...bindings.values()]);
}

async function isNative(path: string): Promise<boolean> {
  const handle = await open(path, 'r');
  try {
    const magic = Buffer.alloc(4);
    const result = await handle.read(magic, 0, 4, 0);
    return result.bytesRead === 4 && ['cffaedfe', 'cefaedfe', 'feedfacf', 'feedface', 'cafebabe', 'bebafeca', 'cafebabf'].includes(magic.toString('hex'));
  } finally { await handle.close(); }
}

/** Discover the native package payload without executing the JS launcher or reading its user config. */
export async function discoverCodexNativeExecutable(commandPath?: string): Promise<string> {
  const entry = resolveExecutable(commandPath ?? 'codex');
  if (!entry) throw boundaryError('binary-missing');
  const canonical = await realpath(entry);
  if (await isNative(canonical)) return canonical;
  const packageRoot = dirname(dirname(canonical));
  const metadataPath = join(packageRoot, 'package.json');
  const info = await lstat(metadataPath);
  if (!info.isFile() || info.size > 64 * 1024) throw boundaryError('package-metadata');
  const metadata = JSON.parse(await readFile(metadataPath, 'utf8')) as { name?: unknown };
  if (metadata.name !== '@openai/codex') throw boundaryError('unsupported-launcher');
  const roots = [join(packageRoot, 'vendor')];
  try {
    const require = createRequire(metadataPath);
    roots.unshift(join(dirname(require.resolve(`@openai/codex-${process.platform}-${process.arch}/package.json`)), 'vendor'));
  } catch { /* Older official packaging contains its native payload in vendor/. */ }
  for (const candidate of roots) {
    const vendor = await realpath(candidate).catch(() => undefined);
    if (!vendor) continue;
    const entries = await readdir(vendor, { withFileTypes: true });
    if (entries.length > 16) throw boundaryError('ambiguous-runtime');
    const matches: string[] = [];
    for (const directory of entries) {
      if (!directory.isDirectory() || directory.isSymbolicLink()) continue;
      const native = join(vendor, directory.name, 'bin/codex');
      if (await isNative(native).catch(() => false)) {
        if (await realpath(native) !== native) throw boundaryError('runtime-alias');
        matches.push(native);
      }
    }
    if (matches.length > 1) throw boundaryError('ambiguous-runtime');
    if (matches.length === 1) return matches[0];
  }
  throw boundaryError('native-runtime-missing');
}

export function buildCodexSandboxProfile(input: {
  executable: string; cwd: string; home: string; temporary: string; gatewayPort: number | null;
}): string {
  const files = [input.executable];
  const writable = [input.cwd, input.home, input.temporary];
  for (const path of [...files, ...writable]) literal(path);
  if (input.gatewayPort !== null && (!Number.isInteger(input.gatewayPort) || input.gatewayPort < 1 || input.gatewayPort > 65535)) {
    throw boundaryError('gateway-port');
  }
  return [
    '(version 1)', '(deny default)', '(import "dyld-support.sb")',
    // Deliberately no process-fork grant. Native tool children and setsid descendants cannot be created.
    `(allow process-exec (literal "${literal(input.executable)}"))`,
    `(allow file-map-executable (literal "${literal(input.executable)}") ${SYSTEM_ROOTS.map((path) => `(subpath "${path}")`).join(' ')})`,
    '(allow sysctl-read)',
    '(allow file-read-metadata (literal "/etc") (literal "/var"))',
    '(allow signal process-info-pidinfo (target self))',
    '(allow mach-lookup (global-name "com.apple.logd") (global-name "com.apple.system.logger"))',
    `(deny file-read* file-test-existence (with errno ENOENT) ${ABSENT_SYSTEM_CONFIG.map((path) => `(literal "${path}")`).join(' ')})`,
    `(allow file-read* ${files.map((path) => `(literal "${literal(path)}")`).join(' ')} ${[...SYSTEM_ROOTS, ...writable].map((path) => `(subpath "${literal(path)}")`).join(' ')} (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom"))`,
    `(allow file-read-metadata ${[...files, ...writable].map((path) => `(path-ancestors "${literal(path)}")`).join(' ')})`,
    // Native bootstrap enumerates its executable directory. Permit only that
    // fresh directory object, not the profile/guardian files contained within.
    `(allow file-read-data (literal "${literal(dirname(input.executable))}"))`,
    `(allow file-write* ${writable.map((path) => `(subpath "${literal(path)}")`).join(' ')} (literal "/dev/null"))`,
    ...(input.gatewayPort === null ? [] : [`(allow network-outbound (remote tcp4 "localhost:${input.gatewayPort}"))`]),
    '',
  ].join('\n');
}

/** The child never inherits even apparently harmless ambient config/loader variables. */
export function codexWorkerEnvironment(roots: { cwd: string; home: string; temporary: string }): NodeJS.ProcessEnv {
  return {
    HOME: roots.home, CODEX_HOME: roots.home, XDG_CONFIG_HOME: roots.home,
    XDG_CACHE_HOME: roots.temporary, XDG_DATA_HOME: roots.home,
    TMPDIR: roots.temporary, TMP: roots.temporary, TEMP: roots.temporary,
    PWD: roots.cwd, PATH: '/usr/bin:/bin', LANG: 'en_US.UTF-8', NO_COLOR: '1',
  };
}

function positiveLimit(value: number | undefined, fallback: number, maximum: number): number {
  const selected = value ?? fallback;
  if (!Number.isSafeInteger(selected) || selected < 1 || selected > maximum) throw boundaryError('invalid-limit');
  return selected;
}

export async function prepareCodexRuntime(options: { commandPath?: string } = {}): Promise<CodexRuntime> {
  if (process.platform !== 'darwin') throw boundaryError('platform-unavailable');
  const executable = await discoverCodexNativeExecutable(options.commandPath);
  const sandboxPath = resolveExecutable('sandbox-exec', '/usr/bin:/bin');
  const otool = resolveExecutable('otool', '/usr/bin:/bin');
  if (!sandboxPath || !otool) throw boundaryError('runtime-inspection-unavailable');
  const executablePin = await pinFile(executable);
  const dependencyResult = await execFileAsync(otool, ['-L', executable], { env: { PATH: '/usr/bin:/bin' }, maxBuffer: 64 * 1024, timeout: 10_000 });
  const dependencies = dependencyResult.stdout.split('\n').slice(1).map((line) => line.trim().split(' (', 1)[0]).filter(Boolean);
  if (dependencies.length > 128 || dependencies.some((path) => resolve(path) !== path ||
      !SYSTEM_ROOTS.some((root) => path.startsWith(`${root}/`)))) {
    throw boundaryError('unsupported-runtime-dependency');
  }
  const runtime: CodexRuntime = Object.freeze({
    platform: 'darwin-sandbox-exec', executable, version: '', executablePin,
    sandboxPin: await pinFile(await realpath(sandboxPath)),
    guardianPin: await pinFile(await realpath(process.execPath)),
    guardianDependencies: await discoverCodexGuardianDependencies(process.execPath),
    systemPins: Object.freeze(await Promise.all(SYSTEM_PINS.map(async (path) => pinFile(await realpath(path))))),
    dependencies: Object.freeze(dependencies),
  });
  const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['--version'],
    limits: { maxOutputBytes: 4096, maxStderrBytes: 4096, timeoutMs: 10_000 } });
  const chunks: Buffer[] = [];
  worker.stdout.on('data', (chunk: Buffer) => chunks.push(chunk));
  worker.stderr.resume();
  worker.stdin.end();
  const result = await worker.done;
  if (result.status !== 'ok') throw boundaryError(`native-probe-failed:${result.status}:${result.code ?? 'null'}:${result.signal ?? 'none'}`);
  const version = Buffer.concat(chunks).toString('utf8').trim();
  if (!/^codex-cli [0-9][0-9A-Za-z.+-]{0,100}$/u.test(version)) throw boundaryError('unsupported-version-response');
  return Object.freeze({ ...runtime, version });
}

/** Read-only freshness gate. Resolves on verified identity; otherwise throws a fixed codex-sandbox diagnostic. */
export async function verifyCodexRuntime(runtime: CodexRuntime): Promise<void> {
  try {
    if (process.platform !== 'darwin' || runtime.platform !== 'darwin-sandbox-exec') throw boundaryError('platform-unavailable');
    if (runtime.executable !== runtime.executablePin.path) throw boundaryError('runtime-binding');
    await verifyCodexSystemConfigAbsence();
    const pins = [runtime.executablePin, runtime.sandboxPin, runtime.guardianPin, ...runtime.systemPins];
    await Promise.all(pins.map(verifyPin));
    await Promise.all(runtime.guardianDependencies.map(verifyDependency));
  } catch (error) {
    if (error instanceof Error && /^codex-sandbox:[a-z-]+$/u.test(error.message)) throw error;
    throw boundaryError('runtime-unverifiable');
  }
}

/** Fresh roots are owned by this invocation and always disposable, including after parent loss. */
export async function launchCodexWorker(options: CodexWorkerOptions): Promise<CodexWorker> {
  if (options.signal?.aborted) throw boundaryError('cancelled-before-launch');
  await verifyCodexRuntime(options.runtime);
  const limits = {
    maxOutputBytes: positiveLimit(options.limits?.maxOutputBytes, 16 * 1024 * 1024, 64 * 1024 * 1024),
    maxStderrBytes: positiveLimit(options.limits?.maxStderrBytes, 1024 * 1024, 16 * 1024 * 1024),
    timeoutMs: positiveLimit(options.limits?.timeoutMs, 30 * 60_000, 60 * 60_000),
  };
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-codex-isolated-')));
  const cwd = join(root, 'work');
  const home = join(root, 'home');
  const temporary = join(root, 'tmp');
  const control = join(root, 'control');
  try {
    await chmod(root, 0o700);
    await Promise.all([cwd, home, temporary, control].map((path) => mkdir(path, { mode: 0o700 })));
    const executable = join(control, 'codex');
    await copyFile(options.runtime.executable, executable, constants.COPYFILE_EXCL | constants.COPYFILE_FICLONE);
    await chmod(executable, 0o500);
    if ((await pinFile(executable)).sha256 !== options.runtime.executablePin.sha256) throw boundaryError('runtime-drift');
    const profile = buildCodexSandboxProfile({ executable, cwd, home, temporary, gatewayPort: options.gatewayPort });
    const profilePath = join(control, 'profile.sb');
    const guardianPath = join(control, 'guardian.mjs');
    await writeFile(profilePath, profile, { flag: 'wx', mode: 0o400 });
    await writeFile(guardianPath, CODEX_GUARDIAN_SOURCE, { flag: 'wx', mode: 0o400 });
    const stagedPins = await Promise.all([executable, profilePath, guardianPath].map((path) => pinFile(path)));
    const args = [...options.args({ cwd, home })];
    if (args.length > 256 || args.some((arg) => typeof arg !== 'string' || arg.length > 65536 || /\0/u.test(arg))) throw boundaryError('invalid-arguments');
    // The factory receives paths, not authority to prepopulate source/config or aliases.
    const directoryIds = new Set<string>();
    for (const path of [cwd, home, temporary]) {
      const info = await lstat(path);
      const identity = `${info.dev}:${info.ino}`;
      if (!info.isDirectory() || info.isSymbolicLink() || await realpath(path) !== path ||
          directoryIds.has(identity) || (await readdir(path)).length !== 0) throw boundaryError('writable-root-policy');
      directoryIds.add(identity);
    }
    const workerEnv = codexWorkerEnvironment({ cwd, home, temporary });
    const child = spawn(options.runtime.guardianPin.path, [guardianPath], {
      cwd: control, detached: true, stdio: ['pipe', 'pipe', 'pipe', 'ipc'],
      env: { PATH: '/usr/bin:/bin', TMPDIR: temporary, NODE_NO_WARNINGS: '1',
        OPENSSL_CONF: '/dev/null', OPENSSL_MODULES: temporary },
    });
    // Always drain OS pipes so cancellation/completion cannot depend on a caller
    // consuming diagnostic streams. These queues have the same hard total caps.
    const stdout = new PassThrough();
    const stderr = new PassThrough();
    let stdoutRetained = 0;
    let stderrRetained = 0;
    child.stdout!.on('data', (chunk: Buffer) => {
      const length = Math.min(chunk.length, limits.maxOutputBytes - stdoutRetained);
      stdoutRetained += length;
      if (length > 0) stdout.write(chunk.subarray(0, length));
    });
    child.stderr!.on('data', (chunk: Buffer) => {
      const length = Math.min(chunk.length, limits.maxStderrBytes - stderrRetained);
      stderrRetained += length;
      if (length > 0) stderr.write(chunk.subarray(0, length));
    });
    child.stdout!.once('end', () => stdout.end());
    child.stderr!.once('end', () => stderr.end());
    // Guardian receives only trusted launch metadata over IPC; no credentials or raw target data.
    child.send({ kind: 'start', sandbox: options.runtime.sandboxPin.path, profilePath, executable,
      args, cwd, env: workerEnv, root, limits, stagedPins });
    let reported: Omit<CodexWorkerResult, 'runtimeSha256'> | undefined;
    let nativePid = 0;
    let resolvePid!: (pid: number) => void;
    const pid = new Promise<number>((resolveReady) => { resolvePid = resolveReady; });
    let closing = false;
    const cancel = (): void => {
      if (closing) return;
      closing = true;
      if (child.connected) child.send({ kind: 'cancel' });
    };
    options.signal?.addEventListener('abort', cancel, { once: true });
    if (options.signal?.aborted) cancel();
    const done = new Promise<CodexWorkerResult>((resolveDone) => {
      child.on('message', (message: unknown) => {
        if (!message || typeof message !== 'object') return;
        const value = message as Record<string, unknown>;
        if (value.kind === 'ready' && Number.isSafeInteger(value.pid) && (value.pid as number) > 0) {
          nativePid = value.pid as number;
          resolvePid(nativePid);
          return;
        }
        if (value.kind !== 'done' || !['ok', 'failed', 'cancelled', 'timeout', 'output-limit', 'spawn-error', 'runtime-drift'].includes(String(value.status)) ||
            !Number.isSafeInteger(value.stdoutBytes) || !Number.isSafeInteger(value.stderrBytes)) return;
        reported = { status: value.status as CodexWorkerStatus, code: typeof value.code === 'number' ? value.code : null,
          signal: typeof value.signal === 'string' ? value.signal : null,
          stdoutBytes: value.stdoutBytes as number, stderrBytes: value.stderrBytes as number };
      });
      child.once('error', () => { /* close completes cleanup and returns a fixed diagnostic. */ });
      child.once('close', () => {
        void (async () => {
          resolvePid(nativePid);
          if (!reported && nativePid > 0) {
            try { process.kill(-nativePid, 'SIGKILL'); } catch { /* already terminated */ }
          }
          options.signal?.removeEventListener('abort', cancel);
          const result: CodexWorkerResult = { ...(reported ?? { status: 'guardian-lost' as const,
            code: null, signal: null, stdoutBytes: 0, stderrBytes: 0 }), runtimeSha256: options.runtime.executablePin.sha256 };
          try {
            await verifyCodexRuntime(options.runtime);
          } catch { result.status = 'runtime-drift'; }
          await rm(root, { recursive: true, force: true });
          resolveDone(result);
        })().catch(() => resolveDone({ status: 'guardian-lost', code: null, signal: null,
          stdoutBytes: 0, stderrBytes: 0, runtimeSha256: options.runtime.executablePin.sha256 }));
      });
    });
    // Cleanup must settle even when the guardian cannot: a worker descendant
    // that escaped the process group can hold the forwarded pipes open, which
    // would otherwise leave `done` pending forever and poison the lane.
    let closePromise: Promise<CodexWorkerResult> | undefined;
    const waitSettled = async (ms: number): Promise<boolean> => {
      let timer: NodeJS.Timeout | undefined;
      try {
        return await Promise.race([done.then(() => true),
          new Promise<false>(resolve => { timer = setTimeout(() => resolve(false), ms); })]);
      } finally { if (timer) clearTimeout(timer); }
    };
    return { stdin: child.stdin!, stdout, stderr, cwd, home, pid, done,
      close: () => {
        if (!closePromise) closePromise = (async () => {
          cancel();
          if (await waitSettled(5_000)) return done;
          // The guardian did not report after its own SIGTERM→SIGKILL window.
          // Kill it so the 'close' handler above reaps the worker group.
          try { child.kill('SIGKILL'); } catch { /* already terminated */ }
          if (await waitSettled(2_000)) return done;
          return { status: 'guardian-lost' as const, code: null, signal: null, stdoutBytes: 0, stderrBytes: 0,
            runtimeSha256: options.runtime.executablePin.sha256 };
        })();
        return closePromise;
      } };
  } catch (error) {
    await rm(root, { recursive: true, force: true });
    throw error;
  }
}
