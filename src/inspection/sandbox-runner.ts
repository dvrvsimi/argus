/** Strict macOS sandbox adapter for fixed inspection checks. */

import { randomUUID } from 'node:crypto';
import { mkdir, realpath, rm, writeFile } from 'node:fs/promises';
import { delimiter, join, resolve, sep } from 'node:path';
import {
  resolveExecutable,
  runTargetProcess,
  type TargetProcessResult,
} from '../utils/subprocess.js';
import { sanitizedTargetEnv } from '../utils/child-env.js';
import {
  TargetInspectionBroker,
  type InspectionPolicy,
  type SandboxedCommandRequest,
  type SandboxedCommandResult,
  type SandboxedCommandRunner,
} from './target-inspection.js';

const DEFAULT_TRUSTED_EXECUTABLE_PATH = [
  '/usr/bin',
  '/bin',
  '/usr/sbin',
  '/sbin',
].join(delimiter);
const ALLOWED_INSPECTION_INVOCATIONS = new Set([
  'git\0status\0--porcelain=v1',
  'forge\0--version',
]);
const MACOS_DEVELOPER_GIT = '/Library/Developer/CommandLineTools/usr/bin/git';

export interface PlatformSandboxRunnerOptions {
  /** Absolute PATH entries trusted to supply fixed inspection executables. */
  trustedExecutablePath?: string;
  timeoutMs?: number;
}

function profileLiteral(path: string): string {
  if (/\p{Cc}/u.test(path)) {
    throw new Error('sandbox paths must not contain control characters');
  }
  return path.replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

function containedBy(path: string, root: string): boolean {
  const child = resolve(path);
  const parent = resolve(root);
  return child === parent || child.startsWith(parent + sep);
}

function spawnError(): SandboxedCommandResult {
  return {
    sandboxed: true,
    status: 'spawn-error',
    code: null,
    stdout: '',
    stderr: '',
    stdoutBytes: 0,
    stderrBytes: 0,
  };
}

export function isAllowedInspectionInvocation(command: string, args: readonly string[]): boolean {
  return ALLOWED_INSPECTION_INVOCATIONS.has([command, ...args].join('\0'));
}

export function sandboxedInspectionEnvironment(
  command: string,
  source: NodeJS.ProcessEnv,
  quarantineDir: string,
): NodeJS.ProcessEnv {
  const env = sanitizedTargetEnv({}, source, quarantineDir);
  if (command === 'git') {
    // Runner-owned constants: Git must not consult ambient host/user config.
    env.GIT_CONFIG_NOSYSTEM = '1';
    env.GIT_CONFIG_GLOBAL = '/dev/null';
    env.GIT_TERMINAL_PROMPT = '0';
  }
  return env;
}

export function buildMacSandboxProfile(
  executable: string,
  readRoots: readonly string[],
  quarantineDir: string,
): string {
  const explicitReads = [
    `(literal "${profileLiteral(executable)}")`,
    `(subpath "${profileLiteral(quarantineDir)}")`,
    ...readRoots.map((root) => `(subpath "${profileLiteral(root)}")`),
  ];
  const executableRules = [`(literal "${profileLiteral(executable)}")`];
  const lines = [
    '(version 1)',
    '(deny default)',
    '(import "dyld-support.sb")',
    '(allow process-fork)',
    `(allow process-exec ${executableRules.join(' ')})`,
    '(allow signal process-info-dirtycontrol process-info-pidinfo (target self))',
    '(allow sysctl-read)',
    '(allow file-map-executable (subpath "/System/Library") (subpath "/usr/lib"))',
    `(allow file-map-executable ${executableRules.join(' ')})`,
    '(allow file-read* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom") (subpath "/usr") (subpath "/System") (subpath "/private/etc"))',
    `(allow file-read* ${explicitReads.join(' ')})`,
    '(allow file-write-data (literal "/dev/null") (literal "/dev/zero"))',
    `(allow file-write* (subpath "${profileLiteral(quarantineDir)}"))`,
    '(allow mach-lookup (global-name "com.apple.logd") (global-name "com.apple.system.logger"))',
    '(deny network*)',
  ];
  return `${lines.join('\n')}\n`;
}

function mapResult(result: TargetProcessResult): SandboxedCommandResult {
  return {
    sandboxed: true,
    status: result.status === 'ok' ? 'ok' : result.status === 'timeout' ? 'timeout' : 'failed',
    code: result.code,
    stdout: result.stdout,
    stderr: result.stderr,
    stdoutBytes: result.stdoutBytes,
    stderrBytes: result.stderrBytes,
    stdoutTruncated: result.stdoutTruncated,
    stderrTruncated: result.stderrTruncated,
  };
}

export function createPlatformSandboxedRunner(
  options: PlatformSandboxRunnerOptions = {},
): SandboxedCommandRunner | undefined {
  if (process.platform !== 'darwin') return undefined;
  const trustedExecutablePath = options.trustedExecutablePath ?? DEFAULT_TRUSTED_EXECUTABLE_PATH;
  const sandboxExecCandidate = resolveExecutable('sandbox-exec', DEFAULT_TRUSTED_EXECUTABLE_PATH);
  if (!sandboxExecCandidate) return undefined;

  return async (request: SandboxedCommandRequest): Promise<SandboxedCommandResult> => {
    if (
      request.readOnly !== true ||
      request.network !== 'deny' ||
      !isAllowedInspectionInvocation(request.command, request.args)
    ) return spawnError();

    // `/usr/bin/git` is an xcrun shim on macOS. Execute the pinned Command Line
    // Tools binary directly so this profile need not admit a second launcher
    // or read the host's active-developer-directory selector.
    const executableCandidate = request.command === 'git'
      ? MACOS_DEVELOPER_GIT
      : resolveExecutable(request.command, trustedExecutablePath, request.cwd);
    if (!executableCandidate) return spawnError();

    try {
      await mkdir(request.quarantineDir, { recursive: true, mode: 0o700 });
      const [sandboxExec, executable, cwd, rootPath, quarantineDir, ...readRoots] = await Promise.all([
        realpath(sandboxExecCandidate),
        realpath(executableCandidate),
        realpath(request.cwd),
        realpath(request.root.path),
        realpath(request.quarantineDir),
        ...request.readRoots.map((root) => realpath(root)),
      ]);
      if (
        cwd !== rootPath ||
        containedBy(executable, rootPath) ||
        containedBy(executable, quarantineDir) ||
        containedBy(quarantineDir, rootPath) ||
        containedBy(rootPath, quarantineDir) ||
        readRoots.some((readRoot) => !containedBy(readRoot, rootPath))
      ) return spawnError();

      const profilePath = join(quarantineDir, `sandbox-${randomUUID()}.sb`);
      await writeFile(
        profilePath,
        buildMacSandboxProfile(executable, readRoots, quarantineDir),
        { mode: 0o600, flag: 'wx' },
      );
      try {
        const envSource: NodeJS.ProcessEnv = {
          ...process.env,
          PATH: trustedExecutablePath,
          TMPDIR: quarantineDir,
          TMP: quarantineDir,
          TEMP: quarantineDir,
        };
        const childEnv = sandboxedInspectionEnvironment(request.command, envSource, quarantineDir);
        const result = await runTargetProcess({
          command: sandboxExec,
          args: ['-f', profilePath, executable, ...request.args],
          cwd,
          env: childEnv,
          resolvePath: DEFAULT_TRUSTED_EXECUTABLE_PATH,
          // Inspection output is retained completely behind evidence handles
          // up to the broker's hard ceiling. Crossing the ceiling is surfaced
          // as an incomplete-output failure, never treated as valid evidence.
          capture: 'full',
          maxCaptureBytes: 4 * 1024 * 1024,
          timeoutMs: options.timeoutMs ?? 120_000,
        });
        return mapResult(result);
      } finally {
        await rm(profilePath, { force: true }).catch(() => undefined);
      }
    } catch {
      return spawnError();
    }
  };
}

/**
 * Construct the production broker with the native sandbox when available.
 * Unsupported platforms deliberately receive no runner, preserving the
 * broker's typed fail-closed `sandbox-unavailable` outcome for checks.
 */
export function createPlatformTargetInspectionBroker(
  policy: InspectionPolicy,
  options: PlatformSandboxRunnerOptions = {},
): TargetInspectionBroker {
  return new TargetInspectionBroker(policy, createPlatformSandboxedRunner(options));
}
