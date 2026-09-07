/**
 * Hardened subprocess execution for target-affected tools (roadmap §3.3).
 *
 * One runner shared by the forge/cargo/npm/anchor probes, the PoC generator,
 * and the slither extractors. Guarantees:
 *
 *   - trusted executables are resolved to absolute paths via an explicit PATH
 *     scan (no reliance on the child inheriting lookup behavior);
 *   - argument arrays only — no shell is ever involved;
 *   - a startup deadline (process must spawn) and a hard deadline (total
 *     wall-clock) are always in force;
 *   - stdout/stderr memory is bounded: rolling safe tails plus total byte
 *     counts, or a capped full capture for payload-carrying stdout;
 *   - deadline/cancellation kills the whole process group (POSIX), so a
 *     timed-out `forge` cannot leave `solc` children running;
 *   - all captured output and error text passes through the secret redactor.
 *
 * Known limitations (documented, accepted for the audit use case):
 *
 *   - Grandchildren that call setsid() (or are spawned detached) escape the
 *     child's process group and therefore the group kill. Well-behaved tool
 *     chains (forge→solc, slither→crytic-compile→solc) stay in the group;
 *     a deliberately evasive target build can orphan a process.
 *   - Deadline kill escalates SIGTERM → SIGKILL after ~1.5s. During that
 *     window the process-group id of an already-exited leader could
 *     theoretically be reused by an unrelated same-UID process; the window
 *     is short and kill(-pgid) of a recycled group would only affect
 *     processes that joined it.
 */

import { spawn, type ChildProcess } from 'node:child_process';
import { accessSync, constants, statSync } from 'node:fs';
import { delimiter, isAbsolute, resolve } from 'node:path';

import { envPositiveInt } from './env.js';
import { redactSecrets, type SecretValue } from './secrets.js';

export type TargetProcessStatus =
  | 'ok'
  | 'failed'
  | 'timeout'
  | 'startup-timeout'
  | 'cancelled'
  | 'spawn-error';

export interface TargetProcessOptions {
  /** Executable name (resolved against PATH) or a path to the executable. */
  command: string;
  /** Argument array. Never interpolated through a shell. */
  args: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
  /** Deadline for the process to spawn. Default 10s. */
  startupTimeoutMs?: number;
  /** Hard wall-clock deadline. Default 120s. */
  timeoutMs?: number;
  /**
   * `tail` (default) retains the last `tailBytes` of each stream.
   * `full` captures the whole stream up to `maxCaptureBytes` — required when
   * stdout carries a structured payload (e.g. extractor JSON).
   */
  capture?: 'tail' | 'full';
  /** Retained rolling-tail size per stream in `tail` mode. Default 64 KiB. */
  tailBytes?: number;
  /** Capture ceiling per stream in `full` mode. Default 256 MiB. */
  maxCaptureBytes?: number;
  /** Secrets redacted from captured output and error text. */
  secrets?: Iterable<string | SecretValue>;
  /** Cancels the process and its process group. */
  signal?: AbortSignal;
  /** PATH value used for executable resolution (defaults to env.PATH/process PATH). */
  resolvePath?: string;
}

export interface TargetProcessResult {
  status: TargetProcessStatus;
  code: number | null;
  signal: NodeJS.Signals | null;
  /** Redacted; rolling tail (`tail` mode) or capped capture (`full` mode). */
  stdout: string;
  stderr: string;
  /** Total bytes emitted per stream, including bytes not retained. */
  stdoutBytes: number;
  stderrBytes: number;
  /** True when bytes were dropped from a stream because of the capture bound. */
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  durationMs: number;
  /** Absolute executable path when resolution succeeded. */
  resolvedCommand?: string;
  error?: string;
}

const DEFAULT_STARTUP_TIMEOUT_MS = 10_000;
const DEFAULT_TIMEOUT_MS = 120_000;
const DEFAULT_TAIL_BYTES = 64 * 1024;
const DEFAULT_MAX_CAPTURE_BYTES = 256 * 1024 * 1024;

function isExecutableFile(candidate: string): boolean {
  try {
    if (!statSync(candidate).isFile()) return false;
    accessSync(candidate, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolve an executable to an absolute path. Names are looked up against the
 * supplied PATH (or the process PATH); paths are verified directly. Relative
 * PATH entries are ignored: resolving `.`/`bin` against an audited checkout
 * would let target-controlled files impersonate trusted host tools. Explicit
 * relative command paths remain supported and resolve against the child cwd.
 * Returns null when no executable file is found — callers surface this as
 * tool-missing rather than letting the child fail opaquely.
 */
export function resolveExecutable(
  command: string,
  pathEnv?: string,
  cwd: string = process.cwd(),
): string | null {
  if (command.includes('/') || command.includes('\\')) {
    const absolute = isAbsolute(command) ? command : resolve(cwd, command);
    return isExecutableFile(absolute) ? absolute : null;
  }
  const pathValue = pathEnv ?? process.env.PATH ?? '';
  const extensions = process.platform === 'win32'
    ? (process.env.PATHEXT ?? '.EXE;.CMD;.BAT;.COM').split(';').filter(Boolean)
    : [''];
  for (const directory of pathValue.split(delimiter)) {
    if (!directory || !isAbsolute(directory)) continue;
    for (const extension of extensions) {
      const candidate = resolve(directory, command + extension);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}

/** Kill the child's whole process group on POSIX; fall back to the child. */
function killProcessGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  if (process.platform !== 'win32' && child.pid) {
    try {
      process.kill(-child.pid, signal);
      return;
    } catch {
      // Group already gone or not group leader — kill the child directly.
    }
  }
  try {
    child.kill(signal);
  } catch {
    // Already dead.
  }
}

/** Bounded stream capture: rolling tail or capped full buffer. */
class StreamCapture {
  total = 0;
  truncated = false;
  private tail = Buffer.alloc(0);
  private full: Buffer[] = [];
  private fullLength = 0;

  constructor(
    private readonly mode: 'tail' | 'full',
    private readonly tailBytes: number,
    private readonly maxCaptureBytes: number,
  ) {}

  push(chunk: Buffer): void {
    this.total += chunk.length;
    if (this.mode === 'full') {
      const remaining = this.maxCaptureBytes - this.fullLength;
      if (remaining <= 0) {
        this.truncated = true;
        return;
      }
      if (chunk.length > remaining) {
        this.full.push(Buffer.from(chunk.subarray(0, remaining)));
        this.fullLength += remaining;
        this.truncated = true;
        return;
      }
      this.full.push(Buffer.from(chunk));
      this.fullLength += chunk.length;
      return;
    }
    this.tail = Buffer.concat([this.tail, chunk]);
    const excess = this.tail.length - this.tailBytes;
    if (excess > 0) {
      this.tail = this.tail.subarray(excess);
      this.truncated = true;
    }
  }

  text(): string {
    const bytes = this.mode === 'full' ? Buffer.concat(this.full) : this.tail;
    if (this.mode === 'tail' && this.truncated) {
      // A byte-bounded rolling tail may begin in the middle of a UTF-8 code
      // point. Drop continuation bytes so diagnostics never acquire a bogus
      // replacement character. Full captures retain exact bytes and decode
      // only once, after all chunks have arrived.
      let start = 0;
      while (start < bytes.length && (bytes[start] & 0xc0) === 0x80) start += 1;
      return bytes.subarray(start).toString('utf-8');
    }
    return bytes.toString('utf-8');
  }
}

/**
 * Run a target-affected subprocess under the roadmap §3.3 constraints.
 * Never rejects: every terminal condition is reported as a typed result.
 */
export function runTargetProcess(
  options: TargetProcessOptions,
): Promise<TargetProcessResult> {
  const startedAt = Date.now();
  const secrets = [...(options.secrets ?? [])];
  const redact = (text: string): string => redactSecrets(text, secrets);

  const resolved = resolveExecutable(
    options.command,
    options.resolvePath ?? options.env?.PATH,
    options.cwd,
  );
  if (!resolved) {
    return Promise.resolve({
      status: 'spawn-error',
      code: null,
      signal: null,
      stdout: '',
      stderr: '',
      stdoutBytes: 0,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
      durationMs: Date.now() - startedAt,
      error: redact(`${options.command} not found on PATH`),
    });
  }

  if (options.signal?.aborted) {
    return Promise.resolve({
      status: 'cancelled',
      code: null,
      signal: null,
      stdout: '',
      stderr: '',
      stdoutBytes: 0,
      stderrBytes: 0,
      stdoutTruncated: false,
      stderrTruncated: false,
      durationMs: Date.now() - startedAt,
      resolvedCommand: resolved,
      error: redact(options.signal.reason instanceof Error ? options.signal.reason.message : 'Process cancelled'),
    });
  }

  const startupTimeoutMs = options.startupTimeoutMs !== undefined &&
    Number.isFinite(options.startupTimeoutMs) && options.startupTimeoutMs > 0
    ? options.startupTimeoutMs
    : DEFAULT_STARTUP_TIMEOUT_MS;
  const timeoutMs = options.timeoutMs !== undefined &&
    Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? options.timeoutMs
    : DEFAULT_TIMEOUT_MS;
  const stdout = new StreamCapture(
    options.capture ?? 'tail',
    options.tailBytes ?? DEFAULT_TAIL_BYTES,
    options.maxCaptureBytes ?? envPositiveInt('ARGUS_SUBPROCESS_MAX_CAPTURE_BYTES') ?? DEFAULT_MAX_CAPTURE_BYTES,
  );
  const stderr = new StreamCapture(
    options.capture ?? 'tail',
    options.tailBytes ?? DEFAULT_TAIL_BYTES,
    options.maxCaptureBytes ?? envPositiveInt('ARGUS_SUBPROCESS_MAX_CAPTURE_BYTES') ?? DEFAULT_MAX_CAPTURE_BYTES,
  );

  return new Promise((resolvePromise) => {
    let settled = false;
    let spawned = false;
    let timedOut = false;
    let startupTimedOut = false;
    let cancelled = false;
    let spawnError: Error | null = null;
    let code: number | null = null;
    let signal: NodeJS.Signals | null = null;
    let escalation: Promise<void> | undefined;

    const child = spawn(resolved, options.args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ['ignore', 'pipe', 'pipe'],
      // New process group so a deadline kills tool children (solc under
      // forge, compiler backends under slither) as well. Windows job
      // control is not available here; child-only kill is the fallback.
      detached: process.platform !== 'win32',
      windowsHide: true,
    });

    const finish = (status: TargetProcessStatus): void => {
      if (settled) return;
      settled = true;
      clearTimeout(startupTimer);
      clearTimeout(deadlineTimer);
      options.signal?.removeEventListener('abort', onAbort);
      const complete = (): void => resolvePromise({
        status,
        code,
        signal,
        stdout: redact(stdout.text()),
        stderr: redact(stderr.text()),
        stdoutBytes: stdout.total,
        stderrBytes: stderr.total,
        stdoutTruncated: stdout.truncated,
        stderrTruncated: stderr.truncated,
        durationMs: Date.now() - startedAt,
        resolvedCommand: resolved,
        error: spawnError ? redact(spawnError.message) : undefined,
      });
      // The caller may exit its process as soon as this promise resolves.
      // A closed leader's pipes do not establish that its group is gone.
      if (escalation) void escalation.then(complete);
      else complete();
    };

    const startupTimer = setTimeout(() => {
      startupTimedOut = true;
      killProcessGroup(child, 'SIGKILL');
    }, startupTimeoutMs);

    const terminate = (): void => {
      if (escalation) return;
      killProcessGroup(child, 'SIGTERM');
      // Keep escalation referenced and part of completion, even if the group
      // leader exits first and its same-group descendants ignore SIGTERM.
      escalation = new Promise((resolveEscalation) => setTimeout(() => {
        killProcessGroup(child, 'SIGKILL');
        resolveEscalation();
      }, 1_500));
    };
    const deadlineTimer = setTimeout(() => {
      timedOut = true;
      terminate();
    }, timeoutMs);

    const onAbort = (): void => {
      if (settled || cancelled || timedOut || startupTimedOut) return;
      cancelled = true;
      spawnError = new Error(
        options.signal?.reason instanceof Error
          ? options.signal.reason.message
          : 'Process cancelled',
      );
      terminate();
    };
    options.signal?.addEventListener('abort', onAbort, { once: true });
    // Close the small race between the pre-spawn aborted check and listener
    // installation.
    if (options.signal?.aborted) onAbort();

    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk));

    child.on('spawn', () => {
      spawned = true;
      clearTimeout(startupTimer);
    });

    child.on('error', (error) => {
      spawnError = error;
      // 'close' always follows a failed spawn on Node ≥ 15; finish there so
      // code/signal stay consistent. Kill defensively in case a partial
      // process exists.
      killProcessGroup(child, 'SIGKILL');
    });

    child.on('close', (closeCode, closeSignal) => {
      code = closeCode;
      signal = closeSignal;
      // The startup deadline takes precedence over a racing spawn error:
      // once the timer fired, the process definitionally failed to start
      // within budget, even if the 'error' event arrived afterwards.
      if (startupTimedOut) {
        finish('startup-timeout');
        return;
      }
      if (cancelled) {
        finish('cancelled');
        return;
      }
      if (spawnError && !spawned) {
        finish('spawn-error');
        return;
      }
      if (timedOut) {
        finish('timeout');
        return;
      }
      if (spawnError) {
        finish('spawn-error');
        return;
      }
      finish(closeCode === 0 ? 'ok' : 'failed');
    });
  });
}
