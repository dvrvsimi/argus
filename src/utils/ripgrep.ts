import { execFile, type ExecFileException } from 'child_process';
import { access } from 'fs/promises';
import { constants } from 'fs';

const MAX_BUFFER_SIZE = 20_000_000;
const DEFAULT_TIMEOUT_MS = 20_000;

let cachedRipgrepPath: Promise<string> | null = null;

async function resolveRipgrepPath(): Promise<string> {
  try {
    await access('/opt/homebrew/bin/rg', constants.X_OK);
    return '/opt/homebrew/bin/rg';
  } catch {}

  try {
    await access('/usr/local/bin/rg', constants.X_OK);
    return '/usr/local/bin/rg';
  } catch {}

  return 'rg';
}

export async function ripgrepCommand(): Promise<{
  rgPath: string;
  rgArgs: string[];
}> {
  if (!cachedRipgrepPath) {
    cachedRipgrepPath = resolveRipgrepPath();
  }

  return {
    rgPath: await cachedRipgrepPath,
    rgArgs: [],
  };
}

function isEagainError(stderr: string): boolean {
  return (
    stderr.includes('os error 11') ||
    stderr.includes('Resource temporarily unavailable')
  );
}

export class RipgrepTimeoutError extends Error {
  constructor(
    message: string,
    public readonly partialResults: string[],
  ) {
    super(message);
    this.name = 'RipgrepTimeoutError';
  }
}

function ripGrepRaw(
  rgPath: string,
  rgArgs: string[],
  args: string[],
  target: string | string[],
  abortSignal: AbortSignal,
  callback: (
    error: ExecFileException | null,
    stdout: string,
    stderr: string,
  ) => void,
  singleThread = false,
): void {
  const threadArgs = singleThread ? ['-j', '1'] : [];
  const targets = Array.isArray(target) ? target : [target];
  const fullArgs = [...rgArgs, ...threadArgs, ...args, ...targets];

  execFile(
    rgPath,
    fullArgs,
    {
      maxBuffer: MAX_BUFFER_SIZE,
      signal: abortSignal,
      timeout: DEFAULT_TIMEOUT_MS,
      killSignal: process.platform === 'win32' ? undefined : 'SIGKILL',
      windowsHide: true,
    },
    callback,
  );
}

export async function ripGrep(
  args: string[],
  target: string | string[],
  abortSignal: AbortSignal,
): Promise<string[]> {
  const { rgPath, rgArgs } = await ripgrepCommand();

  return new Promise((resolve, reject) => {
    const handleResult = (
      error: ExecFileException | null,
      stdout: string,
      stderr: string,
      isRetry: boolean,
    ): void => {
      if (!error) {
        resolve(
          stdout
            .trim()
            .split('\n')
            .map((line) => line.replace(/\r$/, ''))
            .filter(Boolean),
        );
        return;
      }

      if (error.code === 1) {
        resolve([]);
        return;
      }

      const criticalErrorCodes = new Set(['ENOENT', 'EACCES', 'EPERM']);
      if (criticalErrorCodes.has(String(error.code))) {
        reject(error);
        return;
      }

      if (!isRetry && isEagainError(stderr)) {
        ripGrepRaw(
          rgPath,
          rgArgs,
          args,
          target,
          abortSignal,
          (retryError, retryStdout, retryStderr) => {
            handleResult(retryError, retryStdout, retryStderr, true);
          },
          true,
        );
        return;
      }

      const isTimeout =
        error.signal === 'SIGTERM' ||
        error.signal === 'SIGKILL' ||
        error.code === 'ABORT_ERR';
      const isBufferOverflow =
        error.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER';

      let lines: string[] = [];
      if (stdout.trim().length > 0) {
        lines = stdout
          .trim()
          .split('\n')
          .map((line) => line.replace(/\r$/, ''))
          .filter(Boolean);

        if (lines.length > 0 && (isTimeout || isBufferOverflow)) {
          lines = lines.slice(0, -1);
        }
      }

      if (isTimeout && lines.length === 0) {
        reject(
          new RipgrepTimeoutError(
            'Ripgrep search timed out before any results were returned. Narrow the path or pattern and retry.',
            lines,
          ),
        );
        return;
      }

      resolve(lines);
    };

    ripGrepRaw(rgPath, rgArgs, args, target, abortSignal, (error, stdout, stderr) => {
      handleResult(error, stdout, stderr, false);
    });
  });
}

let cachedTypeGlobs: Promise<Map<string, string[]>> | null = null;

/**
 * Resolve ripgrep's `--type-list` into a type-name → glob-patterns map.
 * Used by the scoped file tools to apply `--type` filtering IN-PROCESS:
 * when ripgrep is given explicit file targets (scope-constrained search),
 * it does not apply type/glob filters to them, so the scoped Grep tool
 * filters the allowed candidate set itself. Cached process-wide.
 */
export function ripgrepTypeGlobs(): Promise<Map<string, string[]>> {
  if (!cachedTypeGlobs) {
    cachedTypeGlobs = (async () => {
      const { rgPath } = await ripgrepCommand();
      const stdout = await new Promise<string>((resolve, reject) => {
        execFile(
          rgPath,
          ['--type-list'],
          { maxBuffer: 5_000_000 },
          (error, out) => (error ? reject(error) : resolve(out)),
        );
      });
      const map = new Map<string, string[]>();
      for (const line of stdout.split('\n')) {
        const match = /^([^:]+):\s*(.+)$/.exec(line.trim());
        if (!match) continue;
        map.set(
          match[1],
          match[2].split(',').map((glob) => glob.trim()).filter(Boolean),
        );
      }
      return map;
    })();
  }
  return cachedTypeGlobs;
}
