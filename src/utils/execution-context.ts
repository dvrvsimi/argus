/**
 * Audit-scoped target execution context (roadmap §3.1/§3.2).
 *
 * One context per audit, created with `mkdtemp` (mode 0700) and disposed in
 * the orchestrator's `finally`. It replaces the shared, predictable per-UID
 * temporary home and gives every target-affected subprocess an environment
 * that:
 *
 *   - starts from the child-env allowlist (ambient secrets denied by default);
 *   - redirects HOME/scratch space and writable tool homes/caches
 *     (CARGO_HOME, npm cache, …) into the audit context;
 *   - never inherits credential-bearing configuration roots (cloud profiles,
 *     wallets, git credential helpers, proxies, SSH agents, npm/yarn auth
 *     config) — they are outside the allowlist or explicitly stripped here;
 *   - admits the selected RPC URL only via the typed `rpcUrl` option, which
 *     registers the secret for redaction ({@link TargetExecutionContext.redact}).
 */

import { chmod, mkdir, mkdtemp, rm } from 'node:fs/promises';
import { mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { sanitizedTargetEnv } from './child-env.js';
import { redactSecrets, SecretValue } from './secrets.js';

export type TargetRunner = 'foundry' | 'slither' | 'cargo' | 'npm' | 'anchor';

export interface TargetExecutionEnvOptions {
  /** Selected fork RPC URL; reaches ONLY the foundry fork subprocess env. */
  rpcUrl?: SecretValue;
  /** Pinned compiler version (solc-select compatible, e.g. "0.8.24"). */
  compilerVersion?: string;
}

export interface TargetExecutionContext extends AsyncDisposable {
  /** Per-audit HOME for target subprocesses (mode 0700). */
  readonly homeDir: string;
  /** Per-audit scratch directory (TMPDIR/TMP/TEMP) for target subprocesses. */
  readonly tempDir: string;
  envFor(runner: TargetRunner, options?: TargetExecutionEnvOptions): NodeJS.ProcessEnv;
  /** Redact every secret registered with this context from diagnostic text. */
  redact(text: string): string;
  /** Remove the context directory tree. Idempotent; safe in a `finally`. */
  dispose(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

// Host tool-state roots that sanitizedTargetEnv would otherwise allowlist
// through. These are configuration roots (roadmap §3.2): the audit context
// either redirects them per runner or leaves the tool to default under the
// redirected HOME. RUSTUP_HOME stays inherited — it holds the read-mostly
// toolchain installation needed to locate cargo/rustc, not credentials.
const HOST_CONFIG_ROOTS = [
  'CARGO_HOME',
  'CARGO_TARGET_DIR',
  'YARN_CACHE_FOLDER',
  'COREPACK_HOME',
  'PNPM_HOME',
] as const;

const COMPILER_VERSION_PATTERN = /^[0-9][0-9A-Za-z.+-]*$/;

export async function createTargetExecutionContext(
  source: NodeJS.ProcessEnv = process.env,
): Promise<TargetExecutionContext> {
  const root = await mkdtemp(join(tmpdir(), 'argus-exec-'));
  // mkdtemp already creates 0700 on POSIX; enforce explicitly so the context
  // is never group/world-readable regardless of platform defaults.
  await chmod(root, 0o700);
  const homeDir = join(root, 'home');
  const tempDir = join(root, 'tmp');
  await mkdir(homeDir, { mode: 0o700 });
  await mkdir(tempDir, { mode: 0o700 });

  // Raw secret values registered via envFor options; used only for redaction.
  const secrets: string[] = [];
  let disposed = false;

  const ensureDir = (path: string): string => {
    mkdirSync(path, { recursive: true, mode: 0o700 });
    return path;
  };

  const context: TargetExecutionContext = {
    homeDir,
    tempDir,

    envFor(runner, options = {}) {
      if (disposed) {
        throw new Error('TargetExecutionContext is disposed; refusing to build a target environment');
      }
      const env = sanitizedTargetEnv({}, source, homeDir);
      // Scratch space is per-audit so target-controlled builds cannot
      // predict or share temp paths with other processes of this UID.
      env.TMPDIR = tempDir;
      env.TMP = tempDir;
      env.TEMP = tempDir;
      for (const name of HOST_CONFIG_ROOTS) delete env[name];

      if (options.compilerVersion !== undefined) {
        if (!COMPILER_VERSION_PATTERN.test(options.compilerVersion)) {
          throw new Error(`Invalid compiler version for target environment: ${JSON.stringify(options.compilerVersion)}`);
        }
        env.SOLC_VERSION = options.compilerVersion;
      }

      switch (runner) {
        case 'foundry':
          // Foundry's config/cache roots live under the redirected HOME
          // (~/.foundry, ~/.svm). The selected fork RPC URL is the one
          // sanctioned secret channel: foundry.toml references ${RPC_URL}.
          if (options.rpcUrl) {
            env.RPC_URL = options.rpcUrl.expose();
            secrets.push(options.rpcUrl.expose());
          }
          break;
        case 'slither':
          // crytic-compile/solc-select resolve under the redirected HOME;
          // compilerVersion pins SOLC_VERSION for host-compatible extraction.
          break;
        case 'cargo':
        case 'anchor':
          // Registry credentials in the host CARGO_HOME must never reach
          // target builds; anchor builds go through cargo and keeps its
          // Solana CLI config under the redirected HOME.
          env.CARGO_HOME = ensureDir(join(homeDir, 'cargo'));
          env.CARGO_TARGET_DIR = ensureDir(join(tempDir, 'cargo-target'));
          break;
        case 'npm':
          env.npm_config_cache = ensureDir(join(tempDir, 'npm-cache'));
          env.COREPACK_HOME = ensureDir(join(tempDir, 'corepack'));
          break;
      }
      return env;
    },

    redact(text) {
      return redactSecrets(text, secrets);
    },

    async dispose() {
      if (disposed) return;
      disposed = true;
      await rm(root, { recursive: true, force: true });
    },

    [Symbol.asyncDispose]() {
      return context.dispose();
    },
  };

  return context;
}
