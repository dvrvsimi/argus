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

import { sanitizedTargetEnvFor } from './child-env.js';
import { redactSecrets, SecretValue } from './secrets.js';
import type {
  TargetSandboxBackend,
  TargetSandboxRequest,
  TargetSandboxResult,
} from '../inspection/target-sandbox.js';
import { combineAbortSignals, throwIfAuditCancelled } from '../runtime/cancellation.js';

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
  /** True only when an explicit OS-sandbox backend was injected. */
  readonly sandboxAvailable: boolean;
  envFor(runner: TargetRunner, options?: TargetExecutionEnvOptions): NodeJS.ProcessEnv;
  /** Execute a fully bound target command. There is deliberately no direct-process fallback. */
  run(request: TargetSandboxRequest): Promise<TargetSandboxResult>;
  /** Redact every secret registered with this context from diagnostic text. */
  redact(text: string): string;
  /** Remove the context directory tree. Idempotent; safe in a `finally`. */
  dispose(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export interface TargetExecutionContextOptions {
  sandboxBackend?: TargetSandboxBackend;
  /** Audit-wide cancellation merged with every individual sandbox request. */
  signal?: AbortSignal;
}

export class TargetSandboxUnavailableError extends Error {
  readonly code = 'TARGET_SANDBOX_UNAVAILABLE';

  constructor() {
    super('Target execution sandbox is unavailable; refusing a direct subprocess fallback');
    this.name = 'TargetSandboxUnavailableError';
  }
}

// Host tool-state roots that sanitizedTargetEnv would otherwise allowlist
// through. These are configuration roots (roadmap §3.2): the audit context
// either redirects them per runner or leaves the tool to default under the
// redirected HOME. RUSTUP_HOME stays inherited — it holds the read-mostly
// toolchain installation needed to locate cargo/rustc, not credentials.
// FOUNDRY_DIR roots ~/.foundry, which includes keystores (wallets): it is
// never inherited and is redirected into the context for the foundry runner.
const HOST_CONFIG_ROOTS = [
  'CARGO_HOME',
  'CARGO_TARGET_DIR',
  'YARN_CACHE_FOLDER',
  'COREPACK_HOME',
  'PNPM_HOME',
  'FOUNDRY_DIR',
] as const;

const COMPILER_VERSION_PATTERN = /^[0-9][0-9A-Za-z.+-]*$/;

export async function createTargetExecutionContext(
  source: NodeJS.ProcessEnv = process.env,
  options: TargetExecutionContextOptions = {},
): Promise<TargetExecutionContext> {
  const root = await mkdtemp(join(tmpdir(), 'argus-exec-'));
  const homeDir = join(root, 'home');
  const tempDir = join(root, 'tmp');
  try {
    // mkdtemp already creates 0700 on POSIX; enforce explicitly so the context
    // is never group/world-readable regardless of platform defaults.
    await chmod(root, 0o700);
    await mkdir(homeDir, { mode: 0o700 });
    await mkdir(tempDir, { mode: 0o700 });
  } catch (error) {
    // Partial construction must not orphan the mkdtemp root.
    await rm(root, { recursive: true, force: true }).catch(() => {});
    throw error;
  }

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
    sandboxAvailable: options.sandboxBackend !== undefined,

    envFor(runner, options = {}) {
      if (disposed) {
        throw new Error('TargetExecutionContext is disposed; refusing to build a target environment');
      }
      const env = sanitizedTargetEnvFor(runner, {}, source, homeDir);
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
          // Foundry's config/cache roots are redirected INTO the audit
          // context (never host-inherited): FOUNDRY_DIR holds ~/.foundry,
          // which includes keystores (wallets) on a host install. The
          // selected fork RPC URL is the one sanctioned secret channel:
          // foundry.toml references ${RPC_URL}.
          env.FOUNDRY_DIR = ensureDir(join(homeDir, 'foundry'));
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

    async run(request) {
      if (disposed) {
        throw new Error('TargetExecutionContext is disposed; refusing target execution');
      }
      if (!options.sandboxBackend) throw new TargetSandboxUnavailableError();
      const signal = combineAbortSignals(options.signal, request.signal);
      throwIfAuditCancelled(signal);
      const env = request.env ?? (request.runner === 'synthetic'
        ? sanitizedTargetEnvFor('npm', {}, source, homeDir)
        : context.envFor(request.runner));
      let result: TargetSandboxResult;
      try {
        result = await options.sandboxBackend.run({ ...request, env, signal });
      } catch (error) {
        // Normalize backend AbortError/DOMException failures into the audit's
        // typed cancellation so optional analyzer catches cannot downgrade it.
        throwIfAuditCancelled(signal);
        throw error;
      }
      throwIfAuditCancelled(signal);
      return result;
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
