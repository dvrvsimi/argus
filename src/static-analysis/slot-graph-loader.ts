/**
 * Loads a SlotGraphArtifact for a given repo path.
 *
 * Strategy:
 *   1. Compute a cache key from source/config bytes, scope, toolchain, and script hash.
 *   2. If a cached artifact exists, return it.
 *   3. Otherwise spawn `python3 scripts/slither-slot-graph.py <repo>` and
 *      cache the result.
 *
 * Slither-not-installed is non-fatal — the loader returns `null` and the
 * caller falls back to the existing chain-hunter / relational-graph path.
 */

import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { mkdtemp, readFile, readdir, realpath, rm, writeFile, stat } from 'node:fs/promises';
import { dirname, isAbsolute, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  isSupportedSchemaVersion,
  type SlotGraphArtifact,
} from './slot-graph-types.js';
import { mergeSlotGraphs, type CrossTreeOptions } from './cross-tree-slot-graph.js';
import { runtimePath } from '../runtime/paths.js';
import {
  isRuntimeArtifactPath,
  readContainedTextFile,
} from '../context/scope-resolver.js';
import { extractSolidityImportSpecifiers } from '../context/source-imports.js';
import { writeFileAtomically } from '../utils/atomic-file.js';
import { sanitizedTargetEnvFor } from '../utils/child-env.js';
import { envPositiveInt } from '../utils/env.js';
import { runTargetProcess, type TargetProcessResult } from '../utils/subprocess.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';

const SCRIPT_REL_PATH = 'scripts/slither-slot-graph.py';
const PROBE_REL_PATH = 'scripts/slither-api-probe.py';
const DEFAULT_STATIC_PROBE_TIMEOUT_MS = 10_000;
const MAX_CACHE_SOURCE_BYTES = 4 * 1024 * 1024;

export type SandboxedProcessInvoker = (request: {
  command: string;
  args: readonly string[];
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  timeoutMs?: number;
  capture?: 'tail' | 'full';
  maxCaptureBytes?: number;
  signal?: AbortSignal;
}) => Promise<TargetProcessResult & { sandboxOutputRoot?: string }>;

async function invokeProcess(
  request: Parameters<typeof runTargetProcess>[0],
  invoker?: SandboxedProcessInvoker,
): Promise<TargetProcessResult> {
  return invoker ? invoker(request) : runTargetProcess(request);
}

/** Timeout shared by lightweight host-tool version/static probes. */
export function staticProbeTimeoutMs(): number {
  return envPositiveInt('ARGUS_STATIC_PROBE_TIMEOUT_MS') ?? DEFAULT_STATIC_PROBE_TIMEOUT_MS;
}

/** Environment for lightweight toolchain version probes (roadmap §3.3). */
function versionProbeEnv(executionContext?: TargetExecutionContext): NodeJS.ProcessEnv {
  return executionContext?.envFor('slither') ?? sanitizedTargetEnvFor('slither');
}

/**
 * Auto-detect a Python binary that has slither importable.
 *
 * Slither is most cleanly installed via pipx, which creates a venv at
 * `~/.local/pipx/venvs/slither-analyzer/bin/python`. The system
 * `python3` typically doesn't see slither because PEP 668 blocks
 * system-Python pip installs on Homebrew. We try the pipx path first,
 * then fall back to `python3`.
 *
 * Override explicitly via the `pythonBin` option or
 * `ARGUS_SLOT_GRAPH_PYTHON` env var.
 */
export async function detectPythonBin(explicit?: string): Promise<string> {
  if (explicit) return explicit;
  const fromEnv = process.env.ARGUS_SLOT_GRAPH_PYTHON;
  if (fromEnv) return fromEnv;
  const candidates = [
    resolve(homedir(), '.local', 'pipx', 'venvs', 'slither-analyzer', 'bin', 'python'),
    resolve(homedir(), '.local', 'pipx', 'venvs', 'slither-analyzer', 'bin', 'python3'),
  ];
  for (const c of candidates) {
    try {
      await stat(c);
      return c;
    } catch {
      // not present, try next
    }
  }
  return 'python3';
}

/** Resolve the absolute path to a script under scripts/.
 *
 * Mirrors the prompt-loader trick in `src/agents/coordinator.ts:333-342`:
 * when running from `dist/`, walk up to the source-root sibling so the
 * script ships alongside the source tree, not duplicated under dist. */
export function resolveScriptPath(relPath: string = SCRIPT_REL_PATH): string {
  let baseDir = dirname(fileURLToPath(import.meta.url));
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/static-analysis\b/, '/src/static-analysis');
  }
  // baseDir is .../src/static-analysis — scripts live at .../scripts/...
  return resolve(baseDir, '..', '..', relPath);
}

/** Best-effort active solc version. Returns 'unknown' when solc isn't on
 * PATH (the artifact diagnostics will surface the miss). Roadmap §3.3:
 * runs through runTargetProcess (absolute resolution, deadline, bounded
 * output, allowlisted env) instead of raw execFile with the ambient env. */
export async function detectSolcVersion(executionContext?: TargetExecutionContext, invoker?: SandboxedProcessInvoker): Promise<string> {
  const probe = await invokeProcess({
    command: 'solc',
    args: ['--version'],
    env: versionProbeEnv(executionContext),
    timeoutMs: staticProbeTimeoutMs(),
  }, invoker);
  if (probe.status !== 'ok') return 'unknown';
  const m = probe.stdout.match(/Version:\s*([^\s]+)/);
  return m ? m[1] : 'unknown';
}

/** Cached host-compatible SOLC_VERSION (or '' when none can be resolved).
 * Module-scoped so we probe solc-select once per process. */
let hostSolcVersionCache: { mode: 'host' | 'sandbox'; value: string } | null = null;

/** Test-only: reset the process-level solc-version cache so a test can
 * exercise resolveHostSolcVersion under different env/host conditions. */
export function __resetHostSolcVersionCacheForTests(): void {
  hostSolcVersionCache = null;
}

/** Parse a semver-ish "X.Y.Z" string into a comparable tuple. */
function parseSolcVersion(v: string): [number, number, number] | null {
  const m = v.match(/(\d+)\.(\d+)\.(\d+)/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

/**
 * Resolve a solc version that is RUNNABLE on this host and inject it via
 * SOLC_VERSION so crytic-compile doesn't fall back to an incompatible
 * active solc-select global.
 *
 * Root cause this guards (Polymarket run, macOS arm64): the solc-select
 * global was 0.5.10. crytic-compile shells out to the `solc` shim, which
 * calls solc-select's `halt_incompatible_system` — "solc binaries previous
 * to 0.8.5 for macOS are Intel-only. Please install Rosetta." — and dies
 * before any version switch, killing both the API probe and the extractor.
 *
 * Fix: enumerate installed solc-select versions, drop the ones this host
 * can't execute (macOS arm64 ⇒ require >= 0.8.5), and pin SOLC_VERSION to
 * the highest survivor. Fully protocol-agnostic — it's about the host
 * toolchain, not any protocol's pragma. Honors an explicit operator
 * SOLC_VERSION / ARGUS_SLOT_GRAPH_SOLC override.
 *
 * Returns '' when nothing usable is found (callers then leave the env
 * untouched and let crytic-compile auto-resolve / fail as before).
 */
export async function resolveHostSolcVersion(executionContext?: TargetExecutionContext, invoker?: SandboxedProcessInvoker): Promise<string> {
  const mode = invoker ? 'sandbox' : 'host';
  if (hostSolcVersionCache?.mode === mode) return hostSolcVersionCache.value;
  const override = process.env.ARGUS_SLOT_GRAPH_SOLC || process.env.SOLC_VERSION;
  if (override) {
    hostSolcVersionCache = { mode, value: override };
    return override;
  }

  // A sealed analyzer manifest supplies the exact compiler executable. Do not
  // invoke solc-select in that mode: its launcher has a separate Python
  // environment and writes host-level state before it can report versions.
  if (invoker) {
    const probe = await invokeProcess({
      command: 'solc',
      args: ['--version'],
      env: versionProbeEnv(executionContext),
      timeoutMs: staticProbeTimeoutMs(),
    }, invoker);
    const match = probe.status === 'ok' ? probe.stdout.match(/Version:\s*([^\s]+)/) : null;
    hostSolcVersionCache = { mode, value: match?.[1] ?? '' };
    return hostSolcVersionCache.value;
  }

  // macOS on Apple Silicon can't run solc < 0.8.5 (Intel-only, needs
  // Rosetta). Everywhere else, assume every installed version runs.
  const isMacArm = process.platform === 'darwin' && process.arch === 'arm64';
  const minRunnable: [number, number, number] | null = isMacArm ? [0, 8, 5] : null;

  let installed: string[] = [];
  const probe = await invokeProcess({
    command: 'solc-select',
    args: ['versions'],
    env: versionProbeEnv(executionContext),
    timeoutMs: staticProbeTimeoutMs(),
  }, invoker);
  if (probe.status !== 'ok') {
    hostSolcVersionCache = { mode, value: '' };
    return '';
  }
  installed = probe.stdout
    .split('\n')
    .map((line) => line.trim())
    // Lines look like "0.8.34 (current, set by ...)" or just "0.8.0".
    .map((line) => line.replace(/\s*\(.*\)\s*$/, '').trim())
    .filter(Boolean);

  const runnable = installed
    .map((v) => ({ raw: v, parsed: parseSolcVersion(v) }))
    .filter((e): e is { raw: string; parsed: [number, number, number] } => e.parsed !== null)
    .filter((e) => {
      if (!minRunnable) return true;
      const [a, b, c] = e.parsed;
      const [x, y, z] = minRunnable;
      return a > x || (a === x && (b > y || (b === y && c >= z)));
    })
    .sort((p, q) => {
      for (let i = 0; i < 3; i++) {
        if (p.parsed[i] !== q.parsed[i]) return q.parsed[i] - p.parsed[i];
      }
      return 0;
    });

  hostSolcVersionCache = { mode, value: runnable.length > 0 ? runnable[0].raw : '' };
  return hostSolcVersionCache.value;
}

/** Build the child-process env with a host-compatible SOLC_VERSION pinned
 * when one is resolvable. Leaves the env untouched otherwise. With an audit
 * execution context (roadmap §3.1), the slither runner gets the per-audit
 * home and scratch dirs instead of the shared per-UID home. */
export async function buildSlitherEnv(
  executionContext?: TargetExecutionContext,
  invoker?: SandboxedProcessInvoker,
): Promise<NodeJS.ProcessEnv> {
  const solc = await resolveHostSolcVersion(executionContext, invoker);
  if (executionContext) {
    return executionContext.envFor('slither', { compilerVersion: solc || undefined });
  }
  return sanitizedTargetEnvFor('slither', solc ? { SOLC_VERSION: solc } : {});
}

/** Best-effort slither version via `slither --version` (roadmap §3.3:
 * hardened runner, allowlisted env, deadline — not raw execFile). */
export async function detectSlitherVersion(
  pythonBin: string,
  executionContext?: TargetExecutionContext,
  invoker?: SandboxedProcessInvoker,
): Promise<string> {
  if (invoker) {
    const probe = await invokeProcess({
      command: pythonBin,
      args: ['-m', 'slither', '--version'],
      env: versionProbeEnv(executionContext),
      timeoutMs: staticProbeTimeoutMs(),
    }, invoker);
    return probe.status === 'ok' ? probe.stdout.trim() || 'unknown' : 'unknown';
  }
  // Try the venv-shipped slither script first; fall back to standalone.
  const candidates = [
    resolve(dirname(pythonBin), 'slither'),
    'slither',
  ];
  for (const bin of candidates) {
    const probe = await invokeProcess({
      command: bin,
      args: ['--version'],
      env: versionProbeEnv(executionContext),
      timeoutMs: staticProbeTimeoutMs(),
    }, invoker);
    if (probe.status !== 'ok') continue;
    const trimmed = probe.stdout.trim();
    if (trimmed) return trimmed;
  }
  return 'unknown';
}

/** Cached probe result keyed by (pythonBin, slitherVersion). Module-
 * scoped so a single process running multiple audits doesn't re-run the
 * probe per audit — it's a constant for a given install. */
const probeCache = new Map<string, ApiProbeReport>();

export interface ApiProbeAssertion {
  id: string;
  description: string;
  passed: boolean;
  detail: string;
}

export interface ApiProbeReport {
  ok: boolean;
  slitherVersion: string;
  solcVersion: string;
  fatal: string;
  assertions: ApiProbeAssertion[];
}

/** Run the slither API probe and cache the result. The probe asserts
 * every slither attribute/method/type the extractor reads against a
 * fixture engineered to exercise each shape. A failing probe MUST short-
 * circuit the extractor — last session's silent `inline_asm = None`
 * regression is exactly the class of bug this catches.
 *
 * Roadmap §3.3: the probe now runs under a hard deadline (previously it had
 * none, so a hung slither install would hang the audit) with bounded,
 * process-group-killed execution. */
export async function runApiProbe(
  pythonBin: string,
  executionContext?: TargetExecutionContext,
  invoker?: SandboxedProcessInvoker,
): Promise<ApiProbeReport> {
  const slitherVer = await detectSlitherVersion(pythonBin, executionContext, invoker);
  const cacheKey = `${pythonBin}::${slitherVer}`;
  const cached = probeCache.get(cacheKey);
  if (cached) return cached;

  const probePath = resolveScriptPath(PROBE_REL_PATH);
  try {
    await stat(probePath);
  } catch {
    const report: ApiProbeReport = {
      ok: false,
      slitherVersion: slitherVer,
      solcVersion: await detectSolcVersion(executionContext, invoker),
      fatal: `probe script not found at ${probePath}`,
      assertions: [],
    };
    probeCache.set(cacheKey, report);
    return report;
  }

  const probeEnv = await buildSlitherEnv(executionContext, invoker);
  const probe = await invokeProcess({
    command: pythonBin,
    args: [probePath, '--json'],
    env: probeEnv,
    timeoutMs: 60_000,
    capture: 'full',
    maxCaptureBytes: 8 * 1024 * 1024,
  }, invoker);
  let report: ApiProbeReport;
  if (probe.status === 'spawn-error' || probe.status === 'startup-timeout') {
    report = {
      ok: false,
      slitherVersion: slitherVer,
      solcVersion: 'unknown',
      fatal: `failed to spawn probe: ${probe.error ?? probe.status}`,
      assertions: [],
    };
  } else if (probe.status === 'timeout') {
    report = {
      ok: false,
      slitherVersion: slitherVer,
      solcVersion: 'unknown',
      fatal: 'probe exceeded 60s deadline',
      assertions: [],
    };
  } else {
    try {
      const parsed = JSON.parse(probe.stdout) as {
        ok?: boolean;
        slither_version?: string;
        solc_version?: string;
        fatal?: string;
        assertions?: ApiProbeAssertion[];
      };
      report = {
        ok: !!parsed.ok,
        slitherVersion: parsed.slither_version ?? slitherVer,
        solcVersion: parsed.solc_version ?? 'unknown',
        fatal: [
          parsed.fatal ?? (probe.code === 0 ? '' : `probe exit ${probe.code}`),
          ...(parsed.fatal && probe.stderr.trim()
            ? [`compiler diagnostic: ${probe.stderr.trim().slice(-1_200)}`]
            : []),
        ].filter(Boolean).join('\n'),
        assertions: parsed.assertions ?? [],
      };
    } catch {
      report = {
        ok: false,
        slitherVersion: slitherVer,
        solcVersion: 'unknown',
        fatal: `probe output not parseable (exit ${probe.code}); stderr: ${probe.stderr.slice(0, 400)}`,
        assertions: [],
      };
    }
  }
  probeCache.set(cacheKey, report);
  return report;
}

export interface LoadOptions {
  repoPath: string;
  scopeGlobs?: string[];
  /** Exact list of repo-relative file paths to include. Overrides
   * scopeGlobs when set — strict allow-list, written to a scope file
   * the Python extractor reads. */
  scopeFiles?: readonly string[];
  /** Cache directory. Defaults to the Argus runtime cache, outside the target repo. */
  cacheDir?: string;
  /** When true, ignore an existing cache entry and re-extract. */
  forceRefresh?: boolean;
  /** Python interpreter. When omitted the loader auto-detects pipx-
   * installed slither's venv python, then falls back to `python3`. */
  pythonBin?: string;
  /** Hard timeout for the extraction process in ms. Default 10 minutes. */
  timeoutMs?: number;
  /** Tests use this to bypass the API probe (probe shells out to slither
   * which the fake-extractor tests don't need). Never set in production
   * code paths — the probe is the central guarantee against silent
   * slither-API regressions. */
  skipApiProbe?: boolean;
  /** Audit-scoped execution context (roadmap §3.1): the extractor and probe
   * run with the per-audit home/scratch dirs when provided. */
  executionContext?: TargetExecutionContext;
  /** Required for production analyzer execution; tests may omit it for synthetic failures. */
  sandboxInvoker?: SandboxedProcessInvoker;
  /** Identity of the pinned analyzer runtime; included in cache keys. */
  sandboxIdentity?: string;
  /** Project-relative analyzer paths mapped back to audited target paths. */
  scopePathMappings?: ReadonlyArray<{ targetPrefix: string; projectPrefix: string }>;
  /** Containment boundary for compilation dependencies. Multi-tree loads set
   * this to the parent audit root so sibling remappings can join cache identity. */
  dependencyBoundary?: string;
}

export interface LoadResult {
  artifact: SlotGraphArtifact;
  /** True when the artifact came from the cache (no slither run). */
  cacheHit: boolean;
  /** Wall-clock of the extraction or cache load in ms. */
  extractionMs: number;
}

export interface LoadFailure {
  reason:
    | 'slither-not-installed'
    | 'extractor-failed'
    | 'invalid-artifact'
    | 'invalid-scope'
    | 'timeout'
    | 'api-probe-failed';
  detail: string;
  /** When the reason is `extractor-failed`, the raw stderr from the script. */
  stderr?: string;
  /** When the reason is `api-probe-failed`, the probe report so callers can
   * surface the specific assertion that broke and which slither version
   * shipped the regression. */
  probeReport?: ApiProbeReport;
}

/** Top-level result type: either an artifact (with cache flag) or a
 * structured failure. Callers can fall back without try/catch noise. */
export type LoaderOutcome =
  | { ok: true; result: LoadResult }
  | { ok: false; failure: LoadFailure };

/** Normalize a strict scope entry and reject anything outside the repository. */
export function normalizeRepoRelativeScopeFile(repoPath: string, value: string): string | null {
  if (!value || value.includes('\0') || isAbsolute(value)) return null;
  const normalized = toPosix(value);
  const root = resolve(repoPath);
  const candidate = resolve(root, normalized);
  const fromRoot = relative(root, candidate);
  if (!fromRoot || fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot)) {
    return null;
  }
  const repoRelative = toPosix(fromRoot);
  return isRuntimeArtifactPath(repoRelative) ? null : repoRelative;
}

function normalizedScopeFiles(opts: LoadOptions): { files?: string[]; invalid: string[] } {
  if (!opts.scopeFiles) return { files: undefined, invalid: [] };
  const files: string[] = [];
  const invalid: string[] = [];
  for (const value of opts.scopeFiles) {
    const normalized = normalizeRepoRelativeScopeFile(opts.repoPath, value);
    if (normalized) files.push(normalized);
    else invalid.push(value);
  }
  return { files: [...new Set(files)], invalid };
}

/** Reject existing scope paths that resolve through symlinks outside the repo. */
export async function validateRepoScopeFiles(
  repoPath: string,
  values: readonly string[] | undefined,
): Promise<{ files?: string[]; invalid: string[] }> {
  const lexical = normalizedScopeFiles({ repoPath, scopeFiles: values });
  if (!lexical.files || lexical.invalid.length > 0) return lexical;

  const invalid = [...lexical.invalid];
  let rootReal: string;
  try {
    rootReal = await realpath(repoPath);
  } catch {
    return { files: lexical.files, invalid };
  }

  for (const file of lexical.files) {
    try {
      const candidateReal = await realpath(resolve(repoPath, file));
      const fromRoot = relative(rootReal, candidateReal);
      const outside = fromRoot === '..' || fromRoot.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(fromRoot);
      const candidateStat = await stat(candidateReal);
      if (outside || !candidateStat.isFile()) invalid.push(file);
    } catch (error) {
      // A missing scope path cannot be read or escape containment. Preserve it
      // so callers receive the extractor's ordinary missing-source diagnostic.
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') invalid.push(file);
    }
  }
  return { files: lexical.files, invalid: [...new Set(invalid)] };
}

interface CacheSourceInput {
  id: string;
  fingerprint: string;
}

async function sourceInputsForCache(
  opts: LoadOptions,
): Promise<{ inputs: CacheSourceInput[]; cacheSafe: boolean }> {
  const sourceCandidates: string[] = [];
  const walk = async (absDir: string, relDir: string): Promise<void> => {
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (
          entry.name.startsWith('.') ||
          NON_SOURCE_SUBTREE_DIRS.has(entry.name) ||
          isRuntimeArtifactPath(rel)
        ) continue;
        await walk(resolve(absDir, entry.name), rel);
      } else if (entry.isFile() && /\.sol$/i.test(entry.name)) {
        sourceCandidates.push(resolve(absDir, entry.name));
      }
    }
  };
  if (opts.scopeFiles && opts.scopeFiles.length > 0) {
    sourceCandidates.push(...opts.scopeFiles.map((file) => resolve(opts.repoPath, file)));
  } else {
    await walk(opts.repoPath, '');
  }

  const boundary = resolve(opts.dependencyBoundary ?? opts.repoPath);
  const boundaryReal = await realpath(boundary).catch(() => boundary);
  const remappings = await loadCacheRemappings(opts.repoPath);
  const queue = [...sourceCandidates];
  const seenRealPaths = new Set<string>();
  const inputs: CacheSourceInput[] = [];
  let cacheSafe = true;

  while (queue.length > 0) {
    const candidate = queue.shift()!;
    let candidateReal: string;
    try {
      candidateReal = await realpath(candidate);
      const info = await stat(candidateReal);
      if (!info.isFile()) continue;
    } catch {
      const missingId = toPosix(relative(boundary, candidate));
      inputs.push({ id: missingId, fingerprint: '<missing>' });
      continue;
    }
    const fromBoundary = relative(boundaryReal, candidateReal);
    if (
      !fromBoundary ||
      fromBoundary === '..' ||
      fromBoundary.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) ||
      isAbsolute(fromBoundary) ||
      isRuntimeArtifactPath(fromBoundary)
    ) continue;
    if (seenRealPaths.has(candidateReal)) continue;
    seenRealPaths.add(candidateReal);

    const sourceRead = await readContainedTextFile(boundaryReal, toPosix(fromBoundary), {
      maxBytes: MAX_CACHE_SOURCE_BYTES,
      allowContainedSymlinks: true,
    });
    if (!sourceRead.ok) {
      // Never reuse or persist a cache entry whose full source/dependency
      // corpus could not be content-hashed. Extraction may still proceed.
      cacheSafe = false;
      inputs.push({
        id: toPosix(fromBoundary),
        fingerprint: `<${sourceRead.reason}:${sourceRead.size ?? 'unknown'}>`,
      });
      continue;
    }
    inputs.push({ id: toPosix(fromBoundary), fingerprint: sourceRead.sha256 });
    for (const specifier of extractSolidityImportSpecifiers(sourceRead.content)) {
      const dependency = await resolveCacheImport(
        specifier,
        candidateReal,
        opts.repoPath,
        boundaryReal,
        remappings,
      );
      if (dependency && !seenRealPaths.has(dependency)) queue.push(dependency);
    }
  }

  return { inputs: inputs.sort((a, b) => a.id.localeCompare(b.id)), cacheSafe };
}

async function loadCacheRemappings(repoPath: string): Promise<Array<{ from: string; to: string }>> {
  const remappings: Array<{ from: string; to: string }> = [];
  const add = (raw: string): void => {
    const value = raw.trim();
    const separator = value.indexOf('=');
    if (!value || value.startsWith('#') || separator <= 0) return;
    remappings.push({ from: value.slice(0, separator), to: value.slice(separator + 1) });
  };
  const text = await readContainedTextFile(repoPath, 'remappings.txt', { maxBytes: 1024 * 1024 });
  if (text.ok) text.content.split('\n').forEach(add);
  const foundry = await readContainedTextFile(repoPath, 'foundry.toml', { maxBytes: 1024 * 1024 });
  if (foundry.ok) {
    for (const array of foundry.content.matchAll(/\bremappings\s*=\s*\[([\s\S]*?)\]/g)) {
      for (const value of array[1].matchAll(/(["'])(.*?)\1/g)) add(value[2]);
    }
  }
  return remappings.sort((a, b) => b.from.length - a.from.length);
}

async function resolveCacheImport(
  specifier: string,
  importingFile: string,
  repoPath: string,
  boundaryReal: string,
  remappings: Array<{ from: string; to: string }>,
): Promise<string | null> {
  const candidates: string[] = [];
  if (specifier.startsWith('.')) {
    candidates.push(resolve(dirname(importingFile), specifier));
  } else {
    const remapping = remappings.find((entry) => specifier.startsWith(entry.from));
    if (remapping) {
      candidates.push(resolve(repoPath, remapping.to, specifier.slice(remapping.from.length)));
    }
    candidates.push(
      resolve(repoPath, specifier),
      resolve(repoPath, 'node_modules', specifier),
      resolve(repoPath, 'lib', specifier),
    );
  }

  for (const candidate of candidates) {
    try {
      const candidateReal = await realpath(candidate);
      const fromBoundary = relative(boundaryReal, candidateReal);
      if (
        !fromBoundary ||
        fromBoundary === '..' ||
        fromBoundary.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) ||
        isAbsolute(fromBoundary) ||
        isRuntimeArtifactPath(fromBoundary)
      ) continue;
      if ((await stat(candidateReal)).isFile()) return candidateReal;
    } catch {
      // Try the next resolution strategy.
    }
  }
  return null;
}

/** Compute the stable cache key for a (repo, source, scope, toolchain) tuple.
 *
 * Includes:
 *   - Repo path + scope (globs + scopeFiles set)
 *   - Every scoped Solidity source byte
 *   - Compiler/build configuration bytes that can change resolution
 *   - Extractor script bytes (hand-edit invalidates cache)
 *   - Slither version (different slither = potentially different IR shape)
 *   - Active solc version (different solc = different node positions /
 *     potentially different compilation result)
 *
 * Slither and solc versions are detected once per loadSlotGraph call and
 * threaded through here, so the same key is reproducible across runs as
 * long as the toolchain is stable.
 */
async function computeCacheKey(
  opts: LoadOptions,
  scriptPath: string,
  slitherVersion: string,
  solcVersion: string,
): Promise<{ key: string; cacheSafe: boolean }> {
  const h = createHash('sha256');
  h.update('argus-slot-graph-v2');
  h.update('\0');
  h.update(opts.repoPath);
  h.update('\0');
  for (const g of (opts.scopeGlobs ?? []).slice().sort()) {
    h.update(g);
    h.update('|');
  }
  h.update('\0scope-files\0');
  const sourceInputs = await sourceInputsForCache(opts);
  for (const source of sourceInputs.inputs) {
    h.update(source.id);
    h.update('\0');
    h.update(source.fingerprint);
    h.update('\0');
  }
  h.update('\0build-config\0');
  for (const config of ['foundry.toml', 'remappings.txt', 'hardhat.config.ts', 'hardhat.config.js', 'package.json']) {
    h.update(config);
    h.update('\0');
    const configRead = await readContainedTextFile(opts.repoPath, config, { maxBytes: 2 * 1024 * 1024 });
    h.update(configRead.ok ? configRead.content : `<${configRead.reason}>`);
    h.update('\0');
  }
  h.update('\0toolchain\0');
  h.update(slitherVersion);
  h.update('|');
  h.update(solcVersion);
  h.update('|');
  h.update(opts.sandboxIdentity ?? 'unsealed');
  h.update('|');
  h.update(JSON.stringify(opts.scopePathMappings ?? []));
  try {
    const scriptBytes = await readFile(scriptPath);
    h.update(scriptBytes);
  } catch {
    // Missing script falls through to spawn() which will surface the error.
  }
  return { key: h.digest('hex').slice(0, 24), cacheSafe: sourceInputs.cacheSafe };
}

function cachePath(opts: LoadOptions, key: string): string {
  const root = opts.cacheDir ?? runtimePath('cache', 'slot-graph');
  return resolve(root, `artifact-${key}.json`);
}

async function readCache(path: string): Promise<SlotGraphArtifact | null> {
  try {
    const buf = await readFile(path, 'utf-8');
    const parsed = JSON.parse(buf) as unknown;
    if (!isValidArtifact(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}

/** Structural validation of an artifact loaded from cache or extractor.
 * Returns true ONLY for schemaVersion 2.0 with all required fields. */
export function isValidArtifact(value: unknown): value is SlotGraphArtifact {
  if (!value || typeof value !== 'object') return false;
  const v = value as Record<string, unknown>;
  if (!isSupportedSchemaVersion(v.schemaVersion)) return false;
  if (typeof v.generatedAt !== 'string') return false;
  if (typeof v.repoPath !== 'string') return false;
  if (typeof v.slitherVersion !== 'string') return false;
  if (!Array.isArray(v.slots)) return false;
  if (!Array.isArray(v.writes)) return false;
  if (!Array.isArray(v.reads)) return false;
  if (!Array.isArray(v.pairs)) return false;
  if (!Array.isArray(v.diagnostics)) return false;
  if (!Array.isArray(v.scopeGlobs)) return false;
  return true;
}

async function writeCache(path: string, artifact: SlotGraphArtifact): Promise<void> {
  await writeFileAtomically(path, JSON.stringify(artifact, null, 2));
}

function mapAnalyzerOutputPath(
  value: string,
  mappings: LoadOptions['scopePathMappings'],
): string {
  if (!mappings || mappings.length === 0) return value;
  const normalized = toPosix(value);
  const match = [...mappings]
    .sort((left, right) => right.projectPrefix.length - left.projectPrefix.length)
    .find(({ projectPrefix }) => projectPrefix === '.' || normalized === projectPrefix || normalized.startsWith(`${projectPrefix}/`));
  if (!match) return normalized;
  const suffix = match.projectPrefix === '.' ? normalized : normalized.slice(match.projectPrefix.length).replace(/^\//u, '');
  return match.targetPrefix === '.' ? suffix : [match.targetPrefix, suffix].filter(Boolean).join('/');
}

function remapAnalyzerArtifact(artifact: SlotGraphArtifact, opts: LoadOptions): SlotGraphArtifact {
  artifact.repoPath = opts.repoPath;
  const remapSite = (site: { file: string }): void => {
    site.file = mapAnalyzerOutputPath(site.file, opts.scopePathMappings);
  };
  artifact.writes.forEach(remapSite);
  artifact.reads.forEach(remapSite);
  for (const pair of artifact.pairs) {
    remapSite(pair.write);
    remapSite(pair.read);
    for (const gate of pair.extractedGates ?? []) gate.file = mapAnalyzerOutputPath(gate.file, opts.scopePathMappings);
  }
  for (const diagnostic of artifact.diagnostics) {
    if (diagnostic.file) diagnostic.file = mapAnalyzerOutputPath(diagnostic.file, opts.scopePathMappings);
  }
  for (const chain of artifact.crossTreeChains ?? []) {
    remapSite(chain.seedWrite);
    chain.crossSites.forEach(remapSite);
  }
  return artifact;
}

/** Spawn the python extractor and capture its stdout. Returns the parsed
 * artifact or a structured failure. */
async function runExtractor(
  opts: LoadOptions,
  scriptPath: string,
  pythonBinOverride?: string,
): Promise<LoaderOutcome> {
  const args = [scriptPath, opts.repoPath];
  for (const g of opts.scopeGlobs ?? []) {
    args.push('--scope-glob', g);
  }
  // If the caller supplied an explicit file list, write it to a JSON
  // sidecar so the Python script can mmap-style read it instead of
  // bloating the CLI arg vector (some shells / OS impose argv length
  // limits ~256KB; a large monorepo's loaded-file list can exceed that).
  let scopeSidecarDir: string | undefined;
  try {
    if (opts.scopeFiles && opts.scopeFiles.length > 0) {
      scopeSidecarDir = await mkdtemp(resolve(
        opts.executionContext?.tempDir ?? tmpdir(),
        'argus-slot-scope-',
      ));
      const scopeFilePath = resolve(scopeSidecarDir, 'scope-files.json');
      await writeFile(
        scopeFilePath,
        JSON.stringify(opts.scopeFiles.map((p) => p.replace(/\\/g, '/'))),
        'utf-8',
      );
      args.push('--scope-file', scopeFilePath);
    }
    const pythonBin = pythonBinOverride ?? await detectPythonBin(opts.pythonBin);
    const timeoutMs = opts.timeoutMs ?? 10 * 60 * 1000;
    const extractorEnv = await buildSlitherEnv(opts.executionContext, opts.sandboxInvoker);

    // Roadmap §3.3: absolute executable resolution, hard deadline with
    // process-group kill (the extractor spawns solc children), and bounded
    // capture — stdout carries the artifact JSON, so it uses the capped `full`
    // mode rather than the rolling diagnostic tail.
    const startedAt = Date.now();
    const proc = await invokeProcess({
      command: pythonBin,
      args,
      env: extractorEnv,
      timeoutMs,
      capture: 'full',
    }, opts.sandboxInvoker);

    if (proc.status === 'spawn-error' || proc.status === 'startup-timeout') {
      // spawn-error means the resolved python wasn't found/executable at all.
      return {
        ok: false,
        failure: { reason: 'extractor-failed', detail: proc.error ?? `${pythonBin} not found on PATH` },
      };
    }
    if (proc.status === 'timeout') {
      return {
        ok: false,
        failure: { reason: 'timeout', detail: `extractor exceeded ${timeoutMs}ms` },
      };
    }
    const stderr = proc.stderr;
    if (proc.code !== 0) {
      // The script emits its structured-error JSON on stderr; if we can
      // parse it we surface the typed reason. Otherwise it's generic.
      let detail = stderr.trim() || `extractor exited with code ${proc.code}`;
      let reason: LoadFailure['reason'] = 'extractor-failed';
      try {
        const errObj = JSON.parse(stderr) as { error?: string; detail?: string };
        if (errObj.error === 'slither-not-installed') {
          reason = 'slither-not-installed';
          detail = errObj.detail ?? 'slither python package not importable';
        } else if (errObj.detail) {
          detail = errObj.detail;
        }
      } catch {
        // not JSON — leave the raw stderr.
      }
      return { ok: false, failure: { reason, detail, stderr } };
    }
    if (proc.status !== 'ok') {
      return {
        ok: false,
        failure: {
          reason: 'extractor-failed',
          detail: proc.error ?? `sandbox rejected extractor result (${proc.status})`,
          stderr,
        },
      };
    }
    if (proc.stdoutTruncated) {
      return {
        ok: false,
        failure: {
          reason: 'invalid-artifact',
          detail: `extractor stdout exceeded the capture bound (${proc.stdoutBytes} bytes)`,
          stderr,
        },
      };
    }
    const stdout = proc.stdout;
    let parsed: unknown;
    try {
      parsed = JSON.parse(stdout);
    } catch (e) {
      return {
        ok: false,
        failure: {
          reason: 'invalid-artifact',
          detail: `JSON parse failed: ${(e as Error).message}`,
          stderr,
        },
      };
    }
    if (!isValidArtifact(parsed)) {
      return {
        ok: false,
        failure: {
          reason: 'invalid-artifact',
          detail: 'extractor output did not match SlotGraphArtifact schema',
          stderr,
        },
      };
    }
    const elapsed = Date.now() - startedAt;
    return {
      ok: true,
      result: { artifact: remapAnalyzerArtifact(parsed, opts), cacheHit: false, extractionMs: elapsed },
    };
  } finally {
    if (scopeSidecarDir) {
      await rm(scopeSidecarDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}

/**
 * Load a slot-graph artifact for the given repo. Cache-first, with
 * graceful fallback when slither is missing. Runs the API probe once
 * per slither install (cached per process) before any extraction — a
 * failing probe short-circuits with `api-probe-failed` so we don't ship
 * silently-broken results when slither's IR shape drifts.
 */
export async function loadSlotGraph(opts: LoadOptions): Promise<LoaderOutcome> {
  const scope = await validateRepoScopeFiles(opts.repoPath, opts.scopeFiles);
  if (scope.invalid.length > 0) {
    return {
      ok: false,
      failure: {
        reason: 'invalid-scope',
        detail: `scopeFiles must be repo-relative and contained by the repository: ${scope.invalid.slice(0, 3).join(', ')}`,
      },
    };
  }
  const effectiveOpts: LoadOptions = { ...opts, scopeFiles: scope.files };
  const scriptPath = resolveScriptPath();
  try {
    await stat(scriptPath);
  } catch {
    return {
      ok: false,
      failure: {
        reason: 'extractor-failed',
        detail: `extractor script not found at ${scriptPath}`,
      },
    };
  }

  const pythonBin = await detectPythonBin(effectiveOpts.pythonBin);

  // API probe — gates EVERY extraction. Process-cached, so the cost is
  // one-shot for an install. A failing probe means slither's IR doesn't
  // match what the extractor reads; running anyway would produce
  // silently-wrong artifacts (the regression I shipped last session).
  if (!effectiveOpts.skipApiProbe) {
    const probe = await runApiProbe(pythonBin, effectiveOpts.executionContext, effectiveOpts.sandboxInvoker);
    if (!probe.ok) {
      const failingAssertions = probe.assertions
        .filter((a) => !a.passed)
        .map((a) => `${a.id}: ${a.detail || a.description}`)
        .join('; ');
      return {
        ok: false,
        failure: {
          reason: 'api-probe-failed',
          detail: probe.fatal
            ? `API probe fatal: ${probe.fatal}`
            : `Slither API surface incompatible (slither ${probe.slitherVersion}, solc ${probe.solcVersion}). Failing assertions: ${failingAssertions}`,
          probeReport: probe,
        },
      };
    }
  }

  // Detect toolchain versions once and fold into cache key. Versions are
  // also surfaced on the artifact's diagnostics so a `(repo, slither X,
  // solc Y) → digest` audit trail is reconstructable.
  const [slitherVersion, solcVersion] = await Promise.all([
    detectSlitherVersion(pythonBin, effectiveOpts.executionContext, effectiveOpts.sandboxInvoker),
    detectSolcVersion(effectiveOpts.executionContext, effectiveOpts.sandboxInvoker),
  ]);

  const { key, cacheSafe } = await computeCacheKey(
    effectiveOpts,
    scriptPath,
    slitherVersion,
    solcVersion,
  );
  const cachedPath = cachePath(effectiveOpts, key);
  if (cacheSafe && !effectiveOpts.forceRefresh) {
    const t0 = Date.now();
    const cached = await readCache(cachedPath);
    if (cached) {
      return {
        ok: true,
        result: { artifact: cached, cacheHit: true, extractionMs: Date.now() - t0 },
      };
    }
  }

  const outcome = await runExtractor(effectiveOpts, scriptPath, pythonBin);
  if (!outcome.ok) return outcome;
  // Surface toolchain on the artifact diagnostics for audit trail.
  outcome.result.artifact.diagnostics.push({
    level: 'info',
    message: `toolchain: slither=${slitherVersion} solc=${solcVersion}`,
  });
  if (cacheSafe) {
    try {
      await writeCache(cachedPath, outcome.result.artifact);
    } catch (e) {
      outcome.result.artifact.diagnostics.push({
        level: 'warn',
        message: `Failed to write cache to ${cachedPath}: ${(e as Error).message}`,
      });
    }
  } else {
    outcome.result.artifact.diagnostics.push({
      level: 'warn',
      message: `Slot-graph cache disabled: a source or dependency exceeded the ${MAX_CACHE_SOURCE_BYTES}-byte hashing bound or could not be read safely`,
    });
  }
  return outcome;
}

// ─── Multi-tree (per-framework-subtree) extraction ───────────────────────────

/** Framework-root config files. A directory containing any of these is a
 * compilable framework project crytic-compile can target directly. */
const FRAMEWORK_CONFIG_FILES = [
  'foundry.toml',
  'hardhat.config.ts',
  'hardhat.config.js',
];

/** True when `dirAbs` is a compilable framework root (foundry/hardhat). */
export function isFrameworkRoot(dirAbs: string): boolean {
  return FRAMEWORK_CONFIG_FILES.some((f) => existsSync(resolve(dirAbs, f)));
}

/**
 * Directory names that are NEVER source subtrees: build output, dependencies,
 * and our own cache. A stray `foundry.toml` left inside one of these (e.g. by
 * a `forge build` that writes `out/` + config, or a vendored dependency) would
 * otherwise make the dir look like a framework root and get analyzed — wasting
 * minutes on compiled artifacts. The Polymarket run saw `satellite-deployed`
 * re-acquire a `foundry.toml`/`out` and fail extraction repeatedly. Excluding
 * these dirs is purely mechanical and protocol-agnostic.
 */
const NON_SOURCE_SUBTREE_DIRS = new Set([
  'out',
  'cache',
  'node_modules',
  'lib',
  'artifacts',
  'broadcast',
  'typechain',
  'typechain-types',
  '.argus-cache',
  '.git',
]);

/** Normalize a path to POSIX separators for stable comparison. */
export function toPosix(p: string): string {
  return p.split('\\').join('/');
}

/**
 * Discover framework subtrees under `rootPath` that intersect the scope.
 *
 * Root-cause this serves (Polymarket parent run): the audit was pointed at a
 * PARENT dir that holds several `*-deployed/` trees, each its own foundry
 * project, but the parent itself has no foundry.toml. crytic-compile's
 * standalone-solc platform then rejects the directory target —
 * "Expected a Solidity file when not using a compilation framework" — and the
 * whole slot-graph dies. Each subtree IS a framework project, so we detect
 * them and analyze each individually.
 *
 * Returns nested subdirectories that (a) are framework roots and (b) contain
 * at least one in-scope file. When `scopeFiles` is empty, every framework
 * subtree is returned (scope is the whole repo).
 */
export async function discoverFrameworkSubtrees(
  rootPath: string,
  scopeFiles: readonly string[],
): Promise<string[]> {
  const subtrees: string[] = [];
  const normalizedScope = scopeFiles.map(toPosix);

  const intersectsScope = (rel: string): boolean => {
    if (normalizedScope.length === 0) return true;
    const prefix = rel ? `${toPosix(rel)}/` : '';
    return normalizedScope.some((file) => file.startsWith(prefix));
  };

  const walk = async (rel: string, depth: number): Promise<void> => {
    if (depth > 4) return;
    const abs = resolve(rootPath, rel);
    let entries;
    try {
      entries = await readdir(abs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith('.')) continue;
      if (NON_SOURCE_SUBTREE_DIRS.has(entry.name)) continue;
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (isRuntimeArtifactPath(childRel)) continue;
      if (!intersectsScope(childRel)) continue;
      const childAbs = resolve(rootPath, childRel);
      if (isFrameworkRoot(childAbs)) {
        subtrees.push(toPosix(childRel));
        continue;
      }
      await walk(childRel, depth + 1);
    }
  };

  await walk('', 0);
  return subtrees.sort();
}

/** Rewrite a parent-relative scope path to a subtree-relative one, or null
 * when the path doesn't fall under the subtree. */
export function reanchorScopeFile(scopeFile: string, subtreeRel: string): string | null {
  const f = toPosix(scopeFile);
  const prefix = toPosix(subtreeRel) + '/';
  if (!f.startsWith(prefix)) return null;
  return f.slice(prefix.length);
}

/** Re-anchor an extractor-relative source path to the parent audit root.
 * Sibling dependencies may legitimately escape the compilation subtree while
 * remaining inside the parent audit root. Paths outside the parent are
 * rejected rather than retained as misleading `../...` provenance. */
function reanchorArtifactFile(rootPath: string, artifactRepoPath: string, file: string): string | null {
  const root = resolve(rootPath);
  const artifactRoot = resolve(artifactRepoPath);
  const subtreeRel = relative(root, artifactRoot);
  if (
    subtreeRel === '..' ||
    subtreeRel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) ||
    isAbsolute(subtreeRel)
  ) {
    return null;
  }

  const candidate = isAbsolute(file) ? resolve(file) : resolve(artifactRoot, file);
  const fileRel = relative(root, candidate);
  if (
    !fileRel ||
    fileRel === '..' ||
    fileRel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) ||
    isAbsolute(fileRel)
  ) {
    return null;
  }
  return toPosix(fileRel);
}

/** Clone an artifact while preserving every file-bearing source location
 * relative to the parent repository rather than its compilation subtree. */
function reanchorArtifact(rootPath: string, artifact: SlotGraphArtifact): SlotGraphArtifact {
  const subtreeRel = relative(resolve(rootPath), resolve(artifact.repoPath));
  const artifactWithinRoot = !(
    subtreeRel === '..' ||
    subtreeRel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) ||
    isAbsolute(subtreeRel)
  );
  let droppedSites = 0;
  const reanchorSite = (
    site: SlotGraphArtifact['writes'][number],
  ): SlotGraphArtifact['writes'][number] | null => {
    const file = reanchorArtifactFile(rootPath, artifact.repoPath, site.file);
    if (!file) {
      droppedSites++;
      return null;
    }
    return { ...site, file };
  };
  const pairs = artifact.pairs.flatMap((pair) => {
    const write = reanchorSite(pair.write);
    const read = reanchorSite(pair.read);
    if (!write || !read) return [];
    return [{
      ...pair,
      write,
      read,
      extractedGates: pair.extractedGates?.flatMap((gate) => {
        const file = reanchorArtifactFile(rootPath, artifact.repoPath, gate.file);
        return file ? [{ ...gate, file }] : [];
      }),
      pathEdges: pair.pathEdges?.map((edge) => ({ ...edge })),
    }];
  });
  const crossTreeChains = artifact.crossTreeChains?.flatMap((chain) => {
    const seedWrite = reanchorSite(chain.seedWrite);
    const crossSites = chain.crossSites.map(reanchorSite);
    if (!seedWrite || crossSites.some((site) => site === null)) return [];
    return [{
      ...chain,
      edges: chain.edges.map((edge) => ({ ...edge })),
      seedWrite,
      crossSites: crossSites.filter((site): site is NonNullable<typeof site> => site !== null),
    }];
  });
  const subtreePrefix = artifactWithinRoot ? toPosix(subtreeRel) : '';
  const scopeGlobs = artifactWithinRoot ? artifact.scopeGlobs.flatMap((glob) => {
    const normalized = toPosix(glob).replace(/^\.\//, '');
    if (!normalized || isAbsolute(normalized) || normalized === '..' || normalized.startsWith('../')) return [];
    return [subtreePrefix ? `${subtreePrefix}/${normalized}` : normalized];
  }) : [];
  const diagnostics = artifact.diagnostics.map((diagnostic) => {
    if (!diagnostic.file) return { ...diagnostic };
    const file = reanchorArtifactFile(rootPath, artifact.repoPath, diagnostic.file);
    return file
      ? { ...diagnostic, file }
      : {
          ...diagnostic,
          file: undefined,
          context: [diagnostic.context, `source path rejected outside parent audit root: ${diagnostic.file}`]
            .filter(Boolean)
            .join('; '),
        };
  });
  // Materialize top-level sites before emitting the rejection diagnostic;
  // `reanchorSite` updates the dropped-site count as it filters them.
  const writes = artifact.writes
    .map(reanchorSite)
    .filter((site): site is NonNullable<typeof site> => site !== null);
  const reads = artifact.reads
    .map(reanchorSite)
    .filter((site): site is NonNullable<typeof site> => site !== null);
  if (droppedSites > 0) {
    diagnostics.push({
      level: 'warn',
      message: `Dropped ${droppedSites} slot-graph source site(s) outside the parent audit root`,
    });
  }

  return {
    ...artifact,
    repoPath: rootPath,
    scopeGlobs,
    slots: artifact.slots.map((slot) => ({ ...slot, usedByContracts: [...slot.usedByContracts] })),
    writes,
    reads,
    pairs,
    diagnostics,
    crossTreeChains,
  };
}

/**
 * Combine N per-tree artifacts into a single SlotGraphArtifact whose
 * slots/writes/reads/pairs/diagnostics are the UNION across trees. The
 * existing `rankPairs` consumer reads `pairs`, so the combined artifact keeps
 * the downstream pipeline unchanged. Cross-tree seams (computed via
 * `mergeSlotGraphs`) are surfaced as diagnostics so they're visible without
 * a new consumer.
 */
export function combineArtifacts(
  rootPath: string,
  artifacts: SlotGraphArtifact[],
  crossTreeOptions: CrossTreeOptions = {},
): SlotGraphArtifact {
  const reanchoredArtifacts = artifacts.map((artifact) => reanchorArtifact(rootPath, artifact));
  const combined: SlotGraphArtifact = {
    schemaVersion: '2.0',
    generatedAt: new Date().toISOString(),
    repoPath: rootPath,
    scopeGlobs: [...new Set(reanchoredArtifacts.flatMap((a) => a.scopeGlobs))],
    slitherVersion: reanchoredArtifacts.find((a) => a.slitherVersion && a.slitherVersion !== 'unknown')?.slitherVersion ?? 'unknown',
    slots: reanchoredArtifacts.flatMap((a) => a.slots),
    writes: reanchoredArtifacts.flatMap((a) => a.writes),
    reads: reanchoredArtifacts.flatMap((a) => a.reads),
    pairs: reanchoredArtifacts.flatMap((a) => a.pairs),
    diagnostics: reanchoredArtifacts.flatMap((a) => a.diagnostics),
    crossTreeChains: reanchoredArtifacts.flatMap((a) => a.crossTreeChains ?? []),
  };

  // Cross-tree seams: a write in one tree read in another. Mechanical, no
  // wiring needed. Surface the stats + top chains as diagnostics.
  try {
    const cross = mergeSlotGraphs(reanchoredArtifacts, crossTreeOptions);
    if (cross.chains.length > 0) {
      combined.diagnostics.push({
        level: 'info',
        message: `cross-tree: ${cross.stats.edges} cross-contract edge(s), ${cross.stats.chains} chain(s) across ${cross.stats.artifacts} tree(s)`,
      });
      for (const chain of cross.chains.slice(0, 10)) {
        combined.diagnostics.push({ level: 'info', message: `cross-tree chain: ${chain.summary}` });
      }
      combined.crossTreeChains = cross.chains;
    }
  } catch {
    // Merge is best-effort decoration over the union artifact.
  }

  return combined;
}

/**
 * Load a slot-graph for a repo that is NOT a single compilable framework
 * project but contains framework SUBTREES (each `*-deployed/` is its own
 * foundry project). Runs the extractor PER subtree that intersects the scope
 * and merges the per-tree artifacts.
 *
 * Behavior:
 *   - If `rootPath` is itself a framework root, defers to `loadSlotGraph`
 *     (single-tree) — no behavior change for ordinary repos.
 *   - Otherwise detects framework subtrees, re-anchors the scope-file list to
 *     each subtree, runs `loadSlotGraph` per subtree, and returns the
 *     combined artifact. Degrades gracefully: a subtree that fails is logged
 *     and skipped; the run continues as long as at least one tree succeeds.
 *
 * `onLog` receives progress lines so the orchestrator can surface which
 * subtrees were analyzed.
 */
export async function loadSlotGraphMultiTree(
  opts: LoadOptions & { onLog?: (msg: string) => void; crossTreeOptions?: CrossTreeOptions },
): Promise<LoaderOutcome> {
  const scopeValidation = await validateRepoScopeFiles(opts.repoPath, opts.scopeFiles);
  if (scopeValidation.invalid.length > 0) {
    return {
      ok: false,
      failure: {
        reason: 'invalid-scope',
        detail: `scopeFiles must be repo-relative and contained by the repository: ${scopeValidation.invalid.slice(0, 3).join(', ')}`,
      },
    };
  }
  opts = { ...opts, scopeFiles: scopeValidation.files };
  const onLog = opts.onLog ?? (() => {});
  const scopeFiles = opts.scopeFiles ?? [];

  // Ordinary single-project repo (root has foundry.toml/hardhat.config):
  // unchanged single-tree path.
  if (isFrameworkRoot(opts.repoPath)) {
    return loadSlotGraph(opts);
  }

  const subtrees = await discoverFrameworkSubtrees(opts.repoPath, scopeFiles);
  if (subtrees.length === 0) {
    // No framework subtree to target. Fall back to single-tree on the root
    // (which will surface the standalone-solc directory error structurally,
    // letting the caller degrade) — preserves the prior behavior for repos
    // that are neither a framework root nor a parent of framework trees.
    onLog('[SLOT-GRAPH] No framework root or subtree detected — attempting single-tree extraction on the root');
    return loadSlotGraph(opts);
  }

  onLog(`[SLOT-GRAPH] Parent dir is not a framework project; analyzing ${subtrees.length} framework subtree(s): ${subtrees.join(', ')}`);

  // Per-subtree timeout. Without it, ONE slow/broken tree can consume the full
  // 10-min global extraction budget, dominating the run — polymarket-run1 spent
  // 644s (10.7 min) across 8 subtrees because each inherited the global
  // timeout. Cap each subtree so a single bad tree degrades to a skip instead
  // of starving the rest. Default 180s, override via
  // ARGUS_SLOT_GRAPH_SUBTREE_TIMEOUT_MS; never exceeds the global timeoutMs.
  const globalTimeoutMs = opts.timeoutMs ?? 10 * 60 * 1000;
  const envSubtreeTimeout = Number(process.env.ARGUS_SLOT_GRAPH_SUBTREE_TIMEOUT_MS);
  const perSubtreeTimeoutMs = Math.min(
    globalTimeoutMs,
    Number.isFinite(envSubtreeTimeout) && envSubtreeTimeout > 0
      ? Math.floor(envSubtreeTimeout)
      : 180_000,
  );

  const artifacts: SlotGraphArtifact[] = [];
  const failures: string[] = [];
  let allCacheHits = true;
  let totalExtractionMs = 0;
  for (const subtree of subtrees) {
    const subtreeAbs = resolve(opts.repoPath, subtree);
    // Re-anchor scope files to this subtree (drop those outside it).
    const subtreeScopeFiles =
      scopeFiles.length > 0
        ? scopeFiles
            .map((f) => reanchorScopeFile(f, subtree))
            .filter((f): f is string => f !== null)
        : undefined;
    if (scopeFiles.length > 0 && (!subtreeScopeFiles || subtreeScopeFiles.length === 0)) {
      continue;
    }
    // Per-subtree LoadOptions — strip the multi-tree-only fields (onLog,
    // crossTreeOptions) so we don't smuggle them into loadSlotGraph.
    const subtreeOpts: LoadOptions = {
      repoPath: subtreeAbs,
      scopeFiles: subtreeScopeFiles,
      scopeGlobs: opts.scopeGlobs,
      cacheDir: opts.cacheDir,
      forceRefresh: opts.forceRefresh,
      pythonBin: opts.pythonBin,
      timeoutMs: perSubtreeTimeoutMs,
      skipApiProbe: opts.skipApiProbe,
      executionContext: opts.executionContext,
      dependencyBoundary: opts.dependencyBoundary ?? opts.repoPath,
      sandboxInvoker: opts.sandboxInvoker,
      sandboxIdentity: opts.sandboxIdentity,
      scopePathMappings: opts.scopePathMappings,
    };
    const outcome = await loadSlotGraph(subtreeOpts);
    if (outcome.ok) {
      artifacts.push(outcome.result.artifact);
      allCacheHits = allCacheHits && outcome.result.cacheHit;
      totalExtractionMs += outcome.result.extractionMs;
      onLog(`[SLOT-GRAPH]   ✓ ${subtree}: ${outcome.result.artifact.pairs.length} pairs${outcome.result.cacheHit ? ' (cache hit)' : ''}`);
    } else {
      failures.push(`${subtree}: ${outcome.failure.reason} — ${outcome.failure.detail}`);
      onLog(`[SLOT-GRAPH]   ✗ ${subtree}: ${outcome.failure.reason} — ${outcome.failure.detail.slice(0, 160)}`);
    }
  }

  if (artifacts.length === 0) {
    return {
      ok: false,
      failure: {
        reason: 'extractor-failed',
        detail:
          `All ${subtrees.length} framework subtree(s) failed slot-graph extraction. ` +
          failures.slice(0, 3).join(' | '),
      },
    };
  }

  const combined = combineArtifacts(opts.repoPath, artifacts, opts.crossTreeOptions ?? {});
  if (failures.length > 0) {
    combined.diagnostics.push({
      level: 'warn',
      message: `${failures.length}/${subtrees.length} subtree(s) failed extraction: ${failures.slice(0, 3).join(' | ')}`,
    });
  }
  return {
    ok: true,
    result: { artifact: combined, cacheHit: allCacheHits, extractionMs: totalExtractionMs },
  };
}
