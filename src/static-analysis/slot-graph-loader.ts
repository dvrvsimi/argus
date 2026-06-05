/**
 * Loads a SlotGraphArtifact for a given repo path.
 *
 * Strategy:
 *   1. Compute a cache key from (repo path + scope globs + script hash).
 *   2. If a cached artifact exists, return it.
 *   3. Otherwise spawn `python3 scripts/slither-slot-graph.py <repo>` and
 *      cache the result.
 *
 * Slither-not-installed is non-fatal — the loader returns `null` and the
 * caller falls back to the existing chain-hunter / relational-graph path.
 */

import { execFile, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { homedir } from 'node:os';
import { mkdir, readFile, writeFile, stat } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import {
  isSupportedSchemaVersion,
  type SlotGraphArtifact,
} from './slot-graph-types.js';

const SCRIPT_REL_PATH = 'scripts/slither-slot-graph.py';
const PROBE_REL_PATH = 'scripts/slither-api-probe.py';
const execFileAsync = promisify(execFile);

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
async function detectPythonBin(explicit?: string): Promise<string> {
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
function resolveScriptPath(relPath: string = SCRIPT_REL_PATH): string {
  let baseDir = dirname(fileURLToPath(import.meta.url));
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/static-analysis\b/, '/src/static-analysis');
  }
  // baseDir is .../src/static-analysis — scripts live at .../scripts/...
  return resolve(baseDir, '..', '..', relPath);
}

/** Best-effort active solc version. Returns 'unknown' when solc isn't on
 * PATH (the artifact diagnostics will surface the miss). */
async function detectSolcVersion(): Promise<string> {
  try {
    const { stdout } = await execFileAsync('solc', ['--version'], { timeout: 10_000 });
    const m = stdout.match(/Version:\s*([^\s]+)/);
    return m ? m[1] : 'unknown';
  } catch {
    return 'unknown';
  }
}

/** Best-effort slither version via `slither --version`. */
async function detectSlitherVersion(pythonBin: string): Promise<string> {
  // Try the venv-shipped slither script first; fall back to standalone.
  const candidates = [
    resolve(dirname(pythonBin), 'slither'),
    'slither',
  ];
  for (const bin of candidates) {
    try {
      const { stdout } = await execFileAsync(bin, ['--version'], { timeout: 10_000 });
      const trimmed = stdout.trim();
      if (trimmed) return trimmed;
    } catch {
      // try next candidate
    }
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
 */
export async function runApiProbe(pythonBin: string): Promise<ApiProbeReport> {
  const slitherVer = await detectSlitherVersion(pythonBin);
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
      solcVersion: await detectSolcVersion(),
      fatal: `probe script not found at ${probePath}`,
      assertions: [],
    };
    probeCache.set(cacheKey, report);
    return report;
  }

  return new Promise<ApiProbeReport>((resolvePromise) => {
    const child = spawn(pythonBin, [probePath, '--json'], {
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    child.stdout.on('data', (c: Buffer) => out.push(c));
    child.stderr.on('data', (c: Buffer) => err.push(c));
    child.on('error', (e) => {
      const report: ApiProbeReport = {
        ok: false,
        slitherVersion: slitherVer,
        solcVersion: 'unknown',
        fatal: `failed to spawn probe: ${(e as Error).message}`,
        assertions: [],
      };
      probeCache.set(cacheKey, report);
      resolvePromise(report);
    });
    child.on('close', (code) => {
      let report: ApiProbeReport;
      try {
        const stdout = Buffer.concat(out).toString('utf-8');
        const parsed = JSON.parse(stdout) as {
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
          fatal: parsed.fatal ?? (code === 0 ? '' : `probe exit ${code}`),
          assertions: parsed.assertions ?? [],
        };
      } catch {
        report = {
          ok: false,
          slitherVersion: slitherVer,
          solcVersion: 'unknown',
          fatal: `probe output not parseable (exit ${code}); stderr: ${
            Buffer.concat(err).toString('utf-8').slice(0, 400)
          }`,
          assertions: [],
        };
      }
      probeCache.set(cacheKey, report);
      resolvePromise(report);
    });
  });
}

export interface LoadOptions {
  repoPath: string;
  scopeGlobs?: string[];
  /** Exact list of repo-relative file paths to include. Overrides
   * scopeGlobs when set — strict allow-list, written to a scope file
   * the Python extractor reads. */
  scopeFiles?: string[];
  /** Cache directory. Defaults to `<repoPath>/.argus-cache/slot-graph`. */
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

/** Compute the stable cache key for a (repo, scope, toolchain) tuple.
 *
 * Includes:
 *   - Repo path + scope (globs + scopeFiles set)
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
): Promise<string> {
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
  for (const f of (opts.scopeFiles ?? []).slice().sort()) {
    h.update(f);
    h.update('|');
  }
  h.update('\0toolchain\0');
  h.update(slitherVersion);
  h.update('|');
  h.update(solcVersion);
  try {
    const scriptBytes = await readFile(scriptPath);
    h.update(scriptBytes);
  } catch {
    // Missing script falls through to spawn() which will surface the error.
  }
  return h.digest('hex').slice(0, 24);
}

function cachePath(opts: LoadOptions, key: string): string {
  const root = opts.cacheDir ?? resolve(opts.repoPath, '.argus-cache', 'slot-graph');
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
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, JSON.stringify(artifact, null, 2), 'utf-8');
}

/** Spawn the python extractor and capture its stdout. Returns the parsed
 * artifact or a structured failure. */
async function runExtractor(
  opts: LoadOptions,
  scriptPath: string,
  cacheDirAbs: string,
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
  let scopeFilePath: string | undefined;
  if (opts.scopeFiles && opts.scopeFiles.length > 0) {
    await mkdir(cacheDirAbs, { recursive: true });
    scopeFilePath = resolve(cacheDirAbs, 'scope-files.json');
    await writeFile(
      scopeFilePath,
      JSON.stringify(opts.scopeFiles.map((p) => p.replace(/\\/g, '/'))),
      'utf-8',
    );
    args.push('--scope-file', scopeFilePath);
  }
  const pythonBin = pythonBinOverride ?? await detectPythonBin(opts.pythonBin);
  const timeoutMs = opts.timeoutMs ?? 10 * 60 * 1000;

  return new Promise<LoaderOutcome>((resolvePromise) => {
    const startedAt = Date.now();
    const child = spawn(pythonBin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => stdoutChunks.push(chunk));
    child.stderr.on('data', (chunk: Buffer) => stderrChunks.push(chunk));

    child.on('error', (err) => {
      clearTimeout(timer);
      // ENOENT means `python3` wasn't found at all.
      const msg = (err as NodeJS.ErrnoException).code === 'ENOENT'
        ? `${pythonBin} not found on PATH`
        : err.message;
      resolvePromise({
        ok: false,
        failure: { reason: 'extractor-failed', detail: msg },
      });
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (timedOut) {
        resolvePromise({
          ok: false,
          failure: { reason: 'timeout', detail: `extractor exceeded ${timeoutMs}ms` },
        });
        return;
      }
      const stderr = Buffer.concat(stderrChunks).toString('utf-8');
      if (code !== 0) {
        // The script emits its structured-error JSON on stderr; if we can
        // parse it we surface the typed reason. Otherwise it's generic.
        let detail = stderr.trim() || `extractor exited with code ${code}`;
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
        resolvePromise({ ok: false, failure: { reason, detail, stderr } });
        return;
      }
      const stdout = Buffer.concat(stdoutChunks).toString('utf-8');
      let parsed: unknown;
      try {
        parsed = JSON.parse(stdout);
      } catch (e) {
        resolvePromise({
          ok: false,
          failure: {
            reason: 'invalid-artifact',
            detail: `JSON parse failed: ${(e as Error).message}`,
            stderr,
          },
        });
        return;
      }
      if (!isValidArtifact(parsed)) {
        resolvePromise({
          ok: false,
          failure: {
            reason: 'invalid-artifact',
            detail: 'extractor output did not match SlotGraphArtifact schema',
            stderr,
          },
        });
        return;
      }
      const elapsed = Date.now() - startedAt;
      resolvePromise({
        ok: true,
        result: { artifact: parsed, cacheHit: false, extractionMs: elapsed },
      });
    });
  });
}

/**
 * Load a slot-graph artifact for the given repo. Cache-first, with
 * graceful fallback when slither is missing. Runs the API probe once
 * per slither install (cached per process) before any extraction — a
 * failing probe short-circuits with `api-probe-failed` so we don't ship
 * silently-broken results when slither's IR shape drifts.
 */
export async function loadSlotGraph(opts: LoadOptions): Promise<LoaderOutcome> {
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

  const pythonBin = await detectPythonBin(opts.pythonBin);

  // API probe — gates EVERY extraction. Process-cached, so the cost is
  // one-shot for an install. A failing probe means slither's IR doesn't
  // match what the extractor reads; running anyway would produce
  // silently-wrong artifacts (the regression I shipped last session).
  if (!opts.skipApiProbe) {
    const probe = await runApiProbe(pythonBin);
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
    detectSlitherVersion(pythonBin),
    detectSolcVersion(),
  ]);

  const key = await computeCacheKey(opts, scriptPath, slitherVersion, solcVersion);
  const cachedPath = cachePath(opts, key);
  if (!opts.forceRefresh) {
    const t0 = Date.now();
    const cached = await readCache(cachedPath);
    if (cached) {
      return {
        ok: true,
        result: { artifact: cached, cacheHit: true, extractionMs: Date.now() - t0 },
      };
    }
  }

  const outcome = await runExtractor(opts, scriptPath, dirname(cachedPath), pythonBin);
  if (!outcome.ok) return outcome;
  // Surface toolchain on the artifact diagnostics for audit trail.
  outcome.result.artifact.diagnostics.push({
    level: 'info',
    message: `toolchain: slither=${slitherVersion} solc=${solcVersion}`,
  });
  try {
    await writeCache(cachedPath, outcome.result.artifact);
  } catch (e) {
    outcome.result.artifact.diagnostics.push({
      level: 'warn',
      message: `Failed to write cache to ${cachedPath}: ${(e as Error).message}`,
    });
  }
  return outcome;
}
