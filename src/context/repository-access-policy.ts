/**
 * Repository access policy for model filesystem tools (roadmap Phase 1.3).
 *
 * Scope resolution (§1.1/§1.2) bounds the primary source prompt; THIS module
 * bounds what embedded model calls can touch on disk. The orchestrator builds
 * one policy per audit from the {@link ResolvedScope} and the providers
 * consume it:
 *
 *   - Anthropic (Claude Agent SDK): unrestricted built-in Read/Grep/Glob are
 *     disabled and replaced with Argus-owned scoped tools
 *     ({@link createScopedFileTools} in utils/file-tools.ts);
 *   - claude-direct / openai: same scoped tools, registered directly;
 *   - codex native mode: a staged mirror ({@link createScopedAccessMirror})
 *     containing only primary + evidence files replaces the checkout as `-C`.
 *
 * Enforcement semantics:
 *   - `excluded` paths are ALWAYS denied (both scoped and whole-repo audits);
 *   - when a scope declaration drove the policy (`scoped === true`), any path
 *     outside primary ∪ evidence is UNDECLARED and denied;
 *   - whole-repo audits (no scope declared, `scoped === false`) deny nothing
 *     for being undeclared — only exclusions and the repo-bounded
 *     traversal/symlink checks in utils/file-tools.ts are enforced;
 *   - evidence files are readable but tagged `supporting-evidence` (with a
 *     sha256 content hash) so evidence can strengthen/disprove a claim but
 *     cannot silently originate a primary finding.
 */

import { chmod, copyFile, lstat, mkdir, mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { dirname, join, resolve } from 'path';
import {
  isContainedRegularFile,
  isRuntimeArtifactPath,
  normalizeContainedRepoPath,
  type ResolvedScope,
  type ScopeSourceKind,
} from './scope-resolver.js';

// ─── Types (roadmap §1.3) ────────────────────────────────────────────────────

export interface RepositoryAccessPolicy {
  /** Absolute repository root the relative path sets are anchored at. */
  root: string;
  /** Auditable in-scope source files (normalized repo-relative POSIX). */
  primary: ReadonlySet<string>;
  /** Approved supporting-evidence files (normalized repo-relative POSIX). */
  evidence: ReadonlySet<string>;
  /** Excluded files — never readable (normalized repo-relative POSIX). */
  excluded: ReadonlySet<string>;
  /**
   * True when a scope declaration drove this policy: paths outside
   * primary ∪ evidence are undeclared and denied. False for whole-repo
   * audits: undeclared paths are allowed; only `excluded` is denied.
   */
  scoped: boolean;
  /**
   * Identifier of the scope declaration that drove this policy
   * (`ResolvedScope.declaration.source`), or 'whole-repo' when no scope
   * was declared. Carried so SourceProvenance records can name their
   * scope source without threading the declaration separately.
   */
  scopeSource: string;
  /**
   * Kind of the scope declaration that drove this policy
   * (`ResolvedScope.declaration.kind`), when one exists. Lets downstream
   * gates distinguish EXPLICIT operator/authoritative declarations
   * (caller-globs, caller-file, contest-json, acquisition-manifest,
   * immunefi) from auto-discovered ones (auto-text, auto-markdown) — only
   * the former may override categorical build-artifact/test-path rejection.
   */
  scopeKind?: ScopeSourceKind;
}

export type PolicyPathClass = 'primary' | 'evidence' | 'excluded' | 'undeclared';

/** Result of a policy-checked read (roadmap §1.3). */
export interface ScopedReadResult {
  path: string;
  purpose: 'primary-analysis' | 'supporting-evidence';
  content: string;
  sha256: string;
}

// ─── Builder ─────────────────────────────────────────────────────────────────

/**
 * Build the access policy for one audit run.
 *
 * `resolved` is the unified scope resolution; `excludedPaths` carries
 * caller-level exclusions (`--exclude`) that must hold even when they were
 * not part of the declaration. Exclusions win over primary/evidence
 * membership in all cases.
 *
 * When `resolved` is null the audit is a whole-repo run: the returned policy
 * is unscoped (`scoped: false`) — undeclared paths stay readable and only
 * exclusions are denied.
 */
export function buildRepositoryAccessPolicy(
  repoPath: string,
  resolved: ResolvedScope | null,
  excludedPaths: Set<string>,
): RepositoryAccessPolicy {
  const excluded = new Set<string>(excludedPaths);
  const primary = new Set<string>();
  const evidence = new Set<string>();

  if (resolved) {
    for (const file of resolved.excludedFiles) excluded.add(file);
    for (const file of resolved.primaryFiles) {
      if (!excluded.has(file)) primary.add(file);
    }
    for (const file of resolved.evidenceFiles) {
      if (!excluded.has(file)) evidence.add(file);
    }
  }

  return {
    root: resolve(repoPath),
    primary,
    evidence,
    excluded,
    scoped: resolved !== null,
    scopeSource: resolved?.declaration.source ?? 'whole-repo',
    scopeKind: resolved?.declaration.kind,
  };
}

/** Add deterministically derived supporting files (imports/state dependencies)
 * without changing whether undeclared files are generally readable. This is
 * especially important for whole-repository audits: `scoped` remains false,
 * but derived files still receive evidence-only provenance and tool labels. */
export function extendRepositoryAccessPolicyEvidence(
  policy: RepositoryAccessPolicy,
  paths: Iterable<string>,
): RepositoryAccessPolicy {
  const evidence = new Set(policy.evidence);
  for (const value of paths) {
    const normalized = normalizeContainedRepoPath(policy.root, value);
    if (
      !normalized ||
      isRuntimeArtifactPath(normalized) ||
      policy.excluded.has(normalized) ||
      policy.primary.has(normalized)
    ) continue;
    evidence.add(normalized);
  }
  return { ...policy, evidence };
}

/** Bind the exact corpora materialized for an audit run into provenance.
 * Whole-repository policies intentionally begin with empty membership sets;
 * this helper records the final loaded primary/evidence distinction without
 * changing `scoped: false` into a deny-by-default policy. Explicit evidence
 * wins over primary membership, while exclusions and runtime trees win over
 * both. */
export function bindRepositoryAccessPolicyCorpora(
  policy: RepositoryAccessPolicy,
  primaryPaths: Iterable<string>,
  evidencePaths: Iterable<string>,
): RepositoryAccessPolicy {
  const primary = new Set(policy.primary);
  const evidence = new Set(policy.evidence);
  const normalizeAllowed = (value: string): string | null => {
    const normalized = normalizeContainedRepoPath(policy.root, value);
    if (!normalized || isRuntimeArtifactPath(normalized) || policy.excluded.has(normalized)) return null;
    return normalized;
  };

  for (const value of primaryPaths) {
    const normalized = normalizeAllowed(value);
    if (normalized && !evidence.has(normalized)) primary.add(normalized);
  }
  for (const value of evidencePaths) {
    const normalized = normalizeAllowed(value);
    if (!normalized) continue;
    primary.delete(normalized);
    evidence.add(normalized);
  }
  return { ...policy, primary, evidence };
}

// ─── Classification ──────────────────────────────────────────────────────────

/**
 * Classify a repo-relative path against the policy. The path must already be
 * repo-bounded (callers resolve it through the traversal/symlink checks in
 * utils/file-tools.ts first); this function performs membership tests only.
 */
export function classifyPolicyPath(
  policy: RepositoryAccessPolicy,
  repoRelativePath: string,
): PolicyPathClass {
  const rel = repoRelativePath.replace(/\\/g, '/').replace(/^\.\//, '');
  if (isRuntimeArtifactPath(rel)) return 'excluded';
  if (policy.excluded.has(rel)) return 'excluded';
  if (policy.primary.has(rel)) return 'primary';
  if (policy.evidence.has(rel)) return 'evidence';
  return 'undeclared';
}

/** True when the policy permits reading `repoRelativePath`. */
export function isPolicyReadAllowed(
  policy: RepositoryAccessPolicy,
  repoRelativePath: string,
): boolean {
  const cls = classifyPolicyPath(policy, repoRelativePath);
  if (cls === 'excluded') return false;
  if (cls === 'undeclared') return !policy.scoped;
  return true;
}

// ─── Codex staged mirror ─────────────────────────────────────────────────────

export interface ScopedAccessMirror {
  /** Root of the staged mirror; pass to `codex exec -C` instead of the checkout. */
  root: string;
  /** Repo-relative paths materialized into the mirror (sorted). */
  files: string[];
  /** Remove the mirror directory tree. Safe to call once in a `finally`. */
  cleanup: () => Promise<void>;
}

const SAFE_EXECUTION_CONFIGS = [
  'foundry.toml',
  'remappings.txt',
  'hardhat.config.js',
  'hardhat.config.ts',
  'package.json',
  'package-lock.json',
  'pnpm-lock.yaml',
  'yarn.lock',
  'Cargo.toml',
  'Cargo.lock',
  'Anchor.toml',
  'rust-toolchain',
  'rust-toolchain.toml',
] as const;

async function copyMirrorFile(
  policy: RepositoryAccessPolicy,
  mirrorRoot: string,
  declared: string,
): Promise<string | null> {
  if (policy.excluded.has(declared)) return null;
  const rel = normalizeContainedRepoPath(policy.root, declared);
  if (!rel || !isContainedRegularFile(policy.root, rel)) return null;
  const source = join(policy.root, ...rel.split('/'));
  const target = join(mirrorRoot, ...rel.split('/'));
  await mkdir(dirname(target), { recursive: true });
  await copyFile(source, target);
  await chmod(target, 0o444);
  return rel;
}

/**
 * Stage a temporary mirror containing ONLY the policy's primary + approved
 * evidence files, preserving their repo-relative layout, so native Codex
 * (`codex exec -C <mirror>`) cannot see excluded or undeclared files.
 *
 * The mirror root is a fresh `mkdtemp` directory (mode 0700) under the OS
 * temp dir — never derived from target-controlled content. Every staged path
 * is re-validated through the scope-resolver containment checks before
 * copying, so traversal segments and symlink escapes cannot reach the mirror.
 * Stale paths (declared but gone from disk) are skipped.
 */
export async function createScopedAccessMirror(
  policy: RepositoryAccessPolicy,
): Promise<ScopedAccessMirror> {
  const root = await mkdtemp(join(tmpdir(), 'argus-scope-mirror-'));
  // mkdtemp already creates 0700 on POSIX; enforce explicitly so the mirror
  // is never group/world-readable regardless of platform defaults.
  await chmod(root, 0o700);
  const files: string[] = [];

  try {
    for (const declared of [...policy.primary, ...policy.evidence]) {
      if (policy.excluded.has(declared)) continue;
      const rel = normalizeContainedRepoPath(policy.root, declared);
      if (!rel) continue;
      // Reject symlink escapes and anything that is not a regular file
      // (also skips stale scope entries missing from disk).
      if (!isContainedRegularFile(policy.root, rel)) continue;
      const copied = await copyMirrorFile(policy, root, rel);
      if (copied) files.push(copied);
    }
  } catch (err) {
    await rm(root, { recursive: true, force: true }).catch(() => {});
    throw err;
  }

  return {
    root,
    files: files.sort(),
    cleanup: async () => {
      await rm(root, { recursive: true, force: true });
    },
  };
}

/**
 * Build an execution workspace from the same authorized corpus used by model
 * tools. A small fixed set of root build descriptors is added so tools can
 * resolve the copied corpus, but target dependencies are never linked back
 * into the original checkout.
 */
export async function createScopedExecutionWorkspace(
  policy: RepositoryAccessPolicy,
): Promise<ScopedAccessMirror> {
  const mirror = await createScopedAccessMirror(policy);
  const copied = new Set(mirror.files);
  try {
    for (const config of SAFE_EXECUTION_CONFIGS) {
      if (copied.has(config) || policy.excluded.has(config)) continue;
      const source = join(policy.root, config);
      try {
        if ((await lstat(source)).isSymbolicLink()) continue;
      } catch {
        continue;
      }
      const added = await copyMirrorFile(policy, mirror.root, config);
      if (added) copied.add(added);
    }
    return { ...mirror, files: [...copied].sort() };
  } catch (error) {
    await mirror.cleanup().catch(() => {});
    throw error;
  }
}
