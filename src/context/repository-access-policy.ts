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

import { chmod, copyFile, mkdir, mkdtemp, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { dirname, join, resolve } from 'path';
import {
  isContainedRegularFile,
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
      const segments = rel.split('/');
      const target = join(root, ...segments);
      await mkdir(dirname(target), { recursive: true });
      await copyFile(join(policy.root, ...segments), target);
      files.push(rel);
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
