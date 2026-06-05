/**
 * Scope Filter: Exclude files that should never reach hunters.
 *
 * Proc-macro crates execute at compile time, not on-chain.  Their panic!(),
 * .unwrap(), and .expect() calls are build-time assertions, not runtime
 * vulnerabilities.  This module filters them out before the code bundle is
 * sent to hunters.
 *
 * Also handles: test files, build scripts, benchmarks, and other
 * non-auditable code that the recon agent may have incorrectly included.
 */

import {
  type FileContent,
  isProcMacroCrate,
  isProcMacroByContent,
} from './utils/rust-crate.js';

// ─── Types ──────────────────────────────────────────────────────────────────

export interface ScopeFilterResult {
  kept: FileContent[];
  excluded: Array<{ path: string; reason: string }>;
  stats: { total: number; kept: number; excluded: number };
}

// ─── Exclusion Patterns ─────────────────────────────────────────────────────

/**
 * Files that should never reach hunters regardless of what recon says.
 */
function shouldExclude(filePath: string, content: string, trustExplicitScope = false): string | null {
  // Path-based test/benchmark heuristics are SKIPPED when the file came from a
  // human-curated explicit scope. The `tests?/` rule matches any path segment
  // named test/tests, which silently dropped in-scope contracts that legitimately
  // live under `.../test/` or `lib/.../test/` directories — overriding the
  // caller's curated scope. When the human put it in scope, trust them; only the
  // genuinely-non-runtime exclusions (build scripts, proc-macros, files that are
  // literally test modules by content) still apply below.
  if (!trustExplicitScope) {
    // Test files by path
    if (/\btests?\//.test(filePath) && !/^src\//.test(filePath)) {
      return 'Test file — not part of deployed contract';
    }

    // Benchmark files
    if (/\bbenche?s?\//.test(filePath) || /_bench\.rs$/.test(filePath)) {
      return 'Benchmark file — not part of deployed contract';
    }
  }

  // Build scripts
  if (filePath.endsWith('build.rs')) {
    return 'Build script — executes at compile time, not on-chain';
  }

  // Files that are entirely test modules.
  // Check for #[cfg(test)] at file start, OR a file whose only non-comment
  // content is inside a #[cfg(test)] module (check if >80% of code lines
  // are inside a test module).
  const trimmed = content.trim();
  if (/^#\[cfg\(test\)\]/.test(trimmed)) {
    return 'File is entirely a test module';
  }

  // Count lines inside #[cfg(test)] mod blocks vs total code lines
  const lines = content.split('\n');
  let inTestMod = false;
  let braceDepth = 0;
  let testLines = 0;
  let codeLines = 0;

  for (const line of lines) {
    const trimmedLine = line.trim();
    if (!trimmedLine || trimmedLine.startsWith('//')) continue;
    codeLines++;

    if (/^#\[cfg\(test\)\]/.test(trimmedLine)) {
      inTestMod = true;
      braceDepth = 0;
      continue;
    }

    if (inTestMod) {
      for (const ch of trimmedLine) {
        if (ch === '{') braceDepth++;
        if (ch === '}') braceDepth--;
      }
      testLines++;
      if (braceDepth <= 0 && testLines > 1) inTestMod = false;
    }
  }

  // If >80% of code is in test modules, exclude
  if (codeLines > 10 && testLines / codeLines > 0.8) {
    return 'File is predominantly test code (>80% in #[cfg(test)] modules)';
  }

  return null;
}

// ─── Main Scope Filter ──────────────────────────────────────────────────────

/**
 * Filter loaded files to exclude proc-macro crates, test files, benchmarks,
 * and other code that should not be analyzed for runtime vulnerabilities.
 *
 * @param files - Already-loaded file contents
 * @param repoPath - Path to the repository root (for Cargo.toml lookups)
 * @param chain - Target chain (proc-macro exclusion only applies to Rust chains)
 */
export async function filterScope(
  files: FileContent[],
  repoPath: string,
  chain: 'solana' | 'evm' | 'stellar',
  options?: { trustExplicitScope?: boolean },
): Promise<ScopeFilterResult> {
  const kept: FileContent[] = [];
  const excluded: Array<{ path: string; reason: string }> = [];
  const trustExplicitScope = options?.trustExplicitScope === true;

  for (const file of files) {
    // Check basic exclusions
    const basicExclusion = shouldExclude(file.path, file.content, trustExplicitScope);
    if (basicExclusion) {
      excluded.push({ path: file.path, reason: basicExclusion });
      continue;
    }

    // Check proc-macro exclusion (only for Rust-based chains)
    if (chain === 'stellar' || chain === 'solana') {
      let procMacro = false;

      // Try filesystem-based detection first (section-aware TOML parsing)
      try {
        procMacro = await isProcMacroCrate(file.path, repoPath);
      } catch {
        // Fall back to content-based detection
        procMacro = isProcMacroByContent(file.path, file.content);
      }

      if (procMacro) {
        excluded.push({
          path: file.path,
          reason: 'Proc-macro crate — executes at compile time, not on-chain',
        });
        continue;
      }
    }

    kept.push(file);
  }

  return {
    kept,
    excluded,
    stats: { total: files.length, kept: kept.length, excluded: excluded.length },
  };
}
