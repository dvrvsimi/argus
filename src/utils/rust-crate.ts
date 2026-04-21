/**
 * Shared Rust crate utilities: proc-macro detection, Cargo.toml parsing,
 * workspace-aware config lookups, function boundary extraction.
 *
 * Single source of truth — used by both post-filter.ts and scope-filter.ts.
 */

import { readFile } from 'fs/promises';
import { join } from 'path';
import { existsSync } from 'fs';
import type { FileContent } from '../types/index.js';

// ─── Types ──────────────────────────────────────────────────────────────────

export type { FileContent };

// ─── TOML Section Parser ────────────────────────────────────────────────────

/**
 * Extract a TOML section's content by header name.  Handles nested tables
 * like [profile.release] and stops at the next section header.
 *
 * Avoids the cross-section regex risk of matching `proc-macro` in a
 * dependency name when looking for [lib].proc-macro.
 */
export function getTomlSection(content: string, sectionHeader: string): string | null {
  const lines = content.split('\n');
  let capturing = false;
  const sectionLines: string[] = [];
  const headerPattern = new RegExp(`^\\[${sectionHeader.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\]\\s*$`);

  for (const line of lines) {
    if (headerPattern.test(line.trim())) {
      capturing = true;
      continue;
    }
    if (capturing) {
      // Stop at next section header
      if (/^\[/.test(line.trim())) break;
      sectionLines.push(line);
    }
  }

  return capturing ? sectionLines.join('\n') : null;
}

// ─── Cargo.toml Lookups ─────────────────────────────────────────────────────

/** Cache: crate directory path → parsed Cargo.toml content */
const cargoCache = new Map<string, string | null>();

/**
 * Find the nearest Cargo.toml for a given file path, walking upward.
 * Handles both standard `crate/src/file.rs` and non-src layouts like
 * `crate/lib.rs`.
 *
 * @param filePath - Relative path within the repo (e.g., `workers/dvn/src/auth.rs`)
 * @param repoPath - Absolute path to the repository root
 * @returns The Cargo.toml content, or null if not found.
 */
export async function findCrateCargoToml(
  filePath: string,
  repoPath: string,
): Promise<string | null> {
  const parts = filePath.split('/');

  // Walk up from the file's directory, looking for Cargo.toml
  for (let i = parts.length - 1; i >= 0; i--) {
    const candidateDir = parts.slice(0, i).join('/') || '.';
    const cacheKey = `${repoPath}:${candidateDir}`;

    if (cargoCache.has(cacheKey)) {
      return cargoCache.get(cacheKey)!;
    }

    const cargoPath = join(repoPath, candidateDir, 'Cargo.toml');
    try {
      if (existsSync(cargoPath)) {
        const content = await readFile(cargoPath, 'utf-8');
        cargoCache.set(cacheKey, content);
        return content;
      }
    } catch {
      // Not readable, continue
    }
    cargoCache.set(cacheKey, null);
  }

  return null;
}

/**
 * Same as findCrateCargoToml but works with in-memory file arrays
 * (no filesystem access needed).
 */
export function findCrateCargoTomlFromFiles(
  filePath: string,
  allFiles: FileContent[],
): string | null {
  const parts = filePath.split('/');

  for (let i = parts.length - 1; i >= 0; i--) {
    const candidateDir = parts.slice(0, i).join('/');
    const cargoPath = candidateDir ? `${candidateDir}/Cargo.toml` : 'Cargo.toml';

    const cargo = allFiles.find(f => f.path === cargoPath || f.path.endsWith(`/${cargoPath}`));
    if (cargo) return cargo.content;
  }

  return null;
}

/**
 * Find the workspace root Cargo.toml (the one with [workspace]).
 */
export function findWorkspaceCargoToml(allFiles: FileContent[]): string | null {
  for (const f of allFiles) {
    if (f.path.endsWith('Cargo.toml') && /\[workspace\]/.test(f.content)) {
      return f.content;
    }
  }
  return null;
}

// ─── Proc-Macro Detection ───────────────────────────────────────────────────

/**
 * Check if a file belongs to a proc-macro crate.
 *
 * Uses TOML section-aware parsing to avoid matching `proc-macro` in
 * dependency names or other sections.
 *
 * @param filePath - Relative file path within repo
 * @param repoPath - Absolute path to repo root
 */
export async function isProcMacroCrate(
  filePath: string,
  repoPath: string,
): Promise<boolean> {
  const cargoContent = await findCrateCargoToml(filePath, repoPath);
  if (!cargoContent) return false;

  const libSection = getTomlSection(cargoContent, 'lib');
  if (libSection && /proc-macro\s*=\s*true/.test(libSection)) {
    return true;
  }

  return false;
}

/**
 * Content-based proc-macro detection fallback (no filesystem access).
 */
export function isProcMacroByContent(filePath: string, content: string): boolean {
  // Path heuristic: crate name contains "macro"
  const crateSegment = (filePath.split('/src/')[0] || '').split('/').pop() || '';
  if (!/\bmacro[s]?\b/i.test(crateSegment)) return false;

  // Content heuristic: uses proc_macro, syn, or quote crates
  return /use\s+(proc_macro|syn|quote)\b/.test(content) ||
         /extern\s+crate\s+(proc_macro|syn|quote)\b/.test(content) ||
         /:\s*TokenStream\b/.test(content);
}

/**
 * In-memory proc-macro detection using file array.
 */
export function isProcMacroCrateFromFiles(
  filePath: string,
  allFiles: FileContent[],
): boolean {
  const cargoContent = findCrateCargoTomlFromFiles(filePath, allFiles);
  if (cargoContent) {
    const libSection = getTomlSection(cargoContent, 'lib');
    if (libSection && /proc-macro\s*=\s*true/.test(libSection)) {
      return true;
    }
    return false;
  }

  // Fallback: content-based detection
  const file = allFiles.find(f => f.path === filePath || f.path.endsWith(filePath));
  if (file) return isProcMacroByContent(filePath, file.content);
  return false;
}

// ─── Overflow Checks Detection ──────────────────────────────────────────────

/**
 * Check if a crate has overflow-checks enabled.  Checks in order:
 * 1. The crate's own Cargo.toml [profile.release]
 * 2. The workspace root Cargo.toml [profile.release]
 *
 * This handles workspaces where the profile is set at the root level
 * and inherited by all member crates.
 */
export function hasOverflowChecks(
  findingFilePath: string,
  allFiles: FileContent[],
): boolean {
  // Check crate-level first
  const crateCargoContent = findCrateCargoTomlFromFiles(findingFilePath, allFiles);
  if (crateCargoContent) {
    const releaseSection = getTomlSection(crateCargoContent, 'profile.release');
    if (releaseSection && /overflow-checks\s*=\s*true/.test(releaseSection)) {
      return true;
    }
  }

  // Check workspace root
  const workspaceCargoContent = findWorkspaceCargoToml(allFiles);
  if (workspaceCargoContent) {
    const releaseSection = getTomlSection(workspaceCargoContent, 'profile.release');
    if (releaseSection && /overflow-checks\s*=\s*true/.test(releaseSection)) {
      return true;
    }
  }

  return false;
}

// ─── Function Boundary Extraction ───────────────────────────────────────────

/**
 * Extract the function body containing a given line using brace-balanced
 * walking.  Finds the `fn` signature above the target line, then counts
 * opening/closing braces to find the actual function end.
 *
 * Returns the function text from signature through closing brace.
 */
export function getFunctionContext(content: string, targetLine: number): string {
  const lines = content.split('\n');
  let fnStart = Math.max(0, targetLine - 1);

  // Walk backwards to find fn signature
  while (fnStart > 0 && !/\bfn\s+/.test(lines[fnStart])) fnStart--;

  // Brace-balanced walk forward to find function end
  let braceDepth = 0;
  let foundFirstBrace = false;
  let fnEnd = fnStart;

  for (let i = fnStart; i < lines.length; i++) {
    for (const ch of lines[i]) {
      if (ch === '{') {
        braceDepth++;
        foundFirstBrace = true;
      } else if (ch === '}') {
        braceDepth--;
      }
    }
    fnEnd = i;
    if (foundFirstBrace && braceDepth <= 0) break;
  }

  return lines.slice(fnStart, fnEnd + 1).join('\n');
}

/**
 * Extract N lines of context around a target line.
 */
export function getLinesAround(content: string, targetLine: number, radius: number): string {
  const lines = content.split('\n');
  const start = Math.max(0, targetLine - radius - 1);
  const end = Math.min(lines.length, targetLine + radius);
  return lines.slice(start, end).join('\n');
}

/**
 * Check whether an attribute decorates the function containing `targetLine`.
 * Walks backwards from the fn signature looking for attribute lines.
 */
export function functionHasAttribute(content: string, targetLine: number, attr: string): boolean {
  const lines = content.split('\n');
  let lineIdx = Math.max(0, targetLine - 1);

  // Walk backwards to find fn signature
  while (lineIdx > 0 && !/\bfn\s+/.test(lines[lineIdx])) lineIdx--;

  // Walk backwards from fn line checking for attributes
  let attrIdx = lineIdx - 1;
  while (attrIdx >= 0) {
    const trimmed = lines[attrIdx].trim();
    if (trimmed.startsWith('#[') || trimmed.startsWith('///') || trimmed.startsWith('//') || trimmed === '') {
      if (trimmed.includes(attr)) return true;
      attrIdx--;
    } else {
      break;
    }
  }
  return false;
}

// ─── Generic Path Normalization ─────────────────────────────────────────────

/**
 * Normalize a file path for dedup comparison.  Strips repo-specific prefixes
 * generically by keeping only the path from the first `src/` or crate name
 * onward.
 */
export function normalizePath(filePath: string): string {
  if (!filePath || /^(unknown|N\/A|null)$/i.test(filePath)) return 'unknown';

  let normalized = filePath.replace(/^\.\//, '');

  // Strip everything before the crate-relative path.
  // Strategy: find the last occurrence of `contracts/` or `packages/` or `programs/`
  // and keep from the next path component onward.  If none, find `src/` and keep
  // the parent directory + src/ onward.
  const containerPatterns = [
    /.*\bcontracts\/(?:protocol\/\w+\/contracts\/)?/,  // Stellar/EVM: contracts/protocol/stellar/contracts/
    /.*\bpackages\//,                                    // Monorepo packages
    /.*\bprograms\//,                                    // Solana programs
    /.*\bcrates\//,                                      // Rust workspaces
  ];

  for (const pattern of containerPatterns) {
    if (pattern.test(normalized)) {
      normalized = normalized.replace(pattern, '');
      return normalized;
    }
  }

  return normalized;
}
