/**
 * Source provenance resolution (roadmap §1.3).
 *
 * Every candidate/finding cites a file; this module classifies that citation
 * against the audit's {@link RepositoryAccessPolicy} and, when the cited
 * file's bytes were loaded by the orchestrator, attaches a content-hashed
 * {@link SourceProvenance} record.
 *
 * Rules:
 *   - cited file in the policy's primary set → corpusRole 'primary'
 *     (promotable, provided its bytes are loaded);
 *   - cited file in the evidence set → corpusRole 'evidence' (visible, never
 *     promotable — evidence can strengthen/disprove a primary claim but
 *     cannot originate a reportable primary finding);
 *   - anything else (undeclared/excluded) → not resolvable;
 *   - bytes not loaded → provenance OMITTED. We never read from disk here:
 *     the orchestrator's loaded corpora are the only source of truth, so a
 *     provenance hash always reflects exactly the bytes the audit analyzed.
 */

import { createHash } from 'crypto';

import type { SourceProvenance } from '../types/index.js';
import {
  classifyPolicyPath,
  type RepositoryAccessPolicy,
} from './repository-access-policy.js';

/** sha256 of file content exactly as loaded (utf-8 bytes). */
export function hashFileContent(content: string): string {
  return createHash('sha256').update(content, 'utf8').digest('hex');
}

export interface SourceBundleIdentity {
  sha256: string;
  fileCount: number;
  totalBytes: number;
  files: Array<{ path: string; corpusRole: SourceProvenance['corpusRole']; sha256: string; bytes: number }>;
}

/** Stable identity for every byte available to falsification in one audit. */
export function buildSourceBundleIdentity(
  primaryFiles: ReadonlyArray<{ path: string; content: string }>,
  evidenceFiles: ReadonlyArray<{ path: string; content: string }> = [],
): SourceBundleIdentity {
  const seen = new Set<string>();
  const entries = ([
    ...primaryFiles.map((file) => ({ file, corpusRole: 'primary' as const })),
    ...evidenceFiles.map((file) => ({ file, corpusRole: 'evidence' as const })),
  ]).map(({ file, corpusRole }) => {
    const path = file.path.replace(/\\/g, '/').replace(/^\.\//, '');
    if (seen.has(path)) {
      throw new Error(`Duplicate source path across audit corpora: ${path}`);
    }
    seen.add(path);
    return {
      path,
      corpusRole,
      sha256: hashFileContent(file.content),
      bytes: Buffer.byteLength(file.content, 'utf8'),
    };
  }).sort((a, b) => a.path.localeCompare(b.path) || a.corpusRole.localeCompare(b.corpusRole));
  const canonical = entries
    .map((entry) => `${entry.corpusRole}\0${entry.path}\0${entry.sha256}\0${entry.bytes}`)
    .join('\n');
  return {
    sha256: hashFileContent(canonical),
    fileCount: entries.length,
    totalBytes: entries.reduce((sum, entry) => sum + entry.bytes, 0),
    files: entries,
  };
}

export interface CandidateProvenanceResolution {
  /**
   * Policy classification of the cited file: 'primary' or 'evidence' when the
   * citation is declared in scope, null otherwise (undeclared/excluded, or no
   * scoped policy supplied).
   */
  corpusRole: SourceProvenance['corpusRole'] | null;
  /**
   * Full provenance record — present only when the cited file's bytes were
   * loaded (primary contents for 'primary', evidence contents for
   * 'evidence'). Absent bytes ⇒ absent provenance, never a disk read.
   */
  provenance?: SourceProvenance;
}

/**
 * Resolve the provenance of a candidate/finding-cited file against the
 * repository access policy. `primaryContents`/`evidenceContents` are the
 * orchestrator-loaded byte maps (path → content), keyed by repo-relative
 * POSIX path.
 */
export function resolveCandidateProvenance(
  candidateFile: string,
  policy: RepositoryAccessPolicy | null | undefined,
  primaryContents: ReadonlyMap<string, string>,
  evidenceContents: ReadonlyMap<string, string> = new Map(),
): CandidateProvenanceResolution {
  if (!policy) return { corpusRole: null };
  const rel = candidateFile.replace(/\\/g, '/').replace(/^\.\//, '');
  const cls = classifyPolicyPath(policy, rel);
  if (cls !== 'primary' && cls !== 'evidence') return { corpusRole: null };

  const contents = cls === 'primary' ? primaryContents : evidenceContents;
  const content = contents.get(rel) ?? contents.get(candidateFile);
  return {
    corpusRole: cls,
    provenance: content === undefined
      ? undefined
      : {
          path: rel,
          corpusRole: cls,
          contentHash: hashFileContent(content),
          scopeSource: policy.scopeSource,
        },
  };
}
