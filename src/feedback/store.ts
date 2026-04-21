/**
 * Phase 2: Persistent verdict storage.
 *
 * JSON-file database at ~/.argus/verdicts.json.
 * Simple append-only store — good enough until volume justifies SQLite.
 *
 * Usage:
 *   const store = new VerdictStore();
 *   await store.addVerdict({ finding_id: 'REENT-001', ... });
 *   const stats = await store.getStats();
 *   console.log(`FP rate: ${(stats.fp_rate * 100).toFixed(1)}%`);
 */

import { readFile, writeFile, mkdir, open, unlink } from 'fs/promises';
import { existsSync } from 'fs';
import { homedir } from 'os';
import { join, dirname } from 'path';
import type { Verdict, VerdictStatus, VerdictStats } from './verdicts.js';
import { computeStats } from './verdicts.js';

const DEFAULT_DIR = join(homedir(), '.argus');
const DEFAULT_PATH = join(DEFAULT_DIR, 'verdicts.json');

/**
 * Minimal Verdict validation — checks required fields exist and have correct types.
 * Rejects corrupted/hand-edited entries instead of crashing downstream.
 */
function isValidVerdict(v: unknown): v is Verdict {
  if (!v || typeof v !== 'object') return false;
  const obj = v as Record<string, unknown>;
  return (
    typeof obj.finding_id === 'string' &&
    typeof obj.audit_id === 'string' &&
    typeof obj.status === 'string' &&
    typeof obj.timestamp === 'string'
  );
}

export class VerdictStore {
  private storePath: string;
  private verdicts: Verdict[] | null = null; // lazy loaded

  constructor(storePath?: string) {
    this.storePath = storePath ?? DEFAULT_PATH;
  }

  // ─── Core Operations ────────────────────────────────────────────────

  async addVerdict(verdict: Verdict): Promise<void> {
    const verdicts = await this.load();

    // Update existing verdict for same finding+audit, or append
    const idx = verdicts.findIndex(
      (v) => v.finding_id === verdict.finding_id && v.audit_id === verdict.audit_id,
    );
    if (idx >= 0) {
      verdicts[idx] = verdict;
    } else {
      verdicts.push(verdict);
    }

    this.verdicts = verdicts;
    await this.save();
  }

  async getVerdicts(filter?: {
    audit_id?: string;
    status?: VerdictStatus;
    finding_type?: string;
    protocol?: string;
  }): Promise<Verdict[]> {
    const verdicts = await this.load();

    if (!filter) return verdicts;

    return verdicts.filter((v) => {
      if (filter.audit_id && v.audit_id !== filter.audit_id) return false;
      if (filter.status && v.status !== filter.status) return false;
      if (filter.finding_type && v.finding_type !== filter.finding_type) return false;
      if (filter.protocol && v.protocol !== filter.protocol) return false;
      return true;
    });
  }

  async getStats(): Promise<VerdictStats> {
    const verdicts = await this.load();
    return computeStats(verdicts);
  }

  async export(format: 'json' | 'csv'): Promise<string> {
    const verdicts = await this.load();

    if (format === 'json') {
      return JSON.stringify(verdicts, null, 2);
    }

    // CSV export — RFC 4180 compliant
    const headers = [
      'finding_id', 'audit_id', 'trace_id', 'status',
      'reason', 'timestamp', 'protocol', 'finding_type', 'bounty_amount',
    ];
    const rows = verdicts.map((v) =>
      headers.map((h) => {
        const val = v[h as keyof Verdict];
        if (val === undefined || val === null) return '';
        const str = String(val);
        // RFC 4180: escape quotes as "", wrap in quotes if contains comma/quote/newline
        if (str.includes(',') || str.includes('"') || str.includes('\n')) {
          return `"${str.replace(/"/g, '""')}"`;
        }
        return str;
      }).join(','),
    );

    return [headers.join(','), ...rows].join('\n');
  }

  // ─── Persistence ────────────────────────────────────────────────────

  private async load(): Promise<Verdict[]> {
    if (this.verdicts !== null) return this.verdicts;

    if (!existsSync(this.storePath)) {
      this.verdicts = [];
      return this.verdicts;
    }

    try {
      const data = await readFile(this.storePath, 'utf-8');
      const parsed = JSON.parse(data) as unknown[];
      // Validate each entry — skip corrupted ones
      const valid = parsed.filter(isValidVerdict);
      if (valid.length < parsed.length) {
        console.error(
          `[VERDICTS] Warning: ${parsed.length - valid.length} invalid entries skipped in ${this.storePath}`,
        );
      }
      // Sort by timestamp ascending — temporal order matters for breaker
      this.verdicts = valid.sort(
        (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
      );
    } catch {
      this.verdicts = [];
    }

    return this.verdicts;
  }

  private async save(): Promise<void> {
    const dir = dirname(this.storePath);
    if (!existsSync(dir)) {
      await mkdir(dir, { recursive: true });
    }

    const lockPath = this.storePath + '.lock';

    // Atomic lock via O_EXCL (create-if-not-exists, fails if exists).
    // This is the only race-free way to do file locking in Node.
    // If lock exists and is stale (>10s), remove and retry once.
    let lockHandle;
    let lockAcquired = false;
    try {
      try {
        lockHandle = await open(lockPath, 'wx'); // O_CREAT | O_EXCL
        lockAcquired = true;
      } catch (lockErr) {
        // Lock exists — check if stale
        if ((lockErr as NodeJS.ErrnoException).code === 'EEXIST') {
          const { statSync } = await import('fs');
          try {
            const { mtimeMs } = statSync(lockPath);
            if (Date.now() - mtimeMs > 10_000) {
              await unlink(lockPath);
              lockHandle = await open(lockPath, 'wx');
              lockAcquired = true;
            } else {
              // Active lock — wait and retry once
              await new Promise((r) => setTimeout(r, 500));
              lockHandle = await open(lockPath, 'wx');
              lockAcquired = true;
            }
          } catch (retryErr) {
            throw new Error(
              `Could not acquire verdict store lock at ${lockPath}: ${
                retryErr instanceof Error ? retryErr.message : String(retryErr)
              }`,
            );
          }
        } else {
          throw lockErr;
        }
      }

      if (!lockAcquired || !lockHandle) {
        throw new Error(`Could not acquire verdict store lock at ${lockPath}`);
      }

      if (lockHandle) {
        await lockHandle.write(String(process.pid));
        await lockHandle.close();
      }

      await writeFile(this.storePath, JSON.stringify(this.verdicts ?? [], null, 2), 'utf-8');
    } finally {
      if (lockAcquired) {
        try {
          await unlink(lockPath);
        } catch { /* lock cleanup best-effort */ }
      }
    }
  }
}
