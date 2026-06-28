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

import { readFile, writeFile, mkdir, open, unlink, stat } from 'fs/promises';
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
    const verdicts = await this.withLock(async () => {
      const current = await this.readFromDisk();
      const idx = current.findIndex(
        (v) => v.finding_id === verdict.finding_id && v.audit_id === verdict.audit_id,
      );
      if (idx >= 0) {
        current[idx] = verdict;
      } else {
        current.push(verdict);
      }
      current.sort((a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime());
      await writeFile(this.storePath, JSON.stringify(current, null, 2), 'utf-8');
      return current;
    });

    this.verdicts = verdicts;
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
    this.verdicts = await this.readFromDisk();
    return this.verdicts;
  }

  private async ensureDir(): Promise<void> {
    const dir = dirname(this.storePath);
    if (!existsSync(dir)) {
      await mkdir(dir, { recursive: true });
    }
  }

  private async readFromDisk(): Promise<Verdict[]> {
    if (!existsSync(this.storePath)) {
      return [];
    }

    try {
      const data = await readFile(this.storePath, 'utf-8');
      const parsed = JSON.parse(data) as unknown[];
      const valid = parsed.filter(isValidVerdict);
      if (valid.length < parsed.length) {
        console.error(
          `[VERDICTS] Warning: ${parsed.length - valid.length} invalid entries skipped in ${this.storePath}`,
        );
      }
      return valid.sort(
        (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
      );
    } catch {
      return [];
    }
  }

  private async withLock<T>(operation: () => Promise<T>): Promise<T> {
    await this.ensureDir();
    const lockPath = this.storePath + '.lock';

    let lockHandle;
    let lockAcquired = false;
    try {
      try {
        lockHandle = await open(lockPath, 'wx');
        lockAcquired = true;
      } catch (lockErr) {
        if ((lockErr as NodeJS.ErrnoException).code === 'EEXIST') {
          try {
            const { mtimeMs } = await stat(lockPath);
            if (Date.now() - mtimeMs > 10_000) {
              await unlink(lockPath);
              lockHandle = await open(lockPath, 'wx');
              lockAcquired = true;
            } else {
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

      return await operation();
    } finally {
      if (lockAcquired) {
        try {
          await unlink(lockPath);
        } catch { /* lock cleanup best-effort */ }
      }
    }
  }
}
