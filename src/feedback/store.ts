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

import { randomUUID } from 'crypto';
import { readFile, mkdir, open, unlink, stat, rename } from 'fs/promises';
import { existsSync } from 'fs';
import { homedir } from 'os';
import { join, dirname } from 'path';
import type { Verdict, VerdictStatus, VerdictStats } from './verdicts.js';
import { computeStats } from './verdicts.js';
import { writeFileAtomically } from '../utils/atomic-file.js';

const DEFAULT_DIR = join(homedir(), '.argus');
const DEFAULT_PATH = join(DEFAULT_DIR, 'verdicts.json');
const VERDICT_STATUSES = new Set<VerdictStatus>([
  'true_positive', 'true_but_known', 'false_positive', 'not_applicable',
  'submitted', 'accepted', 'rejected', 'pending',
]);

/**
 * Minimal Verdict validation — checks required fields exist and have correct types.
 * Rejects corrupted/hand-edited entries instead of crashing downstream.
 */
function isValidVerdict(v: unknown): v is Verdict {
  if (!v || typeof v !== 'object') return false;
  const obj = v as Record<string, unknown>;
  const optionalString = (name: string): boolean => obj[name] === undefined || typeof obj[name] === 'string';
  return (
    typeof obj.finding_id === 'string' && obj.finding_id.length > 0 &&
    typeof obj.audit_id === 'string' && obj.audit_id.length > 0 &&
    typeof obj.trace_id === 'string' &&
    typeof obj.status === 'string' && VERDICT_STATUSES.has(obj.status as VerdictStatus) &&
    typeof obj.timestamp === 'string' && Number.isFinite(Date.parse(obj.timestamp)) &&
    optionalString('reason') &&
    optionalString('protocol') &&
    optionalString('finding_type') &&
    (obj.bounty_amount === undefined ||
      (typeof obj.bounty_amount === 'number' && Number.isFinite(obj.bounty_amount) && obj.bounty_amount >= 0))
  );
}

export class VerdictStore {
  private storePath: string;
  private verdicts: Verdict[] | null = null; // lazy loaded

  constructor(storePath?: string) {
    this.storePath = storePath ?? (process.env.ARGUS_VERDICT_STORE?.trim() || DEFAULT_PATH);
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
      await writeFileAtomically(this.storePath, JSON.stringify(current, null, 2));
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

    let data: string;
    try {
      data = await readFile(this.storePath, 'utf-8');
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return [];
      throw error;
    }

    let parsed: unknown;
    try {
      parsed = JSON.parse(data);
    } catch (error) {
      throw new Error(
        `Verdict store at ${this.storePath} is malformed; refusing to replace existing history. Repair or move the file before writing new verdicts.`,
        { cause: error },
      );
    }

    if (!Array.isArray(parsed)) {
      throw new Error(
        `Verdict store at ${this.storePath} must contain a JSON array; refusing to replace existing history.`,
      );
    }

    const invalidIndex = parsed.findIndex((entry) => !isValidVerdict(entry));
    if (invalidIndex >= 0) {
      throw new Error(
        `Verdict store at ${this.storePath} contains an invalid entry at index ${invalidIndex}; refusing to replace existing history.`,
      );
    }

    return (parsed as Verdict[]).sort(
      (a, b) => new Date(a.timestamp).getTime() - new Date(b.timestamp).getTime(),
    );
  }

  private async withLock<T>(operation: () => Promise<T>): Promise<T> {
    await this.ensureDir();
    const lockPath = this.storePath + '.lock';
    const token = `${process.pid}:${randomUUID()}`;
    const deadline = Date.now() + 15_000;
    const staleAfterMs = 60_000;
    let lockAcquired = false;
    try {
      while (!lockAcquired) {
        try {
          const lockHandle = await open(lockPath, 'wx');
          try {
            await lockHandle.write(token);
            await lockHandle.close();
          } catch (writeError) {
            await lockHandle.close().catch(() => {});
            await unlink(lockPath).catch(() => {});
            throw writeError;
          }
          lockAcquired = true;
          break;
        } catch (lockErr) {
          if ((lockErr as NodeJS.ErrnoException).code !== 'EEXIST') throw lockErr;
          try {
            const { mtimeMs } = await stat(lockPath);
            if (Date.now() - mtimeMs > staleAfterMs) {
              // Rename, rather than unlink, the stale inode. If another
              // process won recovery or acquired a new lock, rename fails
              // without deleting that process's lock.
              const stalePath = `${lockPath}.${randomUUID()}.stale`;
              await rename(lockPath, stalePath);
              await unlink(stalePath).catch(() => {});
            }
          } catch (recoveryErr) {
            const code = (recoveryErr as NodeJS.ErrnoException).code;
            if (code !== 'ENOENT' && code !== 'EEXIST') throw recoveryErr;
          }
          if (Date.now() >= deadline) {
            throw new Error(`Timed out acquiring verdict store lock at ${lockPath}`);
          }
          await new Promise((resolvePromise) => setTimeout(resolvePromise, 25 + Math.floor(Math.random() * 50)));
        }
      }

      if (!lockAcquired) {
        throw new Error(`Could not acquire verdict store lock at ${lockPath}`);
      }

      return await operation();
    } finally {
      if (lockAcquired) {
        try {
          const currentToken = await readFile(lockPath, 'utf-8');
          if (currentToken === token) await unlink(lockPath);
        } catch { /* lock cleanup best-effort */ }
      }
    }
  }
}
