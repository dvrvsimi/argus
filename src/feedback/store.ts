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
import type { FileHandle } from 'fs/promises';
import { existsSync } from 'fs';
import { homedir, hostname } from 'os';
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
export function isValidVerdict(v: unknown): v is Verdict {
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

interface VerdictStoreLease {
  version: 1;
  token: string;
  pid: number;
  hostname: string;
  createdAt: number;
  heartbeatAt: number;
}

export interface VerdictStoreDependencies {
  now: () => number;
  sleep: (ms: number) => Promise<void>;
  uuid: () => string;
  hostname: () => string;
  isProcessAlive: (pid: number) => boolean;
  lockTimeoutMs: number;
  leaseDurationMs: number;
  heartbeatMs: number;
}

function processIsAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  if (pid === process.pid) return true;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

const DEFAULT_DEPENDENCIES: VerdictStoreDependencies = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((resolvePromise) => setTimeout(resolvePromise, ms)),
  uuid: () => randomUUID(),
  hostname: () => hostname(),
  isProcessAlive: processIsAlive,
  lockTimeoutMs: 15_000,
  leaseDurationMs: 60_000,
  heartbeatMs: 5_000,
};

function isLease(value: unknown): value is VerdictStoreLease {
  if (!value || typeof value !== 'object') return false;
  const lease = value as Record<string, unknown>;
  return lease.version === 1 &&
    typeof lease.token === 'string' &&
    Number.isInteger(lease.pid) &&
    typeof lease.hostname === 'string' &&
    typeof lease.createdAt === 'number' &&
    typeof lease.heartbeatAt === 'number';
}

async function writeLease(handle: FileHandle, lease: VerdictStoreLease): Promise<void> {
  const data = Buffer.from(JSON.stringify(lease), 'utf-8');
  await handle.truncate(0);
  await handle.write(data, 0, data.length, 0);
  await handle.sync();
}

export interface VerdictStoreRepairResult {
  repaired: boolean;
  retained: number;
  discarded: number;
  quarantinePath?: string;
}

export class VerdictStore {
  private storePath: string;
  private readonly dependencies: VerdictStoreDependencies;

  constructor(storePath?: string, dependencies: Partial<VerdictStoreDependencies> = {}) {
    this.storePath = storePath ?? (process.env.ARGUS_VERDICT_STORE?.trim() || DEFAULT_PATH);
    this.dependencies = { ...DEFAULT_DEPENDENCIES, ...dependencies };
  }

  // ─── Core Operations ────────────────────────────────────────────────

  async addVerdict(verdict: Verdict): Promise<void> {
    if (!isValidVerdict(verdict)) {
      throw new Error('Invalid verdict: required identifiers, status, timestamp, and optional fields must satisfy the verdict schema.');
    }
    await this.withLock(async () => {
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
      await writeFileAtomically(this.storePath, JSON.stringify(current, null, 2), 'utf-8', {
        mode: 0o600,
        durable: true,
      });
    });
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
    // Always re-read: an already-loaded instance must observe commits made by
    // another process or store instance.
    return this.readFromDisk();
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
    const token = `${process.pid}:${this.dependencies.uuid()}`;
    const deadline = this.dependencies.now() + this.dependencies.lockTimeoutMs;
    let lockHandle: FileHandle | null = null;
    let heartbeat: NodeJS.Timeout | null = null;
    let heartbeatWrite: Promise<void> | null = null;
    try {
      while (!lockHandle) {
        try {
          const candidate = await open(lockPath, 'wx', 0o600);
          const now = this.dependencies.now();
          const lease: VerdictStoreLease = {
            version: 1,
            token,
            pid: process.pid,
            hostname: this.dependencies.hostname(),
            createdAt: now,
            heartbeatAt: now,
          };
          try {
            await writeLease(candidate, lease);
          } catch (writeError) {
            await candidate.close().catch(() => {});
            await unlink(lockPath).catch(() => {});
            throw writeError;
          }
          lockHandle = candidate;
          let heartbeatBusy = false;
          heartbeat = setInterval(() => {
            if (heartbeatBusy || !lockHandle) return;
            heartbeatBusy = true;
            lease.heartbeatAt = this.dependencies.now();
            heartbeatWrite = writeLease(lockHandle, lease)
              .catch(() => { /* acquisition owner will release or time out normally */ })
              .finally(() => { heartbeatBusy = false; });
          }, this.dependencies.heartbeatMs);
          heartbeat.unref();
          break;
        } catch (lockErr) {
          if ((lockErr as NodeJS.ErrnoException).code !== 'EEXIST') throw lockErr;
          try {
            const [{ mtimeMs }, rawLease] = await Promise.all([
              stat(lockPath),
              readFile(lockPath, 'utf-8').catch(() => ''),
            ]);
            let parsedLease: VerdictStoreLease | null = null;
            try {
              const parsed = JSON.parse(rawLease) as unknown;
              if (isLease(parsed)) parsedLease = parsed;
            } catch {
              // Invalid lock files are recoverable only after an extended
              // stale interval, never immediately.
            }
            const lastHeartbeat = parsedLease?.heartbeatAt ?? mtimeMs;
            const staleFor = this.dependencies.now() - Math.max(mtimeMs, lastHeartbeat);
            const sameHost = parsedLease?.hostname === this.dependencies.hostname();
            const ownerAlive = Boolean(parsedLease && sameHost && this.dependencies.isProcessAlive(parsedLease.pid));
            const recoverable = parsedLease
              ? staleFor > this.dependencies.leaseDurationMs && !ownerAlive
              : staleFor > this.dependencies.leaseDurationMs * 2;
            if (recoverable) {
              // Rename, rather than unlink, so a concurrent recovery cannot
              // delete a newly-acquired lock at the same path.
              const stalePath = `${lockPath}.${this.dependencies.uuid()}.stale`;
              await rename(lockPath, stalePath);
              await unlink(stalePath).catch(() => {});
            }
          } catch (recoveryErr) {
            const code = (recoveryErr as NodeJS.ErrnoException).code;
            if (code !== 'ENOENT' && code !== 'EEXIST') throw recoveryErr;
          }
          if (this.dependencies.now() >= deadline) {
            throw new Error(`Timed out acquiring verdict store lock at ${lockPath}`);
          }
          await this.dependencies.sleep(25 + Math.floor(Math.random() * 50));
        }
      }

      if (!lockHandle) {
        throw new Error(`Could not acquire verdict store lock at ${lockPath}`);
      }

      return await operation();
    } finally {
      if (heartbeat) clearInterval(heartbeat);
      await heartbeatWrite;
      if (lockHandle) {
        await lockHandle.close().catch(() => {});
        try {
          const raw = await readFile(lockPath, 'utf-8');
          const current = JSON.parse(raw) as unknown;
          if (isLease(current) && current.token === token) await unlink(lockPath);
        } catch { /* lock cleanup best-effort */ }
      }
    }
  }

  /**
   * Explicit, recoverable repair. The original file is quarantined beside the
   * store; valid array entries are retained, malformed/untyped entries are
   * discarded, and no repair happens implicitly during ordinary reads.
   */
  async repair(): Promise<VerdictStoreRepairResult> {
    return this.withLock(async () => {
      if (!existsSync(this.storePath)) return { repaired: false, retained: 0, discarded: 0 };
      const raw = await readFile(this.storePath, 'utf-8');
      let parsed: unknown = null;
      try { parsed = JSON.parse(raw) as unknown; } catch { /* quarantine malformed JSON */ }
      if (Array.isArray(parsed) && parsed.every(isValidVerdict)) {
        return { repaired: false, retained: parsed.length, discarded: 0 };
      }
      const valid = Array.isArray(parsed) ? parsed.filter(isValidVerdict) : [];
      const discarded = Array.isArray(parsed) ? parsed.length - valid.length : 1;
      const quarantinePath = `${this.storePath}.${this.dependencies.now()}.${this.dependencies.uuid()}.corrupt`;
      await rename(this.storePath, quarantinePath);
      try {
        await writeFileAtomically(this.storePath, JSON.stringify(valid, null, 2), 'utf-8', {
          mode: 0o600,
          durable: true,
        });
      } catch (error) {
        await rename(quarantinePath, this.storePath).catch(() => {});
        throw error;
      }
      return { repaired: true, retained: valid.length, discarded, quarantinePath };
    });
  }
}
