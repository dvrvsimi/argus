import { createHash, randomUUID } from 'node:crypto';
import { link, lstat, mkdir, readFile, readdir, unlink, writeFile } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';

import { z } from 'zod';

import { CandidateSchema } from '../engine/tools.js';

const SHA256 = /^[a-f0-9]{64}$/u;
const SAFE_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const MAX_CHECKPOINT_BYTES = 1024 * 1024;

const safeIdSchema = z.string().regex(SAFE_ID);
const sha256Schema = z.string().regex(SHA256);
export const ManualReviewSourcePathSchema = z.string().min(1).max(4_096).refine((value) => {
  if (isAbsolute(value) || /\p{Cc}/u.test(value)) return false;
  const normalized = value.replaceAll('\\', '/');
  return normalized !== '.' && !normalized.startsWith('/') &&
    !normalized.split('/').some((part) => part === '' || part === '.' || part === '..');
}, 'must be a normalized relative source path');

export const ManualReviewCandidateSchema = CandidateSchema.pick({
  id: true,
  type: true,
  status: true,
  severityGuess: true,
  location: true,
  hypothesis: true,
  evidence: true,
  nextProbe: true,
  blocker: true,
  rootCause: true,
  invariant: true,
  actor: true,
  controlledVariables: true,
  impactAsset: true,
  falsificationCondition: true,
  probeType: true,
  runtimeDependency: true,
  severityRationale: true,
  duplicateRisk: true,
}).extend({
  location: z.object({
    file: ManualReviewSourcePathSchema,
    function: z.string().min(1).max(512).optional(),
    line: z.number().int().positive().optional(),
    endLine: z.number().int().positive().optional(),
  }).strict(),
  evidenceHandleIds: z.array(safeIdSchema).max(64).default([]),
}).strict();

export const ManualReviewUnitResultSchema = z.object({
  schemaVersion: z.literal(1),
  auditId: safeIdSchema,
  sourceBundleIdentity: sha256Schema,
  baseCheckpointSha256: sha256Schema,
  unitId: safeIdSchema,
  coverageStatus: z.enum(['complete', 'partial', 'degraded']),
  inspectedLocations: z.array(z.object({
    file: ManualReviewSourcePathSchema,
    functions: z.array(z.string().min(1).max(512)).max(64),
    evidenceHandleIds: z.array(safeIdSchema).max(64),
  }).strict()).max(128),
  candidates: z.array(ManualReviewCandidateSchema).max(128),
  disprovedClaims: z.array(z.object({
    id: safeIdSchema,
    reason: z.string().min(1).max(8_192),
    evidenceHandleIds: z.array(safeIdSchema).max(64),
  }).strict()).max(128),
  openQuestions: z.array(z.string().min(1).max(4_096)).max(128),
  coverageNotes: z.array(z.string().min(1).max(4_096)).max(128),
}).strict();

const ManualReviewCheckpointPayloadSchema = z.object({
  schemaVersion: z.literal(1),
  auditId: safeIdSchema,
  sourceBundleIdentity: sha256Schema,
  sequence: z.number().int().nonnegative(),
  previousCheckpointSha256: sha256Schema.nullable(),
  plannedUnitIds: z.array(safeIdSchema).min(1).max(512),
  completedUnits: z.array(ManualReviewUnitResultSchema).max(512),
  remainingUnitIds: z.array(safeIdSchema).max(512),
}).strict();

export const ManualReviewCheckpointSchema = ManualReviewCheckpointPayloadSchema.extend({
  checkpointSha256: sha256Schema,
}).strict();

export type ManualReviewCandidate = z.infer<typeof ManualReviewCandidateSchema>;
export type ManualReviewUnitResult = z.infer<typeof ManualReviewUnitResultSchema>;
export type ManualReviewCheckpoint = z.infer<typeof ManualReviewCheckpointSchema>;
type ManualReviewCheckpointPayload = z.infer<typeof ManualReviewCheckpointPayloadSchema>;

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) =>
    `${JSON.stringify(key)}:${canonicalJson(record[key])}`
  ).join(',')}}`;
}

export function manualReviewCheckpointHash(payload: ManualReviewCheckpointPayload): string {
  return createHash('sha256').update(canonicalJson(payload), 'utf8').digest('hex');
}

export function serializeManualReviewCheckpoint(checkpointValue: unknown): string {
  return canonicalJson(verifyManualReviewCheckpoint(checkpointValue));
}

function sealCheckpoint(payload: ManualReviewCheckpointPayload): ManualReviewCheckpoint {
  const parsed = ManualReviewCheckpointPayloadSchema.parse(payload);
  return ManualReviewCheckpointSchema.parse({
    ...parsed,
    checkpointSha256: manualReviewCheckpointHash(parsed),
  });
}

export function verifyManualReviewCheckpoint(value: unknown): ManualReviewCheckpoint {
  const checkpoint = ManualReviewCheckpointSchema.parse(value);
  const { checkpointSha256, ...payload } = checkpoint;
  if (manualReviewCheckpointHash(payload) !== checkpointSha256) {
    throw new Error('manual review checkpoint hash mismatch');
  }
  if (checkpoint.sequence !== checkpoint.completedUnits.length) {
    throw new Error('manual review checkpoint sequence does not match completed units');
  }
  const planned = new Set(checkpoint.plannedUnitIds);
  if (planned.size !== checkpoint.plannedUnitIds.length) {
    throw new Error('manual review checkpoint contains duplicate planned unit IDs');
  }
  const completed = new Set<string>();
  let reconstructed = sealCheckpoint({
    schemaVersion: 1,
    auditId: checkpoint.auditId,
    sourceBundleIdentity: checkpoint.sourceBundleIdentity,
    sequence: 0,
    previousCheckpointSha256: null,
    plannedUnitIds: [...checkpoint.plannedUnitIds],
    completedUnits: [],
    remainingUnitIds: [...checkpoint.plannedUnitIds],
  });
  for (const unit of checkpoint.completedUnits) {
    if (!planned.has(unit.unitId) || completed.has(unit.unitId)) {
      throw new Error('manual review checkpoint contains an invalid completed unit');
    }
    if (unit.auditId !== checkpoint.auditId || unit.sourceBundleIdentity !== checkpoint.sourceBundleIdentity) {
      throw new Error('manual review checkpoint contains a cross-audit unit');
    }
    if (unit.baseCheckpointSha256 !== reconstructed.checkpointSha256) {
      throw new Error('manual review checkpoint contains a broken unit hash chain');
    }
    completed.add(unit.unitId);
    const completedUnits = [...reconstructed.completedUnits, unit];
    reconstructed = sealCheckpoint({
      schemaVersion: 1,
      auditId: checkpoint.auditId,
      sourceBundleIdentity: checkpoint.sourceBundleIdentity,
      sequence: reconstructed.sequence + 1,
      previousCheckpointSha256: reconstructed.checkpointSha256,
      plannedUnitIds: [...checkpoint.plannedUnitIds],
      completedUnits,
      remainingUnitIds: checkpoint.plannedUnitIds.filter((unitId) => !completed.has(unitId)),
    });
  }
  const expectedRemaining = checkpoint.plannedUnitIds.filter((unitId) => !completed.has(unitId));
  if (JSON.stringify(expectedRemaining) !== JSON.stringify(checkpoint.remainingUnitIds)) {
    throw new Error('manual review checkpoint remaining-unit accounting mismatch');
  }
  if (
    reconstructed.checkpointSha256 !== checkpoint.checkpointSha256 ||
    reconstructed.previousCheckpointSha256 !== checkpoint.previousCheckpointSha256
  ) {
    throw new Error('manual review checkpoint chain does not reconstruct to its terminal hash');
  }
  return checkpoint;
}

export function createManualReviewCheckpoint(input: {
  auditId: string;
  sourceBundleIdentity: string;
  plannedUnitIds: string[];
}): ManualReviewCheckpoint {
  const uniqueUnits = new Set(input.plannedUnitIds);
  if (uniqueUnits.size !== input.plannedUnitIds.length) {
    throw new Error('manual review plan contains duplicate unit IDs');
  }
  return sealCheckpoint({
    schemaVersion: 1,
    auditId: input.auditId,
    sourceBundleIdentity: input.sourceBundleIdentity,
    sequence: 0,
    previousCheckpointSha256: null,
    plannedUnitIds: [...input.plannedUnitIds],
    completedUnits: [],
    remainingUnitIds: [...input.plannedUnitIds],
  });
}

export function appendManualReviewUnit(
  checkpointValue: unknown,
  unitValue: unknown,
): ManualReviewCheckpoint {
  const checkpoint = verifyManualReviewCheckpoint(checkpointValue);
  const unit = ManualReviewUnitResultSchema.parse(unitValue);
  if (
    unit.auditId !== checkpoint.auditId ||
    unit.sourceBundleIdentity !== checkpoint.sourceBundleIdentity
  ) {
    throw new Error('manual review unit belongs to a different audit or source bundle');
  }
  if (unit.baseCheckpointSha256 !== checkpoint.checkpointSha256) {
    throw new Error('manual review unit was produced from a stale or substituted checkpoint');
  }
  if (!checkpoint.remainingUnitIds.includes(unit.unitId)) {
    throw new Error('manual review unit is not open in the current checkpoint');
  }
  const completedUnits = [...checkpoint.completedUnits, unit];
  return sealCheckpoint({
    schemaVersion: 1,
    auditId: checkpoint.auditId,
    sourceBundleIdentity: checkpoint.sourceBundleIdentity,
    sequence: checkpoint.sequence + 1,
    previousCheckpointSha256: checkpoint.checkpointSha256,
    plannedUnitIds: [...checkpoint.plannedUnitIds],
    completedUnits,
    remainingUnitIds: checkpoint.plannedUnitIds.filter((unitId) =>
      !completedUnits.some((completed) => completed.unitId === unitId)
    ),
  });
}

function checkpointFileName(checkpoint: ManualReviewCheckpoint): string {
  return `checkpoint-${String(checkpoint.sequence).padStart(4, '0')}-${checkpoint.checkpointSha256}.json`;
}

function containedBy(path: string, root: string): boolean {
  const child = resolve(path);
  const parent = resolve(root);
  return child === parent || child.startsWith(parent + sep);
}

async function prepareAuditDirectory(root: string, auditId: string): Promise<string> {
  if (!SAFE_ID.test(auditId)) throw new Error('manual review audit ID is unsafe');
  const resolvedRoot = resolve(root);
  await mkdir(resolvedRoot, { recursive: true, mode: 0o700 });
  const rootInfo = await lstat(resolvedRoot);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) {
    throw new Error('manual review root must be a real directory');
  }
  const auditDirectory = resolve(resolvedRoot, auditId);
  if (!containedBy(auditDirectory, resolvedRoot)) throw new Error('manual review path escapes its root');
  await mkdir(auditDirectory, { recursive: true, mode: 0o700 });
  const auditInfo = await lstat(auditDirectory);
  if (!auditInfo.isDirectory() || auditInfo.isSymbolicLink()) {
    throw new Error('manual review audit path must be a real directory');
  }
  if ((auditInfo.mode & 0o077) !== 0) {
    throw new Error('manual review audit directory must not be group- or world-accessible');
  }
  return auditDirectory;
}

async function verifyExistingCheckpointFile(
  path: string,
  expected: ManualReviewCheckpoint,
): Promise<void> {
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_CHECKPOINT_BYTES) {
    throw new Error('existing manual review checkpoint is not a bounded regular file');
  }
  const existing = verifyManualReviewCheckpoint(JSON.parse(await readFile(path, 'utf8')) as unknown);
  if (
    existing.checkpointSha256 !== expected.checkpointSha256 ||
    serializeManualReviewCheckpoint(existing) !== serializeManualReviewCheckpoint(expected)
  ) {
    throw new Error('existing manual review checkpoint conflicts with the active checkpoint');
  }
}

export async function persistManualReviewCheckpoint(
  root: string,
  checkpointValue: unknown,
): Promise<string> {
  const checkpoint = verifyManualReviewCheckpoint(checkpointValue);
  const auditDirectory = await prepareAuditDirectory(root, checkpoint.auditId);
  const finalPath = join(auditDirectory, checkpointFileName(checkpoint));
  const temporaryPath = join(auditDirectory, `.checkpoint-${randomUUID()}.tmp`);
  const content = `${canonicalJson(checkpoint)}\n`;
  if (Buffer.byteLength(content, 'utf8') > MAX_CHECKPOINT_BYTES) {
    throw new Error('manual review checkpoint exceeds the byte limit');
  }
  await writeFile(temporaryPath, content, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  try {
    // The immutable checkpoint name includes its content hash. link() is an
    // atomic no-clobber publication step on the same filesystem.
    try {
      await link(temporaryPath, finalPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
      await verifyExistingCheckpointFile(finalPath, checkpoint);
    }
  } finally {
    await unlink(temporaryPath).catch(() => undefined);
  }
  return finalPath;
}

export async function loadLatestManualReviewCheckpoint(input: {
  root: string;
  auditId: string;
  sourceBundleIdentity: string;
}): Promise<ManualReviewCheckpoint | undefined> {
  const auditDirectory = await prepareAuditDirectory(input.root, input.auditId);
  const names = (await readdir(auditDirectory))
    .filter((name) => /^checkpoint-\d{4}-[a-f0-9]{64}\.json$/u.test(name))
    .sort();
  if (names.length === 0) return undefined;
  const name = names.at(-1)!;
  const path = join(auditDirectory, name);
  const info = await lstat(path);
  if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_CHECKPOINT_BYTES) {
    throw new Error('manual review checkpoint must be a bounded regular file');
  }
  const checkpoint = verifyManualReviewCheckpoint(JSON.parse(await readFile(path, 'utf8')) as unknown);
  if (checkpointFileName(checkpoint) !== name) {
    throw new Error('manual review checkpoint filename does not match its bound content');
  }
  if (
    checkpoint.auditId !== input.auditId ||
    checkpoint.sourceBundleIdentity !== input.sourceBundleIdentity
  ) {
    throw new Error('manual review checkpoint does not match the active audit source');
  }
  return checkpoint;
}
