import { lstat, readFile, readdir, realpath } from 'node:fs/promises';
import { resolve, sep } from 'node:path';

import {
  ProtocolOverlaySchema,
  type ProtocolOverlay,
} from './protocol-overlay-schema.js';

const MAX_OVERLAY_BYTES = 1024 * 1024;
const SAFE_OVERLAY_ID = /^[a-z0-9][a-z0-9-]{0,127}$/u;

function overlayRoot(): string {
  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) baseDir = baseDir.replace(/\/dist\/src\/context\b/u, '/src/context');
  return resolve(baseDir, '../knowledge/overlays');
}

function containedBy(path: string, root: string): boolean {
  const child = resolve(path);
  const parent = resolve(root);
  return child === parent || child.startsWith(parent + sep);
}

export async function loadProtocolOverlay(id: string): Promise<ProtocolOverlay> {
  if (!SAFE_OVERLAY_ID.test(id)) throw new Error('invalid protocol overlay id');
  const root = await realpath(overlayRoot());
  const names = (await readdir(root)).filter((name) => name.endsWith('.json')).sort();
  if (names.length > 128) throw new Error('protocol overlay catalog exceeds its bounded size');
  let match: ProtocolOverlay | undefined;
  for (const name of names) {
    const requested = resolve(root, name);
    if (!containedBy(requested, root)) throw new Error('protocol overlay path escapes the overlay root');
    const info = await lstat(requested);
    if (!info.isFile() || info.isSymbolicLink() || info.size > MAX_OVERLAY_BYTES) {
      throw new Error('protocol overlay must be a bounded regular file');
    }
    const canonical = await realpath(requested);
    if (!containedBy(canonical, root) || canonical !== requested) {
      throw new Error('protocol overlay must use its canonical in-root path');
    }
    const parsed = ProtocolOverlaySchema.parse(JSON.parse(await readFile(canonical, 'utf8')));
    if (parsed.id !== id) continue;
    if (match) throw new Error('protocol overlay id is duplicated');
    match = parsed;
  }
  if (!match) throw new Error('protocol overlay id was not found');
  return match;
}

export interface ProtocolOverlayActivationInput {
  explicitOptIn: boolean;
  primaryProfileId: string;
  evidence: Array<{
    kind: ProtocolOverlay['activation']['requireAny'][number]['kind'];
    value: string;
  }>;
}

export interface ProtocolOverlayActivationResult {
  active: boolean;
  matchedKinds: string[];
  matchedEvidenceCount: number;
  reason: 'active' | 'explicit-opt-in-required' | 'forbidden-primary-profile' | 'insufficient-evidence';
}

export function evaluateProtocolOverlayActivation(
  overlay: ProtocolOverlay,
  input: ProtocolOverlayActivationInput,
): ProtocolOverlayActivationResult {
  if (!input.explicitOptIn) {
    return { active: false, matchedKinds: [], matchedEvidenceCount: 0, reason: 'explicit-opt-in-required' };
  }
  if (overlay.activation.forbiddenPrimaryProfileIds.includes(input.primaryProfileId)) {
    return { active: false, matchedKinds: [], matchedEvidenceCount: 0, reason: 'forbidden-primary-profile' };
  }
  const accepted = new Map(overlay.activation.requireAny.map((entry) => [entry.kind, new Set(
    entry.values.map((value) => value.trim().toLowerCase()),
  )]));
  const matches = input.evidence.filter(({ kind, value }) => accepted.get(kind)?.has(value.trim().toLowerCase()));
  const matchedKinds = [...new Set(matches.map(({ kind }) => kind))].sort();
  const active = matchedKinds.length >= overlay.activation.minimumDistinctEvidenceKinds;
  return {
    active,
    matchedKinds,
    matchedEvidenceCount: matches.length,
    reason: active ? 'active' : 'insufficient-evidence',
  };
}

export function renderProtocolOverlayForRole(
  overlay: ProtocolOverlay,
  role: string,
): string {
  const assignments = role === 'validator'
    ? overlay.hunterAssignments
    : overlay.hunterAssignments.filter((assignment) => assignment.hunter === role);
  const checkIds = new Set(assignments.flatMap((assignment) => assignment.checkIds));
  const checks = role === 'validator'
    ? overlay.integrationChecks
    : overlay.integrationChecks.filter((check) => checkIds.has(check.id));
  return JSON.stringify({
    id: overlay.id,
    overlayKind: overlay.overlayKind,
    trustBoundaries: overlay.trustBoundaries,
    invariants: overlay.invariants,
    assignments,
    integrationChecks: checks,
    compositionPaths: role === 'chain-hunter' || role === 'adversarial' || role === 'validator'
      ? overlay.compositionPaths
      : [],
    falsePositiveControls: overlay.falsePositiveControls,
    behaviorClaimPrecedence: overlay.provenance.behaviorClaimPrecedence,
  });
}
