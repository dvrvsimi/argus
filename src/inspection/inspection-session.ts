import { createHash, randomUUID } from 'node:crypto';
import { join, relative, resolve } from 'node:path';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { getAuditRuntimeState, type AuditRuntimeState } from '../runtime/audit-runtime-state.js';
import { acquisitionGroupRootFor, immunefiAcquisitionDir, vulnerableReposDir } from '../runtime/paths.js';
import { createPlatformTargetInspectionBroker } from './sandbox-runner.js';
import type { TargetInspectionBroker } from './target-inspection.js';

/** One broker/cursor namespace shared by logical calls in exactly one audit. */
export interface InspectionSession {
  readonly id: string;
  readonly auditId: string;
  readonly policySha256: string;
  readonly root: string;
  readonly broker: TargetInspectionBroker;
}

const sessions = new WeakMap<AuditRuntimeState, Map<string, InspectionSession>>();
const issued = new WeakSet<InspectionSession>();
const owners = new WeakMap<InspectionSession, AuditRuntimeState | undefined>();

function policyIdentity(cwd: string, policy?: RepositoryAccessPolicy): string {
  return createHash('sha256').update(JSON.stringify({
    root: resolve(cwd),
    policyRoot: policy ? resolve(policy.root) : null,
    scoped: policy?.scoped ?? false,
    primary: [...(policy?.primary ?? [])].sort(),
    evidence: [...(policy?.evidence ?? [])].sort(),
    excluded: [...(policy?.excluded ?? [])].sort(),
    scopeSource: policy?.scopeSource ?? null,
    scopeKind: policy?.scopeKind ?? null,
  })).digest('hex');
}

/** Fixed diagnostic: never interpolate roots, source paths, or caller data. */
export function validateInspectionSession(
  session: InspectionSession,
  cwd: string,
  policy?: RepositoryAccessPolicy,
): void {
  const state = getAuditRuntimeState();
  if (!issued.has(session) || session.root !== resolve(cwd) ||
    session.policySha256 !== policyIdentity(cwd, policy) ||
    owners.get(session) !== state) {
    throw new Error('Inspection session does not match the current audit source policy');
  }
}

export function getInspectionSession(cwd: string, policy?: RepositoryAccessPolicy): InspectionSession {
  const root = resolve(cwd);
  if (policy && resolve(policy.root) !== root) {
    throw new Error('Inspection session root does not match the source policy');
  }
  const state = getAuditRuntimeState();
  const digest = policyIdentity(root, policy);
  let cache = state ? sessions.get(state) : undefined;
  if (state && !cache) {
    cache = new Map();
    sessions.set(state, cache);
  }
  const existing = cache?.get(digest);
  if (existing) return existing;
  const acquisitionGroup = immunefiAcquisitionDir();
  const vulnerableGroup = acquisitionGroupRootFor(root, vulnerableReposDir());
  const allowedFiles = policy?.scoped
    ? [...new Set([...policy.primary, ...policy.evidence])]
      .filter((file) => !policy.excluded.has(file))
      .sort()
    : undefined;
  const exactScopedVulnerableGroup = Boolean(
    allowedFiles?.length && vulnerableGroup && root === resolve(vulnerableGroup),
  );
  const relativeToGroup = relative(acquisitionGroup, root).split('\\').join('/');
  const auditGroup = relativeToGroup && !relativeToGroup.startsWith('../')
    ? join(acquisitionGroup, relativeToGroup.split('/')[0]) : undefined;
  const auditId = state?.auditId ?? `standalone-${randomUUID()}`;
  const session: InspectionSession = Object.freeze({
    id: randomUUID(), auditId, policySha256: digest, root,
    broker: createPlatformTargetInspectionBroker({
      auditId,
      roots: [{ id: 'repo', path: root, role: 'target', allowedDirectories: ['.'],
        ...(allowedFiles ? { allowedFiles } : {}),
        excludedFiles: [...(policy?.excluded ?? [])],
      }],
      forbiddenRoots: [vulnerableReposDir(), ...(!exactScopedVulnerableGroup && vulnerableGroup ? [vulnerableGroup] : []),
        acquisitionGroup, ...(auditGroup ? [auditGroup] : [])],
      excludedPrefixes: ['test/vulnerable-repos'],
    }),
  });
  issued.add(session);
  owners.set(session, state);
  cache?.set(digest, session);
  return session;
}
