import { getAuditRuntimeState } from '../runtime/audit-runtime-state.js';

/**
 * Liveness canary for logical provider calls. Provider adapters own their
 * transport deadlines and teardown, while the coordinator owns audit-wave
 * parallelism. A lost wakeup in orchestration glue is otherwise invisible:
 * the event loop stays alive and nothing ever prints.
 * This module keeps a per-audit registry of in-flight logical calls plus a
 * periodic monitor so a stall announces itself in minutes with the exact
 * stuck call names and phases.
 *
 * Staleness is judged per call from its own last-activity timestamp, so one
 * busy call can never mask another stalled call. Adapters refresh activity
 * through content-free heartbeats (ModelCallOptions.onActivity), so a call
 * that is genuinely streaming or processing tool callbacks does not read as
 * stale.
 */

export interface InFlightLogicalCall {
  callId: string;
  callName: string;
  role: string;
  provider?: string;
  model?: string;
  /**
   * Last runner phase transition, e.g. 'route',
   * 'attempt:codex/gpt-5.5', 'retry-wait:kimi'.
   */
  phase: string;
  startedMs: number;
  /** Last phase change OR content-free transport/tool heartbeat. */
  updatedMs: number;
}

export interface ProviderLivenessSnapshot {
  nowMs: number;
  /** The scope this snapshot covers, or undefined when aggregating all scopes. */
  scopeKey?: string;
  /** Milliseconds since the last registry event; null when no event was ever recorded. */
  quietMs: number | null;
  inFlight: readonly InFlightLogicalCall[];
  /** Calls whose own last activity is older than the monitor's stale threshold. */
  stale: readonly InFlightLogicalCall[];
}

/** Registry bucket for calls made outside an audit runtime scope (tests, tooling). */
export const UNSCOPED_LIVENESS_KEY = '(unscoped)';
/** Maximum stale calls listed individually in a STALL-SUSPECT line. */
export const LIVENESS_MAX_DETAIL_CALLS = 10;

const registries = new Map<string, Map<string, InFlightLogicalCall>>();
const lastEventMsByScope = new Map<string, number>();

function noteScopeEvent(scopeKey: string, nowMs: number): void {
  lastEventMsByScope.set(scopeKey, nowMs);
}

/** Registration records the caller's audit scope; later lookups find the call by id. */
export function registerLogicalCall(callId: string, callName: string, role: string): void {
  const scopeKey = getAuditRuntimeState()?.auditId ?? UNSCOPED_LIVENESS_KEY;
  const now = Date.now();
  let bucket = registries.get(scopeKey);
  if (!bucket) {
    bucket = new Map();
    registries.set(scopeKey, bucket);
  }
  bucket.set(callId, { callId, callName, role, phase: 'route', startedMs: now, updatedMs: now });
  noteScopeEvent(scopeKey, now);
}

function findCall(callId: string): { scopeKey: string; entry: InFlightLogicalCall } | undefined {
  for (const [scopeKey, bucket] of registries) {
    const entry = bucket.get(callId);
    if (entry) return { scopeKey, entry };
  }
  return undefined;
}

export function updateLogicalCallPhase(callId: string, phase: string, provider?: string, model?: string): void {
  const found = findCall(callId);
  if (!found) return;
  found.entry.phase = phase;
  if (provider !== undefined) found.entry.provider = provider;
  if (model !== undefined) found.entry.model = model;
  found.entry.updatedMs = Date.now();
  noteScopeEvent(found.scopeKey, found.entry.updatedMs);
}

/** Content-free heartbeat: marks transport/tool progress without changing the phase. */
export function touchLogicalCall(callId: string): void {
  const found = findCall(callId);
  if (!found) return;
  found.entry.updatedMs = Date.now();
  noteScopeEvent(found.scopeKey, found.entry.updatedMs);
}

export function unregisterLogicalCall(callId: string): void {
  const found = findCall(callId);
  if (!found) return;
  registries.get(found.scopeKey)?.delete(callId);
  noteScopeEvent(found.scopeKey, Date.now());
}

/** Drop every call registered under one audit scope (audit termination cleanup). */
export function clearProviderLivenessScope(scopeKey: string): void {
  registries.delete(scopeKey);
  lastEventMsByScope.delete(scopeKey);
}

/** Test hook: drop all registry state across every scope. */
export function resetProviderLiveness(): void {
  registries.clear();
  lastEventMsByScope.clear();
}

export function providerLivenessSnapshot(
  nowMs = Date.now(),
  scopeKey?: string,
  staleThresholdMs = Number.POSITIVE_INFINITY,
): ProviderLivenessSnapshot {
  const scopeKeys = scopeKey !== undefined ? [scopeKey] : [...registries.keys()];
  const inFlight: InFlightLogicalCall[] = [];
  let lastEventMs: number | undefined;
  for (const key of scopeKeys) {
    for (const entry of registries.get(key)?.values() ?? []) {
      inFlight.push(entry);
    }
    const scopeLast = lastEventMsByScope.get(key);
    if (scopeLast !== undefined) lastEventMs = Math.max(lastEventMs ?? 0, scopeLast);
  }
  inFlight.sort((a, b) => a.startedMs - b.startedMs);
  return {
    nowMs,
    scopeKey,
    quietMs: lastEventMs === undefined ? null : Math.max(0, nowMs - lastEventMs),
    inFlight,
    stale: inFlight.filter((entry) => nowMs - entry.updatedMs >= staleThresholdMs),
  };
}

function formatAge(ms: number): string {
  return `${(ms / 60_000).toFixed(1)}m`;
}

function scopeLabel(scopeKey: string | undefined): string {
  return scopeKey && scopeKey !== UNSCOPED_LIVENESS_KEY ? ` audit=${scopeKey.slice(0, 8)}` : '';
}

export function formatProviderLiveness(snapshot: ProviderLivenessSnapshot): string {
  const quietText = snapshot.quietMs === null
    ? 'no provider events yet'
    : `last provider event ${formatAge(snapshot.quietMs)} ago`;
  if (snapshot.inFlight.length === 0) {
    return `[LIVENESS${scopeLabel(snapshot.scopeKey)}] no provider calls in flight; ${quietText}`;
  }
  const oldest = snapshot.inFlight[0];
  const stall = snapshot.stale.length > 0;
  const header = `[LIVENESS${scopeLabel(snapshot.scopeKey)}]${stall ? ' STALL-SUSPECT:' : ''} ` +
    `${snapshot.inFlight.length} logical call(s) in flight (${snapshot.stale.length} stale); ` +
    `${quietText}; ` +
    `oldest: ${oldest.callName} (${formatAge(snapshot.nowMs - oldest.startedMs)}, phase=${oldest.phase})`;
  if (!stall) return header;
  const shown = snapshot.stale.slice(0, LIVENESS_MAX_DETAIL_CALLS);
  const details = shown.map(entry =>
    `${entry.callName} age=${formatAge(snapshot.nowMs - entry.startedMs)} ` +
    `idle=${formatAge(snapshot.nowMs - entry.updatedMs)} phase=${entry.phase}` +
    `${entry.provider ? ` provider=${entry.provider}` : ''}${entry.model ? ` model=${entry.model}` : ''}`);
  const remainder = snapshot.stale.length - shown.length;
  return `${header}\n  stale: ${details.join('\n         ')}` +
    (remainder > 0 ? `\n  …and ${remainder} more stale call(s)` : '');
}

export interface ProviderLivenessMonitorOptions {
  intervalMs?: number;
  log?: (line: string) => void;
  now?: () => number;
  /** Restrict reporting to one audit scope; default aggregates every scope. */
  scopeKey?: string;
}

/**
 * Emit a one-line provider-activity summary every interval. A call whose own
 * activity timestamp is older than the interval is reported as STALL-SUSPECT
 * (bounded list), regardless of how busy other calls are. The timer is
 * unref'd so it never keeps the process alive.
 */
export function startProviderLivenessMonitor(options: ProviderLivenessMonitorOptions = {}): () => void {
  const envRaw = process.env.ARGUS_LIVENESS_INTERVAL_MS;
  const envInterval = envRaw === undefined ? undefined : Number(envRaw);
  // An explicit non-positive interval (option or env) disables the monitor;
  // an unset or unparseable env value falls back to the 5-minute default.
  const intervalMs = options.intervalMs
    ?? (envInterval !== undefined && Number.isFinite(envInterval) ? envInterval : 5 * 60_000);
  if (!Number.isFinite(intervalMs) || intervalMs <= 0) return () => {};
  const log = options.log ?? ((line: string) => console.error(line));
  const now = options.now ?? (() => Date.now());
  const timer = setInterval(() => {
    log(formatProviderLiveness(providerLivenessSnapshot(now(), options.scopeKey, intervalMs)));
  }, intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}
