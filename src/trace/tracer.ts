/**
 * Phase 1: Structured JSON span logging.
 *
 * Lightweight tracer that produces .trace.json files alongside audit reports.
 * Same parent-child model as OpenTelemetry, zero external dependencies.
 *
 * All spans share a trace_id for cross-system correlation (OTel compat).
 * Immutable span updates — endSpan and addAttributes both replace the map entry.
 *
 * Usage:
 *   const tracer = new Tracer();
 *   const auditId = tracer.startSpan('audit', 'stargate-v2');
 *   const phaseId = tracer.startSpan('phase', 'hunt', auditId);
 *   const callId = tracer.startSpan('agent_call', 'hunter_systematic', phaseId);
 *   tracer.endSpan(callId, { model: 'claude-sonnet-4-6', findings_count: 2 });
 *   tracer.endSpan(phaseId);
 *   tracer.endSpan(auditId, { total_findings: 5, total_cost_usd: 2.30 });
 *   await tracer.flush('reports/stargate-v2.trace.json');
 */

import { createHash } from 'node:crypto';
import { writeFile } from 'fs/promises';
import type { Span, SpanType } from './spans.js';
import { createSpan, endSpan as finalizeSpan } from './spans.js';
import { projectProviderDiagnostics, sanitizeProviderMessage } from '../providers/outcomes.js';

const TRACE_SENSITIVE_KEY =
  /(token|secret|password|credential|authorization|cookie|api[-_]?key|access[-_]?key)/i;
const TRACE_ERROR_KEY = /(error|exception|failure|diagnostic|stderr|stack|message)/i;

function sanitizeTraceValue(value: unknown, errorContext: boolean, depth = 0): unknown {
  if (typeof value === 'string') return errorContext ? sanitizeProviderMessage(value) : value;
  if (value === null || typeof value === 'number' || typeof value === 'boolean') return value;
  if (depth >= 4) return errorContext ? '[truncated]' : value;
  if (Array.isArray(value)) {
    return value.map((entry) => sanitizeTraceValue(entry, errorContext, depth + 1));
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
      key,
      key === 'providerDiagnostics' ? projectProviderDiagnostics(entry) : TRACE_SENSITIVE_KEY.test(key)
        ? '[redacted]'
        : sanitizeTraceValue(entry, errorContext || TRACE_ERROR_KEY.test(key), depth + 1),
    ]));
  }
  return errorContext ? sanitizeProviderMessage(value) : value;
}

function sanitizeTraceAttributes(attributes: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(attributes).map(([key, value]) => [
    key,
    key === 'providerDiagnostics' ? projectProviderDiagnostics(value) : TRACE_SENSITIVE_KEY.test(key)
      ? '[redacted]'
      : sanitizeTraceValue(value, TRACE_ERROR_KEY.test(key)),
  ]));
}

/**
 * Single source of truth for trace/report content truncation policy.
 *
 * Default behavior on 2026-06-03: NO TRUNCATION. The trace and report
 * preserve every byte of evidence, matched class strings, kill reasons,
 * and intermediate context. Disk space is cheap; losing the byte that
 * explains why a finding got triaged is expensive — see the polygon-run3
 * postmortem where chain-hunter errors were silently lost mid-string.
 *
 * Opt back into the legacy 500-char cap via ARGUS_TRACE_TRUNCATE_CHARS=500
 * (or any positive integer). 0 or unset = unlimited.
 *
 * Use everywhere a string is going into:
 *   - tracer.endSpan / tracer.addAttributes
 *   - FalsificationResult.attempts[].evidence / .description
 *   - FalsificationResult.reportabilityBlocker
 *   - any *.reasoning.evidence_for / evidence_against entry
 */
export function preserveForTrace(text: string | undefined | null): string {
  if (typeof text !== 'string') return '';
  const cap = Number(process.env.ARGUS_TRACE_TRUNCATE_CHARS ?? '') || 0;
  if (cap > 0 && text.length > cap) {
    return `${text.slice(0, cap)}…[truncated ${text.length - cap} chars; raise ARGUS_TRACE_TRUNCATE_CHARS]`;
  }
  return text;
}

export interface RawTraceArtifactReference {
  artifactId: string;
  sha256: string;
  bytes: number;
  mediaType: string;
}

export class Tracer {
  private spans: Map<string, Span> = new Map();
  private rawArtifacts: Map<string, { reference: RawTraceArtifactReference; content: string }> = new Map();
  private rootId: string | null = null;
  private traceId: string | null = null;

  /**
   * Start a new span. Returns the span ID.
   * If parentId is provided, registers this span as a child.
   * All spans inherit trace_id from the root audit span.
   *
   * Non-audit spans without a parentId are logged as warnings — they'll
   * appear in the orphan_spans section of the trace file.
   */
  startSpan(type: SpanType, name: string, parentId?: string): string {
    // Warn on orphan creation (non-audit without parent)
    if (!parentId && type !== 'audit') {
      console.error(
        `[TRACE] Warning: creating '${type}' span '${name}' without parentId — will be orphaned in trace`,
      );
    }

    // Guard against multiple audit roots
    if (type === 'audit' && this.rootId) {
      console.error(
        `[TRACE] Warning: second audit span '${name}' created — only first ('${this.spans.get(this.rootId)?.name}') is root`,
      );
    }

    // Inherit trace_id from parent, or let root generate its own
    let parentTraceId: string | undefined;
    if (parentId) {
      const parent = this.spans.get(parentId);
      if (parent) {
        parentTraceId = parent.trace_id;
      }
    }

    const span = createSpan(type, name, parentId ?? null, parentTraceId ?? this.traceId ?? undefined);

    if (parentId) {
      const parent = this.spans.get(parentId);
      if (parent) {
        // Immutable update — replace parent with new children array
        this.spans.set(parentId, {
          ...parent,
          children: [...parent.children, span.id],
        });
      }
    }

    if (type === 'audit' && !this.rootId) {
      this.rootId = span.id;
      this.traceId = span.trace_id;
    }

    this.spans.set(span.id, span);
    return span.id;
  }

  /**
   * Number of spans currently held. Returns 0 after flush().
   */
  getSpanCount(): number {
    return this.spans.size;
  }

  /** Number of provider-output artifacts currently retained for publication. */
  getRawArtifactCount(): number {
    return this.rawArtifacts.size;
  }

  /**
   * Move target/provider prose out of queryable trace attributes. The trace
   * receives only this content-addressed reference; the raw bytes are written
   * to the separately published raw-output artifact at flush time.
   */
  captureRawArtifact(content: string, mediaType = 'application/json'): RawTraceArtifactReference {
    const sha256 = createHash('sha256').update(content, 'utf8').digest('hex');
    const reference = {
      artifactId: `sha256:${sha256}`,
      sha256,
      bytes: Buffer.byteLength(content, 'utf8'),
      mediaType,
    };
    if (!this.rawArtifacts.has(reference.artifactId)) {
      this.rawArtifacts.set(reference.artifactId, { reference, content });
    }
    return reference;
  }

  /**
   * End a span, recording its duration and optional attributes.
   * Replaces the map entry (no mutation of existing Span object).
   * No-ops if span already ended (prevents duration overwrite).
   */
  endSpan(id: string, attributes?: Record<string, unknown>): void {
    const span = this.spans.get(id);
    if (!span) return;

    if (span.end_ms !== null) {
      // Already ended — merge attributes but don't overwrite timing
      if (attributes) {
        this.addAttributes(id, attributes);
      }
      return;
    }

    this.spans.set(id, finalizeSpan(span, attributes ? sanitizeTraceAttributes(attributes) : undefined));
  }

  /**
   * Add attributes to an existing span without ending it.
   * Replaces the map entry (no mutation of existing Span object).
   */
  addAttributes(id: string, attributes: Record<string, unknown>): void {
    const span = this.spans.get(id);
    if (!span) return;

    this.spans.set(id, {
      ...span,
      attributes: { ...span.attributes, ...sanitizeTraceAttributes(attributes) },
    });
  }

  /**
   * Get a span by ID (for reading attributes or checking state).
   * Returns a shallow copy — caller cannot mutate internal state.
   */
  getSpan(id: string): Span | undefined {
    const span = this.spans.get(id);
    if (!span) return undefined;
    return { ...span, children: [...span.children], attributes: { ...span.attributes } };
  }

  /**
   * Get the root audit span ID.
   */
  getRootId(): string | null {
    return this.rootId;
  }

  /**
   * Get the trace-level correlation ID (shared by all spans).
   */
  getTraceId(): string | null {
    return this.traceId;
  }

  /**
   * Get all spans as an array, ordered by start_ms.
   * Tiebreaker: span.id (lexicographic) for stable ordering when
   * two spans start in the same millisecond.
   */
  getAllSpans(): Span[] {
    return Array.from(this.spans.values()).sort((a, b) => {
      const timeDiff = a.start_ms - b.start_ms;
      if (timeDiff !== 0) return timeDiff;
      return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
    });
  }

  /**
   * Build a nested tree structure for the trace file.
   * Each span includes its children inline for readability.
   */
  private buildTree(spanId: string): Record<string, unknown> {
    const span = this.spans.get(spanId);
    if (!span) return {};

    const children = span.children
      .map((childId) => this.buildTree(childId))
      .filter((c) => Object.keys(c).length > 0);

    const node: Record<string, unknown> = {
      id: span.id,
      trace_id: span.trace_id,
      type: span.type,
      name: span.name,
      start_ms: span.start_ms,
      end_ms: span.end_ms,
      duration_ms: span.duration_ms,
    };

    // Only include attributes if non-empty
    if (Object.keys(span.attributes).length > 0) {
      node.attributes = span.attributes;
    }

    // Only include children if present
    if (children.length > 0) {
      node.children = children;
    }

    return node;
  }

  /**
   * Find spans that aren't reachable from the root tree.
   * These have a parent_id that doesn't exist in the spans map,
   * or their parent doesn't list them as a child.
   */
  private findOrphans(): Span[] {
    if (!this.rootId) return [];

    // Walk from root, collect all reachable IDs
    const reachable = new Set<string>();
    const walk = (id: string) => {
      reachable.add(id);
      const span = this.spans.get(id);
      if (span) {
        for (const childId of span.children) {
          walk(childId);
        }
      }
    };
    walk(this.rootId);

    return Array.from(this.spans.values()).filter((s) => !reachable.has(s.id));
  }

  /**
   * Write all spans to a JSON trace file.
   * Produces both a flat array (for programmatic access) and
   * a nested tree (for human readability).
   * Orphan spans (unreachable from root) are included in a separate array
   * so they're visible but flagged.
   *
   * Clears internal state after write — Tracer is single-use per audit.
   */
  async flush(outputPath: string, clearAfterWrite = true, rawOutputPath?: string): Promise<void> {
    const orphans = this.findOrphans();

    const trace: Record<string, unknown> = {
      version: '2.0',
      trace_id: this.traceId,
      generated_at: new Date().toISOString(),
      spans_flat: this.getAllSpans(),
    };

    if (this.rootId) {
      trace.tree = this.buildTree(this.rootId);
    }

    if (orphans.length > 0) {
      trace.orphan_spans = orphans;
      trace.orphan_warning = `${orphans.length} span(s) not reachable from root. Check parent_id references.`;
    }

    await writeFile(outputPath, JSON.stringify(trace, null, 2), 'utf-8');

    if (rawOutputPath) {
      await this.flushRawArtifacts(rawOutputPath);
    }

    if (clearAfterWrite) this.clear();
  }

  async flushRawArtifacts(outputPath: string): Promise<void> {
    const artifacts = [...this.rawArtifacts.values()]
      .sort((a, b) => a.reference.artifactId.localeCompare(b.reference.artifactId))
      .map(({ reference, content }) => ({ ...reference, content }));
    await writeFile(outputPath, JSON.stringify({ version: '1.0', artifacts }, null, 2), 'utf-8');
  }

  /**
   * Discard the in-memory trace after its durable destination has committed.
   * Artifact publication writes to a temporary path first, so clearing must
   * happen only after the atomic rename succeeds.
   */
  clear(): void {
    this.spans.clear();
    this.rawArtifacts.clear();
    this.rootId = null;
    this.traceId = null;
  }

  /**
   * Extract summary metrics from the trace.
   * Useful for the metrics tracker.
   */
  getSummary(): TraceSummary {
    const spans = this.getAllSpans();
    const agentCalls = spans.filter((s) => s.type === 'agent_call');
    const findings = spans.filter((s) => s.type === 'finding');
    const hypotheses = spans.filter((s) => s.type === 'hypothesis');
    const falsifications = spans.filter((s) => s.type === 'falsification');

    const totalCost = agentCalls.reduce(
      (sum, s) => sum + ((s.attributes.cost_usd as number) ?? 0),
      0,
    );

    const totalTokens = agentCalls.reduce(
      (sum, s) => {
        const usage = s.attributes.token_usage as
          | {
              input_tokens: number;
              output_tokens: number;
              cache_creation_input_tokens?: number;
              cache_read_input_tokens?: number;
            }
          | undefined;
        return (
          sum +
          (usage?.input_tokens ?? 0) +
          (usage?.output_tokens ?? 0) +
          (usage?.cache_creation_input_tokens ?? 0) +
          (usage?.cache_read_input_tokens ?? 0)
        );
      },
      0,
    );

    return {
      total_spans: spans.length,
      agent_calls: agentCalls.length,
      hypotheses_generated: hypotheses.length,
      hypotheses_rejected: hypotheses.filter(
        (s) => s.attributes.outcome !== 'reported',
      ).length,
      findings_reported: findings.length,
      falsification_attempts: falsifications.length,
      // Fix: check finding-level survived attribute, not per-attempt result
      falsification_survived: falsifications.filter(
        (s) => s.attributes.survived === true,
      ).length,
      total_cost_usd: totalCost,
      total_tokens: totalTokens,
      // If root span is still open (mid-audit flush), compute elapsed so far
      total_duration_ms: this.rootId
        ? (this.spans.get(this.rootId)?.duration_ms ??
           (Date.now() - (this.spans.get(this.rootId)?.start_ms ?? Date.now())))
        : 0,
    };
  }
}

export interface TraceSummary {
  total_spans: number;
  agent_calls: number;
  hypotheses_generated: number;
  hypotheses_rejected: number;
  findings_reported: number;
  falsification_attempts: number;
  falsification_survived: number;
  total_cost_usd: number;
  total_tokens: number;
  total_duration_ms: number;
}
