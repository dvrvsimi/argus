/**
 * Phase 1: Span type definitions and hierarchy.
 *
 * OTel-inspired data model (nested parent-child spans) without
 * the OTel dependency. Each audit produces a .trace.json that is
 * human-readable and machine-parseable for metrics extraction.
 *
 * Research: OpenTelemetry AI Agent Observability (2025) —
 * "each tool call, LLM invocation, and retrieval step becomes a child span."
 */

import { randomUUID } from 'crypto';

// ─── Span Types ──────────────────────────────────────────────────────────────

export type SpanType =
  | 'audit'          // root span for entire audit run
  | 'phase'          // recon | hunt | validate | falsify | poc
  | 'agent_call'     // single query() invocation to the Agent SDK
  | 'hypothesis'     // vulnerability hypothesis lifecycle
  | 'finding'        // reported finding lifecycle
  | 'verdict'        // human verdict (Phase 2)
  | 'falsification'; // falsification attempt (Phase 3)

// ─── Span Data ───────────────────────────────────────────────────────────────

export interface Span {
  id: string;
  trace_id: string;          // correlates all spans in one audit (OTel-style)
  parent_id: string | null;
  type: SpanType;
  name: string;
  start_ms: number;
  end_ms: number | null;
  duration_ms: number | null;
  attributes: Record<string, unknown>;
  children: string[];
}

// ─── Span Status ────────────────────────────────────────────────────────────

/**
 * OTel-compatible span status. Inferred from attributes if not set explicitly.
 * OK = completed normally, ERROR = failed, UNSET = not yet determined.
 */
export type SpanStatus = 'OK' | 'ERROR' | 'UNSET';

// ─── Typed Attribute Interfaces ──────────────────────────────────────────────

/** Attributes captured on agent_call spans. */
export interface AgentCallAttributes {
  model: string;
  effort?: string;
  perspective?: string;
  token_usage?: {
    input_tokens: number;
    output_tokens: number;
    cache_creation_input_tokens?: number;
    cache_read_input_tokens?: number;
  };
  cost_usd?: number;
  num_turns?: number;
  stop_reason?: string;
  findings_count?: number;
  retries?: number;
  error?: string;
}

/** Attributes captured on hypothesis spans. */
export interface HypothesisAttributes {
  source: string;
  trigger: string;
  initial_confidence: string;
  outcome:
    | 'reported'
    | 'rejected_by_hunter'
    | 'rejected_by_falsifier'
    | 'rejected_by_post_filter'
    | 'demoted_by_breaker';
  rejection_reason?: string;
}

/** Attributes captured on finding spans. */
export interface FindingAttributes {
  finding_id: string;
  type: string;
  severity: string;
  file: string;
  function?: string;
  perspective?: string;
  validated?: boolean;
  falsified?: boolean;
  survived_falsification?: boolean;
}

/**
 * Attributes captured on falsification spans.
 * This is per-FINDING (one span per finding being falsified),
 * not per-attempt. Individual attempts are in the `attempts` array.
 */
export interface FalsificationAttributes {
  finding_id: string;
  /** Whether the finding survived falsification (finding-level verdict). */
  survived: boolean;
  /** Richer validation state than survived/disproved. */
  status?: import('../types/index.js').FalsificationStatus;
  /** Number of falsification methods attempted. */
  attempts_count: number;
  /** Per-attempt details. */
  attempts?: Array<{
    method: string;
    result: 'disproved' | 'inconclusive' | 'confirmed';
    evidence_summary: string;
  }>;
}

/** Attributes captured on audit root spans. */
export interface AuditAttributes {
  target: string;
  chain?: string;
  total_findings: number;
  total_cost_usd: number;
  perspectives_used: string[];
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

export function createSpan(
  type: SpanType,
  name: string,
  parentId: string | null = null,
  traceId?: string,
): Span {
  return {
    id: randomUUID(),
    trace_id: traceId ?? randomUUID(),  // root generates its own; children inherit
    parent_id: parentId,
    type,
    name,
    start_ms: Date.now(),
    end_ms: null,
    duration_ms: null,
    attributes: {},
    children: [],
  };
}

/**
 * Finalize a span — stamps end time, merges attributes.
 * Returns a NEW Span object (pure function, no mutation).
 */
export function endSpan(span: Span, attributes?: Record<string, unknown>): Span {
  const end_ms = Date.now();
  return {
    ...span,
    end_ms,
    duration_ms: end_ms - span.start_ms,
    attributes: { ...span.attributes, ...attributes },
  };
}
