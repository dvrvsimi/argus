/**
 * Semantic Detector — Thin adapter over the bipartite semantic-vulnerability graph.
 *
 * This module wraps `src/knowledge/semantic-graph.ts` and re-exports its
 * detection / hypothesis functions in the shapes the orchestrator expects.
 *
 * Why a wrapper?  The graph module owns the data and the query logic.  This
 * module maps between the graph's rich types (SemanticNode, VulnerabilityPattern,
 * CausalLink with relevantHunterClasses, weighted codeSignals, blockedBy with
 * regex signals, antiPatterns) and the flatter types the orchestrator consumes.
 * It also handles the one-time init step so callers don't need to import the
 * graph module directly.
 */
import type { FileContent } from './deterministic.js';
import {
  getSemanticGraph,
  detectSemantics as graphDetectSemantics,
  generateHypotheses as graphGenerateHypotheses,
  getSemantic,
  getPattern,
  type SemanticNode,
  type VulnerabilityPattern,
  type CausalLink,
  type SemanticGraph,
} from '../knowledge/semantic-graph.js';

// ─── Re-exported Graph Types ───────────────────────────────────────────────
// The orchestrator and hunter-preamble import these from here for convenience.

export type { SemanticNode, VulnerabilityPattern, CausalLink, SemanticGraph };
export { getSemantic, getPattern };

// ─── Adapter Types ─────────────────────────────────────────────────────────

/** Result of semantic detection — one per detected economic mechanism. */
export interface DetectedSemantic {
  id: string;
  semantic: SemanticNode;
  matchedSignals: string[];
  matchedFiles: string[];
  confidence: number;
}

/** A vulnerability hypothesis generated from graph traversal. */
export interface VulnerabilityHypothesis {
  semanticId: string;
  semanticName: string;
  patternId: string;
  pattern: VulnerabilityPattern;
  link: CausalLink;
  /** Combined confidence: semantic detection × causal link weight */
  confidence: number;
  mechanism: string;
}

// ─── Init ──────────────────────────────────────────────────────────────────

/**
 * Initialize the semantic graph.  The graph is compiled into the TS module so
 * this is effectively a no-op, but it keeps the orchestrator's call order
 * explicit and leaves room for future async loading (e.g. from a DB).
 */
export async function initSemanticGraph(): Promise<SemanticGraph> {
  return getSemanticGraph();
}

// ─── Source File Filtering ─────────────────────────────────────────────────

/** File extensions considered "source code" across supported chains. */
const SOURCE_EXT_RE = /\.(rs|sol|vy|ts|js|move)$/;

/** Paths that should be excluded from detection (test fixtures, mocks, configs). */
const EXCLUDE_PATH_RE = /(?:test|mock|fixture|spec|__test__|_test\.rs|\.test\.|\.spec\.)/i;

/**
 * Filter to source files only, excluding tests/mocks/fixtures.
 * Prevents test assertions and mock data from inflating confidence scores.
 */
function filterSourceFiles(files: FileContent[]): FileContent[] {
  return files.filter(f =>
    SOURCE_EXT_RE.test(f.path) && !EXCLUDE_PATH_RE.test(f.path)
  );
}

// ─── Detection ─────────────────────────────────────────────────────────────

/**
 * Detect which DeFi economic mechanisms are present in the target codebase.
 *
 * Delegates to the graph module's weighted detection engine which checks:
 *   1. Weighted code regex signals (per-signal weights 0.0–1.0)
 *   2. Doc/README keyword signals (capped at 0.3 contribution)
 *   3. State variable name signals (capped at 0.4 contribution)
 *
 * @param files          Source file contents to scan
 * @param protocolHints  Protocol-level hints (e.g. ["vault", "lending"])
 * @param readmeContent  Actual README/doc content for doc-signal matching.
 *                       Falls back to joining protocolHints if not provided.
 * @returns Detected semantics sorted by confidence (descending)
 */
export function detectSemantics(
  files: FileContent[],
  protocolHints: string[],
  readmeContent?: string,
): DetectedSemantic[] {
  // Use actual README content when available; fall back to hints only as last resort.
  const readmeSnippet = readmeContent && readmeContent.length > 0
    ? readmeContent
    : protocolHints.join(' ');

  // Filter to source files only — exclude tests, mocks, fixtures
  const sourceFiles = filterSourceFiles(files);

  const graphResults = graphDetectSemantics(sourceFiles, readmeSnippet);

  return graphResults.map(r => ({
    id: r.semantic.id,
    semantic: r.semantic,
    matchedSignals: r.matchedSignals,
    matchedFiles: attributeSignalsToFiles(r.semantic, sourceFiles),
    confidence: r.confidence,
  }));
}

/**
 * Quick pass to figure out WHICH files triggered a semantic's code signals.
 * This is a lightweight follow-up to the graph's aggregate detection.
 */
function attributeSignalsToFiles(semantic: SemanticNode, files: FileContent[]): string[] {
  const matched = new Set<string>();

  for (const signal of semantic.codeSignals) {
    try {
      const regex = new RegExp(signal.pattern, 'i');
      for (const file of files) {
        if (regex.test(file.content)) {
          matched.add(file.path);
        }
      }
    } catch {
      // skip malformed regex
    }
  }

  return [...matched];
}

// ─── Blocker Pre-Filtering ─────────────────────────────────────────────────

/**
 * Deterministically filter out hypotheses whose blockers are present in the code.
 * This runs BEFORE sending hypotheses to hunters — saves tokens and avoids
 * relying on the LLM to check regex signals.
 *
 * A hypothesis is blocked if ANY of its pattern's blockedBy signals match
 * the codebase.  The function returns only unblocked hypotheses plus a list
 * of blocked ones (useful for working-memory logging).
 */
export function filterBlockedHypotheses(
  hypotheses: VulnerabilityHypothesis[],
  codeContent: string,
): { unblocked: VulnerabilityHypothesis[]; blocked: Array<{ hypothesis: VulnerabilityHypothesis; blockingMechanism: string }> } {
  const unblocked: VulnerabilityHypothesis[] = [];
  const blocked: Array<{ hypothesis: VulnerabilityHypothesis; blockingMechanism: string }> = [];

  for (const h of hypotheses) {
    let isBlocked = false;
    for (const blocker of h.pattern.blockedBy) {
      try {
        if (new RegExp(blocker.codeSignal, 'gi').test(codeContent)) {
          blocked.push({ hypothesis: h, blockingMechanism: blocker.mechanism });
          isBlocked = true;
          break;
        }
      } catch { /* skip malformed regex */ }
    }
    if (!isBlocked) {
      unblocked.push(h);
    }
  }

  return { unblocked, blocked };
}

// ─── Hypothesis Generation ─────────────────────────────────────────────────

/**
 * Generate vulnerability hypotheses from detected semantics by traversing
 * the bipartite graph's causal links.
 *
 * Delegates to the graph module's `generateHypotheses`, then maps the rich
 * result into the flatter `VulnerabilityHypothesis` shape the orchestrator
 * and hunter-preamble consume.
 *
 * @param detectedSemantics  Output of `detectSemantics()`
 * @returns Hypotheses sorted by combined confidence, deduped by pattern ID
 */
export function generateHypotheses(
  detectedSemantics: DetectedSemantic[],
): VulnerabilityHypothesis[] {
  // Convert our DetectedSemantic[] to the graph module's input shape
  const graphInput = detectedSemantics.map(d => ({
    semantic: d.semantic,
    confidence: d.confidence,
  }));

  const graphResults = graphGenerateHypotheses(graphInput);

  return graphResults.map(r => ({
    semanticId: r.semantic.id,
    semanticName: r.semantic.displayName,
    patternId: r.pattern.id,
    pattern: r.pattern,
    link: r.link,
    confidence: r.combinedConfidence,
    mechanism: r.link.mechanism,
  }));
}
