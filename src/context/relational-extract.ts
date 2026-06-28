/**
 * Layer 1 — Relational extraction.
 *
 * Public API remains stable here. Implementation now lives in focused
 * extractor modules so parser logic, graph utilities, and Slither overlay
 * behavior can evolve independently.
 */

import type { RelationalGraph } from '../types/index.js';
import {
  emptyGraph,
  graphFromJSON,
  graphToJSON,
  mergeGraphs,
} from './relational/extractor/graph-core.js';
import type {
  ExtractOptions,
  ExtractResult,
} from './relational/extractor/public-types.js';
import { fallbackExtract } from './relational/extractor/solidity-fallback.js';
import {
  applySlitherOverlay,
  extractRepoCallGraph,
  parseSlitherCallGraphDot,
} from './relational/extractor/slither-overlay.js';

export type {
  ExtractOptions,
  ExtractResult,
  SlitherOverlayOptions,
  SlitherOverlayResult,
} from './relational/extractor/public-types.js';
export {
  applySlitherOverlay,
  emptyGraph,
  fallbackExtract,
  graphFromJSON,
  graphToJSON,
  mergeGraphs,
  parseSlitherCallGraphDot,
};

export async function extractFileGraph(
  filePath: string,
  source: string,
  _options: ExtractOptions,
): Promise<ExtractResult> {
  if (!filePath.endsWith('.sol')) {
    return { graph: emptyGraph('empty'), extractor: 'empty' };
  }
  return { graph: fallbackExtract(filePath, source), extractor: 'fallback' };
}

export async function extractRepoGraph(
  files: Array<{ path: string; content: string }>,
  options: ExtractOptions,
): Promise<RelationalGraph> {
  const partials: Array<{ file: string; result: ExtractResult }> = [];
  for (const file of files) {
    const result = await extractFileGraph(file.path, file.content, options);
    partials.push({ file: file.path, result });
  }
  return mergeGraphs(
    partials.map((entry) => entry.result.graph),
    Object.fromEntries(
      partials
        .filter((entry) => entry.result.extractor !== 'empty')
        .map((entry) => [entry.file, 'fallback'] as const),
    ),
  );
}

export { extractRepoCallGraph };
