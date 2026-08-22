import type { RelationalGraph } from '../../../types/index.js';
import type { TargetExecutionContext } from '../../../utils/execution-context.js';
import type { SandboxedProcessInvoker } from '../../../static-analysis/slot-graph-loader.js';

export interface ExtractOptions {
  repoRoot: string;
  forceFallback?: boolean;
}

export interface ExtractResult {
  graph: RelationalGraph;
  extractor: 'fallback' | 'empty';
}

export interface SlitherOverlayOptions {
  repoRoot: string;
  scopeFiles?: string[];
  slitherPath?: string;
  pythonBin?: string;
  callgraphScriptPath?: string;
  slitherTimeoutMs?: number;
  /** Audit-scoped execution context (roadmap §3.1). */
  executionContext?: TargetExecutionContext;
  /** Manifest-bound subprocess invoker required by production callers. */
  sandboxInvoker?: SandboxedProcessInvoker;
}

export interface SlitherOverlayResult {
  edges: Array<{
    fromContract: string;
    fromFunction: string;
    fromSignature?: string;
    toContract: string;
    toFunction: string;
    toSignature?: string;
    callType: 'internal' | 'external';
  }>;
  succeeded: boolean;
  note: string;
}
