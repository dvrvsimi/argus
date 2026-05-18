import type { CallGraph } from '../context/deterministic.js';
import type { FalsificationResult, FindingV2, Severity } from '../types/index.js';

const PLACEHOLDER_PATTERNS = [
  /\bsome amount\b/i,
  /\bany amount\b/i,
  /\bsome value\b/i,
  /\bany value\b/i,
  /\bsome address\b/i,
  /\bany address\b/i,
  /\bsome user\b/i,
  /\bsome token\b/i,
  /\bX amount\b/i,
  /\bN tokens?\b/i,
  /\bsome function\b/i,
  /\bcould potentially\b/i,
  /\bmay be vulnerable\b/i,
  /\bmight allow\b/i,
  /\btheoretically\b/i,
  /\bcould lead to\b/i,
  /\bmay result in\b/i,
  /\b(?:amount|value|param|arg)\s*[:=]\s*["']?(?:X|N|Y|Z|TBD|TODO|some|any|xxx)["']?\b/i,
  /\bplaceholder\b/i,
  /\bexample\s+value\b/i,
  /\bunknown\s+(?:amount|value|address)\b/i,
];

function severityRequiresExploitPath(severity: Severity): boolean {
  return severity === 'critical' || severity === 'high' || severity === 'medium';
}

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 10) return;
  if (typeof value === 'string') {
    out.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1);
  } else if (value && typeof value === 'object') {
    for (const item of Object.values(value as Record<string, unknown>)) {
      collectStrings(item, out, depth + 1);
    }
  }
}

function failedStaticResult(finding: FindingV2, traceId: string, reasons: string[]): FalsificationResult {
  return {
    finding_id: finding.id,
    trace_id: traceId,
    survived: false,
    status: 'failed-validation',
    proofLevel: 'none',
    reportabilityBlocker: reasons.join('; '),
    attempts: [{
      method: 'invariant_check',
      description: 'Deterministic evidence gate failed',
      result: 'inconclusive',
      evidence: reasons.join('; '),
    }],
  };
}

export function runStaticFindingChecks(
  finding: FindingV2,
  ctx: {
    fileContentMap: Map<string, string>;
    callGraph?: CallGraph;
  },
  traceId: string,
): FalsificationResult | null {
  const reasons: string[] = [];
  const warnings: string[] = [];
  const content = ctx.fileContentMap.get(finding.file);

  if (!content) {
    reasons.push(`finding references file not loaded in audit scope: ${finding.file}`);
  }

  if (!finding.codeSnippet || finding.codeSnippet.trim().length < 8) {
    reasons.push('finding is missing a concrete code snippet');
  } else if (content && !content.includes(finding.codeSnippet.trim())) {
    warnings.push('code snippet is not an exact substring of the loaded file');
  }

  if (!finding.brokenAssumption || finding.brokenAssumption.trim().length < 10) {
    reasons.push('brokenAssumption is missing or too short');
  }

  if (content && finding.lines) {
    const lineCount = content.split('\n').length;
    if (finding.lines[0] < 1 || finding.lines[0] > lineCount) {
      reasons.push(`finding start line ${finding.lines[0]} is outside ${finding.file} (${lineCount} lines)`);
    }
    if (finding.lines[1] < finding.lines[0]) {
      reasons.push(`finding end line ${finding.lines[1]} is before start line ${finding.lines[0]}`);
    }
  }

  const strings: string[] = [];
  collectStrings({
    type: finding.type,
    description: finding.description,
    brokenAssumption: finding.brokenAssumption,
    exploitScenario: finding.exploitScenario,
    prerequisites: finding.prerequisites,
    codeSnippet: finding.codeSnippet,
    hunterExploitPath: finding.hunterExploitPath,
  }, strings);

  for (const str of strings) {
    const matched = PLACEHOLDER_PATTERNS.find((pattern) => pattern.test(str));
    if (matched) {
      reasons.push(`placeholder/hedging language detected: "${str.slice(0, 100)}" matched ${matched}`);
      break;
    }
  }

  if (severityRequiresExploitPath(finding.severity)) {
    const hasStructuredPath =
      finding.hunterExploitPath?.entryPoint &&
      finding.hunterExploitPath?.sinkOperation &&
      finding.hunterExploitPath?.attackerControlAtSink;
    const hasScenario = Array.isArray(finding.exploitScenario) && finding.exploitScenario.length > 0;
    const hasSourceSink = Boolean(finding.source && finding.sink);
    const hasDataFlow = Array.isArray(finding.dataFlow) && finding.dataFlow.length > 0;
    if (!hasStructuredPath && !hasScenario && !hasSourceSink && !hasDataFlow) {
      reasons.push(`${finding.severity} finding lacks exploit path, exploit scenario, source/sink, or data-flow evidence`);
    } else if (!hasStructuredPath && hasScenario && finding.exploitScenario!.length < 2) {
      warnings.push(`${finding.severity} finding has only a single exploit scenario step; validator must confirm it is a complete single-transaction exploit`);
    }
  }

  if (finding.hunterExploitPath) {
    const path = finding.hunterExploitPath;
    if (!path.entryPoint.includes(finding.file) && finding.function && !path.entryPoint.includes(finding.function)) {
      warnings.push('structured exploit entry point does not mention the reported file or function');
    }
    if (path.attackerControlAtSink !== 'full' && path.attackerControlAtSink !== 'partial') {
      reasons.push('structured exploit path does not establish attacker control at sink');
    }
  }

  if (ctx.callGraph?.functions && finding.function) {
    const exists = ctx.callGraph.functions.some((fn) =>
      fn.file === finding.file && fn.name.toLowerCase() === finding.function!.toLowerCase(),
    );
    if (!exists) {
      warnings.push(`reported function ${finding.function} was not found in deterministic call graph`);
    }
  }

  if (reasons.length > 0) {
    if (warnings.length > 0) reasons.push(...warnings);
    return failedStaticResult(finding, traceId, reasons);
  }

  return null;
}
