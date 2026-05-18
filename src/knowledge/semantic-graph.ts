import type { FileContent } from '../types/index.js';

export interface SemanticSignal {
  pattern: string;
  weight: number;
  description?: string;
}

export interface SemanticNode {
  id: string;
  displayName: string;
  codeSignals: SemanticSignal[];
  docSignals?: string[];
  stateSignals?: string[];
}

export interface VulnerabilityPattern {
  id: string;
  displayName: string;
  brokenInvariant: string;
  specification: {
    preVulnState: string;
    attack: string;
    postVulnState: string;
  };
  blockedBy: Array<{
    mechanism: string;
    codeSignal: string;
    description: string;
  }>;
  antiPatterns: Array<{
    description: string;
    codeSignal?: string;
  }>;
}

export interface CausalLink {
  semanticId: string;
  patternId: string;
  mechanism: string;
  weight: number;
  relevantHunterClasses: Array<'value' | 'auth' | 'dos' | 'cross'>;
  relevanceSignals?: string[];
}

export interface SemanticGraph {
  semantics: SemanticNode[];
  patterns: VulnerabilityPattern[];
  links: CausalLink[];
}

export interface DetectedGraphSemantic {
  semantic: SemanticNode;
  matchedSignals: string[];
  confidence: number;
}

export interface GraphHypothesis {
  semantic: SemanticNode;
  pattern: VulnerabilityPattern;
  link: CausalLink;
  combinedConfidence: number;
}

const SEMANTICS: SemanticNode[] = [
  {
    id: 'asset-accounting',
    displayName: 'Asset accounting',
    codeSignals: [
      { pattern: '\\b(totalSupply|totalAssets|shares|balanceOf|reserve|debt|collateral)\\b', weight: 0.35 },
      { pattern: '\\b(deposit|withdraw|mint|burn|redeem|claim)\\b', weight: 0.3 },
    ],
  },
  {
    id: 'authority-boundary',
    displayName: 'Authority boundary',
    codeSignals: [
      { pattern: '\\b(owner|admin|authority|role|signer|hasRole|onlyOwner)\\b', weight: 0.4 },
      { pattern: '\\b(upgrade|set[A-Z]|pause|emergency)\\b', weight: 0.25 },
    ],
  },
  {
    id: 'external-value-source',
    displayName: 'External value source',
    codeSignals: [
      { pattern: '\\b(oracle|price|quote|twap|chainlink|pyth|switchboard)\\b', weight: 0.4 },
      { pattern: '\\b(staticcall|call\\{|CPI|invoke_signed|transferFrom)\\b', weight: 0.3 },
    ],
  },
];

const PATTERNS: VulnerabilityPattern[] = [
  {
    id: 'accounting-invariant-break',
    displayName: 'Accounting invariant break',
    brokenInvariant: 'Internal accounting must remain synchronized with asset movement.',
    specification: {
      preVulnState: 'Recorded accounting matches actual assets.',
      attack: 'Attacker executes a state transition with manipulated asset movement or rounding.',
      postVulnState: 'Recorded accounting diverges from actual assets or user obligations.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'All asset movement is measured by before/after balance deltas.' }],
  },
  {
    id: 'authorization-bypass',
    displayName: 'Authorization bypass',
    brokenInvariant: 'Privileged state changes must require the intended authority.',
    specification: {
      preVulnState: 'Privileged state can only be mutated by the intended authority.',
      attack: 'Attacker reaches a privileged mutation path through missing or bypassed validation.',
      postVulnState: 'Protected state changes without the intended authority.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'Every privileged sink is protected by an enforced role/signer check.' }],
  },
  {
    id: 'oracle-context-drift',
    displayName: 'Oracle context drift',
    brokenInvariant: 'Quoted value and settlement value must use the same trusted context.',
    specification: {
      preVulnState: 'Quote and settlement use the same trusted value context.',
      attack: 'Attacker changes oracle, caller, timing, or pool state between quote and settlement.',
      postVulnState: 'Settlement executes under a materially different value than the user accepted.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'Settlement enforces min-out, freshness, and bounded deviation.' }],
  },
];

const LINKS: CausalLink[] = [
  {
    semanticId: 'asset-accounting',
    patternId: 'accounting-invariant-break',
    mechanism: 'state/accounting drift',
    weight: 0.8,
    relevantHunterClasses: ['value'],
  },
  {
    semanticId: 'authority-boundary',
    patternId: 'authorization-bypass',
    mechanism: 'missing or bypassed authority check',
    weight: 0.85,
    relevantHunterClasses: ['auth'],
  },
  {
    semanticId: 'external-value-source',
    patternId: 'oracle-context-drift',
    mechanism: 'external value manipulation',
    weight: 0.75,
    relevantHunterClasses: ['value', 'cross'],
  },
];

const GRAPH: SemanticGraph = {
  semantics: SEMANTICS,
  patterns: PATTERNS,
  links: LINKS,
};

export function getSemanticGraph(): SemanticGraph {
  return GRAPH;
}

export function getSemantic(id: string): SemanticNode | undefined {
  return SEMANTICS.find((semantic) => semantic.id === id);
}

export function getPattern(id: string): VulnerabilityPattern | undefined {
  return PATTERNS.find((pattern) => pattern.id === id);
}

export function detectSemantics(files: FileContent[], readmeSnippet = ''): DetectedGraphSemantic[] {
  const corpus = `${readmeSnippet}\n${files.map((file) => file.content).join('\n')}`;
  const results: DetectedGraphSemantic[] = [];

  for (const semantic of SEMANTICS) {
    const matchedSignals: string[] = [];
    let score = 0;
    for (const signal of semantic.codeSignals) {
      try {
        if (new RegExp(signal.pattern, 'i').test(corpus)) {
          matchedSignals.push(signal.pattern);
          score += signal.weight;
        }
      } catch {
        // Skip malformed curated regex.
      }
    }
    if (matchedSignals.length > 0) {
      results.push({
        semantic,
        matchedSignals,
        confidence: Math.min(1, score),
      });
    }
  }

  return results.sort((a, b) => b.confidence - a.confidence);
}

export function generateHypotheses(detectedSemantics: Array<{ semantic: SemanticNode; confidence: number }>): GraphHypothesis[] {
  const hypotheses: GraphHypothesis[] = [];
  for (const detected of detectedSemantics) {
    for (const link of LINKS.filter((candidate) => candidate.semanticId === detected.semantic.id)) {
      const pattern = getPattern(link.patternId);
      if (!pattern) continue;
      hypotheses.push({
        semantic: detected.semantic,
        pattern,
        link,
        combinedConfidence: detected.confidence * link.weight,
      });
    }
  }
  return hypotheses.sort((a, b) => b.combinedConfidence - a.combinedConfidence);
}
