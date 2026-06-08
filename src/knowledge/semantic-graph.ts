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
  // ── Recent-hack semantics (2026). Catalog of record: knowledge/exploit-classes.ts. ──
  {
    id: 'approval-holding-router',
    displayName: 'Approval-holding router / gateway',
    codeSignals: [
      { pattern: '\\.(call|delegatecall)\\s*\\(', weight: 0.35 },
      { pattern: '\\btransferFrom\\s*\\(', weight: 0.3 },
      { pattern: '\\b(execute|multicall|aggregate|forward|swap)\\w*\\s*\\(', weight: 0.25 },
    ],
  },
  {
    id: 'amm-pair-custom-transfer',
    displayName: 'AMM pair with custom transfer/burn hook',
    codeSignals: [
      { pattern: '\\.sync\\s*\\(\\s*\\)', weight: 0.4 },
      { pattern: '\\b(getReserves|reserve0|reserve1|_reserve)\\b', weight: 0.3 },
      { pattern: '\\bfunction\\s+_transfer\\b', weight: 0.2 },
    ],
  },
  {
    id: 'cross-chain-message-handler',
    displayName: 'Cross-chain message / proof handler',
    codeSignals: [
      { pattern: '\\b(expressExecute|receiveMessage|onMessage|_execute)\\w*\\s*\\(', weight: 0.4 },
      { pattern: '\\b(verifyProof|validateProof|checkProof)\\w*\\s*\\(', weight: 0.35 },
      { pattern: '\\babi\\.decode\\s*\\(', weight: 0.2 },
    ],
  },
  {
    id: 'upgradeable-proxy',
    displayName: 'Upgradeable proxy / diamond',
    codeSignals: [
      { pattern: '\\b(UUPSUpgradeable|ERC1967|Initializable)\\b', weight: 0.35 },
      { pattern: '\\bdiamondCut\\s*\\(', weight: 0.35 },
      { pattern: '\\bfunction\\s+initialize\\w*\\s*\\(', weight: 0.3 },
    ],
  },
  {
    id: 'signed-action-authorizer',
    displayName: 'Signature / proof authorized action',
    codeSignals: [
      { pattern: '\\b(ecrecover|ECDSA\\.recover\\w*|recoverCalldata)\\s*\\(', weight: 0.4 },
      { pattern: '\\b(_hashTypedData|DOMAIN_SEPARATOR|EIP712|_domainSeparator)\\b', weight: 0.3 },
      { pattern: '\\b(Groth16|verifyingKey|delta2|gamma2|pairing)\\b', weight: 0.3 },
    ],
  },
  {
    id: 'token-receiver-callback',
    displayName: 'Token receiver callback',
    codeSignals: [
      { pattern: '\\b(onERC721Received|onERC1155Received|onERC1155BatchReceived|tokensReceived)\\b', weight: 0.45 },
      { pattern: '\\b(safeTransfer|safeMint|_safeMint|doSafeTransfer)\\w*', weight: 0.25 },
      { pattern: '\\bnonReentrant\\b', weight: 0.2 },
    ],
  },
  {
    id: 'nav-share-pricing',
    displayName: 'NAV / share-price accounting',
    codeSignals: [
      { pattern: '\\b(totalAssets|getAum|getAUM|sharePrice|pricePerShare|convertToShares|convertToAssets)\\b', weight: 0.4 },
      { pattern: '\\b(usdgAmounts|guaranteedUsd|reservedAmounts|poolAmounts)\\b', weight: 0.3 },
      { pattern: '\\b(getCashPrior|exchangeRateStored|calc_withdraw_one_coin|get_virtual_price)\\b', weight: 0.3 },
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
  // ── Recent-hack patterns (2026). blockedBy intentionally EMPTY here: these are
  //    detection-only for now; the deterministic suppressors (blockedBy codeSignals,
  //    source-read-gate classifiers) ship later behind the >=3-protocol precision gate. ──
  {
    id: 'approval-drain-unvalidated-call',
    displayName: 'Approval drain via unvalidated call/callback',
    brokenInvariant: 'A contract holding user approvals must never invoke an attacker-chosen target/selector or trust a callback of unverified origin.',
    specification: {
      preVulnState: 'Standing ERC-20 approvals to the contract are spendable only by the contract’s own validated flows.',
      attack: 'Attacker supplies the call target/selector or the callback payer/delegate so the contract calls transferFrom(victim, attacker).',
      postVulnState: 'Approved balances of arbitrary users are transferred to the attacker.',
    },
    blockedBy: [],
    antiPatterns: [
      { description: 'The low-level call target/selector is allowlisted or equals a trusted pool on every path.' },
      { description: 'A settlement callback verifies msg.sender == canonical pool / payer == lock initiator.' },
    ],
  },
  {
    id: 'amm-reserve-desync',
    displayName: 'AMM reserve desync (burn-before-sync)',
    brokenInvariant: 'A pool’s stored reserves must equal its real token balances at swap time.',
    specification: {
      preVulnState: 'Stored reserves track real balances.',
      attack: 'A transfer/burn hook (or unauthorized burnFrom) moves the pair’s tokens then sync()s, desyncing stored reserves from real balances.',
      postVulnState: 'A swap prices off stale reserves and extracts the gap.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'Swap reconciles reserves to real balances; burnFrom and pair-supply mutation are access-controlled.' }],
  },
  {
    id: 'bridge-message-unvalidated',
    displayName: 'Bridge message authenticated but value/origin/proof unvalidated',
    brokenInvariant: 'A cross-chain release/mint must equal the verified source deposit/burn and every path must enforce origin and proof-consumption.',
    specification: {
      preVulnState: 'Inbound messages are both authentic and value-conserving.',
      attack: 'Attacker submits an authentic message that violates in==out, replays an unbound proof, or uses a fast path skipping the origin check.',
      postVulnState: 'Unbacked funds are released or minted on the destination.',
    },
    blockedBy: [],
    antiPatterns: [
      { description: 'Destination release/mint is checked == verified source deposit/burn.' },
      { description: 'Every express/fast path re-runs origin + proof-consumption checks; proofs bound to a unique request.' },
    ],
  },
  {
    id: 'uninitialized-initializer-takeover',
    displayName: 'Uninitialized / frontrunnable initializer takeover',
    brokenInvariant: 'An initializer must be callable only once, atomically with deployment/cut, and never by an attacker.',
    specification: {
      preVulnState: 'Ownership/admin is bound at initialization to the deployer.',
      attack: 'Attacker frontruns init or calls a never-initialized facet’s initialize() to seize ownership, then upgrades/diamondCuts to malicious logic.',
      postVulnState: 'Attacker controls the proxy/diamond and drains.',
    },
    blockedBy: [],
    antiPatterns: [{ description: '_disableInitializers in constructor; initializer modifier; facet initialized atomically with the cut.' }],
  },
  {
    id: 'signature-or-proof-unbound',
    displayName: 'Signature/proof authorization unbound to amount, domain, or vk',
    brokenInvariant: 'A signed/proven value action must be bound to amount/ratio caps, a complete domain (chainId+verifyingContract+nonce), and a well-formed verifying key.',
    specification: {
      preVulnState: 'A signed/proven action can only move the amount and context the signer/prover authorized.',
      attack: 'Attacker mints with no cap behind a valid signature, replays a signature with altered uncovered params, or forges proofs against a misconfigured vk (delta2==gamma2).',
      postVulnState: 'Value is minted/withdrawn far beyond what was authorized.',
    },
    blockedBy: [],
    antiPatterns: [
      { description: 'On-chain amount/ratio/oracle cap independent of the signature.' },
      { description: 'EIP-712 domain includes chainId + verifyingContract + nonce and the struct covers every param; zk vk delta2 != gamma2.' },
    ],
  },
  {
    id: 'callback-reentrancy',
    displayName: 'Reentrancy via unguarded token receiver callback',
    brokenInvariant: 'State effects must be committed before an attacker-controlled receiver callback, or the reentrancy guard must span the callback.',
    specification: {
      preVulnState: 'mint/redeem accounting is consistent across calls.',
      attack: 'A safe-transfer fires a receiver callback before effects are written, and the callback re-enters an unguarded value path.',
      postVulnState: 'The attacker double-mints/redeems against stale accounting.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'Effects written before the external transfer (CEI), or the reentrancy guard covers the callback path.' }],
  },
  {
    id: 'nav-misprice',
    displayName: 'NAV/share misprice via dropped liability or unbounded oracle',
    brokenInvariant: 'NAV must net all liabilities and derive from bounded, reverting-on-zero value inputs.',
    specification: {
      preVulnState: 'Share price = (assets − liabilities) from bounded inputs.',
      attack: 'NAV omits a liability term, reads unvalidated external reserves, or accepts a zero/stale price instead of reverting; attacker flash-loans to mint/redeem at the wrong ratio.',
      postVulnState: 'Shares mint/redeem at a price that does not reflect real backing.',
    },
    blockedBy: [],
    antiPatterns: [{ description: 'NAV nets every liability; external reserve/price inputs bounded/TWAP’d; zero/stale price reverts.' }],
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
  // ── Recent-hack links (2026). Catalog of record: knowledge/exploit-classes.ts. ──
  {
    semanticId: 'approval-holding-router',
    patternId: 'approval-drain-unvalidated-call',
    mechanism: 'unvalidated call target / callback origin over standing approvals',
    weight: 0.8,
    relevantHunterClasses: ['auth', 'value', 'cross'],
  },
  {
    semanticId: 'amm-pair-custom-transfer',
    patternId: 'amm-reserve-desync',
    mechanism: 'stored reserves desynced from real balances by a transfer/burn hook',
    weight: 0.7,
    relevantHunterClasses: ['value'],
  },
  {
    semanticId: 'cross-chain-message-handler',
    patternId: 'bridge-message-unvalidated',
    mechanism: 'authenticated message lacking value/origin/proof conservation',
    weight: 0.8,
    relevantHunterClasses: ['cross', 'value', 'auth'],
  },
  {
    semanticId: 'upgradeable-proxy',
    patternId: 'uninitialized-initializer-takeover',
    mechanism: 'uninitialized or frontrunnable initializer',
    weight: 0.78,
    relevantHunterClasses: ['auth', 'cross'],
  },
  {
    semanticId: 'signed-action-authorizer',
    patternId: 'signature-or-proof-unbound',
    mechanism: 'signed/proven action unbound to amount, domain, or vk',
    weight: 0.75,
    relevantHunterClasses: ['auth', 'value'],
  },
  {
    semanticId: 'token-receiver-callback',
    patternId: 'callback-reentrancy',
    mechanism: 'reentrancy through an unguarded receiver callback',
    weight: 0.72,
    relevantHunterClasses: ['value'],
  },
  {
    semanticId: 'nav-share-pricing',
    patternId: 'nav-misprice',
    mechanism: 'dropped liability term or unbounded oracle in NAV',
    weight: 0.75,
    relevantHunterClasses: ['value'],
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
