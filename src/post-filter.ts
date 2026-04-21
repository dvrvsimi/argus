/**
 * Post-filter: Deterministic safe_when enforcement.
 *
 * Every safe_when condition that can be checked with grep/regex is encoded here
 * as a lookup table.  After hunters return findings, the orchestrator runs each
 * finding through this filter.  If ANY deterministic safe_when condition matches
 * the source code, the finding is auto-rejected before it ever reaches the
 * validator — saving an API call and eliminating a class of false positives
 * that the model handles unreliably.
 *
 * The model's job is narrowed to semantic judgment only: exploit feasibility,
 * economic analysis, cross-contract reasoning.  Pattern matching against known
 * mitigations is grep, not intelligence.
 */

import {
  type FileContent,
  getFunctionContext,
  getLinesAround,
  functionHasAttribute,
  hasOverflowChecks,
  isProcMacroCrateFromFiles,
} from './utils/rust-crate.js';

// ─── Types ──────────────────────────────────────────────────────────────────

interface HunterFinding {
  id: string;
  type: string;
  severity: string;
  location: {
    file: string;
    line?: number;
    lines?: number[];
    function?: string;
    instruction?: string;
    account?: string;
  };
  evidence: Record<string, any>;
  brokenAssumption: string;
  [key: string]: any;
}

export interface PostFilterResult {
  finding: HunterFinding;
  rejected: boolean;
  reason: string | null;
  rule: string | null;
}

// ─── Safe-When Rule Definition ──────────────────────────────────────────────

interface SafeWhenRule {
  /** Which finding types this rule applies to (exact match or regex) */
  types: (string | RegExp)[];
  /** Which chain(s) this rule applies to */
  chains: ('solana' | 'evm' | 'stellar')[];
  /** Human-readable name for logging */
  name: string;
  /** The check: receives the finding + the source file content where it was found.
   *  Return a reason string if the finding should be REJECTED, or null to keep it. */
  check: (finding: HunterFinding, fileContent: string, allFiles: FileContent[]) => string | null;
}

// ─── Safe-When Rules Table ──────────────────────────────────────────────────

const SAFE_WHEN_RULES: SafeWhenRule[] = [

  // ═══ STELLAR / SOROBAN ═══════════════════════════════════════════════════

  {
    name: 'stellar-only-auth-macro',
    types: [
      'insufficient-storage-access-control',
      'unprotected-contract-upgrade',
      /stellar-missing-auth/,
    ],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      if (functionHasAttribute(fileContent, line, 'only_auth')) {
        return '#[only_auth] macro injects require_auth() — function is protected';
      }
      // Also check evidence field — the model sometimes documents this and still flags
      const evidenceStr = JSON.stringify(finding.evidence || {});
      if (/only_auth/.test(evidenceStr) && /macro|attribute|decorator/.test(evidenceStr)) {
        return 'Finding\'s own evidence acknowledges #[only_auth] protection';
      }
      return null;
    },
  },

  {
    name: 'stellar-ownable-macro',
    types: [
      'insufficient-storage-access-control',
      'unprotected-contract-upgrade',
      /stellar-missing-auth/,
    ],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 40);
      if (/#\[(ownable|multisig)\]/.test(context)) {
        return '#[ownable] or #[multisig] macro provides auth — function is protected';
      }
      return null;
    },
  },

  {
    name: 'stellar-require-auth-before-storage',
    types: ['insufficient-storage-access-control'],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const fnContext = getFunctionContext(fileContent, line);
      const lines = fnContext.split('\n');
      let foundAuth = false;
      for (const l of lines) {
        if (/\.require_auth\(\)/.test(l)) foundAuth = true;
        if (/\.set\(/.test(l) && foundAuth) return 'require_auth() called before storage write';
      }
      return null;
    },
  },

  {
    name: 'stellar-overflow-checks-enabled',
    types: [
      'stellar-integer-overflow',
      /integer-overflow/,
    ],
    chains: ['stellar'],
    check: (finding, _fileContent, allFiles) => {
      // Workspace-aware: checks crate-level Cargo.toml first, then workspace root
      const filePath = finding.location?.file || '';
      if (hasOverflowChecks(filePath, allFiles)) {
        return 'Cargo.toml has overflow-checks=true — arithmetic panics on overflow instead of wrapping';
      }
      return null;
    },
  },

  {
    name: 'stellar-bounded-collection',
    types: [
      'stellar-dos-unbounded',
      /dos-unbounded/,
      /unbounded.*loop/,
      /unbounded.*growth/,
    ],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const evidenceStr = JSON.stringify(finding.evidence || {}) + (finding.brokenAssumption || '');
      if (/MAX_\w+\s*=\s*\d+/.test(evidenceStr) || /bounded|cap|limit.*enforced/.test(evidenceStr.toLowerCase())) {
        return 'Finding\'s own evidence acknowledges collection is bounded';
      }
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 30);
      if (/assert.*len\(\)\s*(<|<=)\s*(MAX_|.*_MAX)/.test(context)) {
        return 'Explicit size bound enforced via assert near flagged code';
      }
      return null;
    },
  },

  {
    name: 'stellar-proc-macro-code',
    types: [
      'stellar-unsafe-unwrap',
      'stellar-unsafe-expect',
      'stellar-panic-error',
      'stellar-assert-violation',
      /unsafe-unwrap/,
      /unsafe-expect/,
      /panic/,
    ],
    chains: ['stellar'],
    check: (finding, _fileContent, allFiles) => {
      const file = finding.location?.file || '';
      if (isProcMacroCrateFromFiles(file, allFiles)) {
        return 'File is in a proc-macro crate — executes at compile time, not on-chain';
      }
      return null;
    },
  },

  {
    name: 'stellar-guarded-unwrap',
    types: [
      'stellar-unsafe-unwrap',
      /unsafe-unwrap/,
    ],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 5);
      // Pattern: assert/if-let/is_some check before unwrap
      if (/assert.*is_some|assert.*is_ok|if\s+.*\.is_some\(\)|if\s+let\s+Some/.test(context)) {
        return 'unwrap() is guarded by is_some/is_ok check or assert';
      }
      // Pattern: .get(index).unwrap() after a len() check — handles both
      // literal indices (.get(0)) and variable indices (.get(index))
      if (/\.len\(\)\s*(==|>=|>)\s*\d+/.test(context) && /\.get\([^)]+\)\.unwrap\(\)/.test(context)) {
        return 'unwrap() on indexed get() is guarded by length check';
      }
      return null;
    },
  },

  {
    name: 'stellar-type-guaranteed-unwrap',
    types: [
      'stellar-unsafe-unwrap',
      /unsafe-unwrap/,
    ],
    chains: ['stellar'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 3);
      if (/\.slice\(\d+\.\.\d+\)\.try_into\(\)\.unwrap\(\)/.test(context)) {
        return 'try_into().unwrap() on fixed-size slice — type system guarantees success';
      }
      if (/BytesN<(\d+)>/.test(context)) {
        return 'BytesN<N> type guarantees fixed length — indexed access is safe';
      }
      return null;
    },
  },

  // ═══ SOLANA ══════════════════════════════════════════════════════════════

  {
    name: 'solana-signer-type',
    types: ['missing-signer-check'],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const account = finding.location?.account || finding.location?.function || '';
      if (account) {
        const signerPattern = new RegExp(`${account}\\s*:\\s*Signer<'info>`, 'i');
        if (signerPattern.test(fileContent)) {
          return `Account "${account}" uses Signer<'info> type — Anchor enforces signer check`;
        }
      }
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 15);
      if (/Signer<'info>/.test(context)) {
        return 'Signer<\'info> type present in accounts struct — signer is enforced';
      }
      return null;
    },
  },

  {
    name: 'solana-has-one-constraint',
    types: [
      'authority-confusion',
      'missing-has-one',
      'stored-authority-mismatch',
      'missing-signer-check',
    ],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 20);
      // Match any has_one constraint — don't hardcode specific field names
      if (/has_one\s*=\s*\w+/.test(context)) {
        const match = context.match(/has_one\s*=\s*(\w+)/);
        return `has_one = ${match?.[1] || '?'} constraint enforces authority match`;
      }
      return null;
    },
  },

  {
    name: 'solana-account-type-validates',
    types: [
      'missing-owner-check',
      'type-cosplay',
    ],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 15);
      if (/Account<'info,\s*\w+>/.test(context)) {
        return 'Account<\'info, T> type auto-validates owner and discriminator';
      }
      return null;
    },
  },

  {
    name: 'solana-pda-seeds-constraint',
    types: [
      'pda-validation-missing',
      'pda-bump-seed-canonicalization',
      'bump-canonicalization',
    ],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 20);
      if (/seeds\s*=\s*\[/.test(context) && /bump/.test(context)) {
        return 'Anchor #[account(seeds = [...], bump)] constraint enforces PDA validation';
      }
      return null;
    },
  },

  {
    name: 'solana-init-prevents-reinit',
    types: ['account-reinitialization'],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 20);
      if (/#\[account\(.*init\b/.test(context)) {
        return 'Anchor #[account(init)] constraint prevents reinitialization';
      }
      return null;
    },
  },

  {
    name: 'solana-close-constraint',
    types: ['account-closure-revival'],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 20);
      if (/#\[account\(.*close\s*=/.test(context)) {
        return 'Anchor #[account(close = ...)] zeros data and transfers lamports';
      }
      return null;
    },
  },

  {
    name: 'solana-sysvar-type',
    types: ['sysvar-spoofing'],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 15);
      if (/Sysvar<'info,\s*\w+>/.test(context)) {
        return 'Sysvar<\'info, T> type validates sysvar account identity';
      }
      return null;
    },
  },

  {
    name: 'solana-program-type',
    types: [
      'arbitrary-cpi-target',
      'cpi-arbitrary',
    ],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 15);
      if (/Program<'info,\s*\w+>/.test(context)) {
        return 'Program<\'info, T> type validates program ID';
      }
      return null;
    },
  },

  {
    name: 'solana-checked-math',
    types: ['unchecked-arithmetic'],
    chains: ['solana'],
    check: (finding, fileContent) => {
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 5);
      if (/\.checked_(add|sub|mul|div)\(/.test(context) || /\.saturating_(add|sub|mul)\(/.test(context)) {
        return 'Checked/saturating arithmetic used — overflow handled';
      }
      return null;
    },
  },

  // ═══ EVM ═════════════════════════════════════════════════════════════════

  {
    name: 'evm-nonreentrant-modifier',
    types: [
      'reentrancy-classic',
      'reentrancy-cross-function',
      /reentrancy/,
    ],
    chains: ['evm'],
    check: (finding, fileContent) => {
      const fn = finding.location?.function || '';
      if (fn) {
        const fnPattern = new RegExp(`function\\s+${fn}[^{]*nonReentrant`, 's');
        if (fnPattern.test(fileContent)) {
          return `Function "${fn}" has nonReentrant modifier`;
        }
      }
      const line = finding.location?.line || 0;
      const context = getLinesAround(fileContent, line, 10);
      if (/nonReentrant/.test(context)) {
        return 'nonReentrant modifier present on function';
      }
      return null;
    },
  },

  {
    name: 'evm-safe-erc20',
    types: [
      'token-missing-return',
      /missing-return/,
      'unchecked-return',
    ],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/using\s+SafeERC20\s+for/.test(fileContent) || /safeTransfer\(/.test(fileContent)) {
        return 'SafeERC20 library used — return values handled';
      }
      return null;
    },
  },

  {
    name: 'evm-disable-initializers',
    types: [
      'proxy-uninitialized',
      'uninitialized-implementation',
    ],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/_disableInitializers\(\)/.test(fileContent)) {
        return '_disableInitializers() called in constructor — implementation cannot be initialized';
      }
      return null;
    },
  },

  {
    name: 'evm-storage-gap',
    types: [
      'proxy-storage-collision',
      'missing-storage-gap',
    ],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/uint256\[\d+\]\s+(private|internal)\s+__gap/.test(fileContent)) {
        return '__gap array present for storage slot reservation';
      }
      return null;
    },
  },

  {
    name: 'evm-access-control-modifier',
    types: [
      'access-control-missing',
      /missing-access-control/,
    ],
    chains: ['evm'],
    check: (finding, fileContent) => {
      const fn = finding.location?.function || '';
      const line = finding.location?.line || 0;
      const context = fn
        ? fileContent
        : getLinesAround(fileContent, line, 10);
      const fnPattern = fn
        ? new RegExp(`function\\s+${fn}[^{]*(onlyOwner|onlyRole|onlyAdmin|whenNotPaused)`, 's')
        : /(onlyOwner|onlyRole|onlyAdmin)/;
      if (fnPattern.test(context)) {
        return 'Access control modifier (onlyOwner/onlyRole) present on function';
      }
      const requirePattern = fn
        ? new RegExp(`function\\s+${fn}[\\s\\S]{0,500}require\\(msg\\.sender\\s*==`, 's')
        : /require\(msg\.sender\s*==/;
      if (requirePattern.test(context)) {
        return 'require(msg.sender == ...) check present in function';
      }
      return null;
    },
  },

  {
    name: 'evm-uups-authorize-protected',
    types: ['uups-unprotected-authorize'],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/_authorizeUpgrade[^}]*(onlyOwner|onlyRole|onlyAdmin|require\(msg\.sender)/.test(fileContent)) {
        return '_authorizeUpgrade has access control';
      }
      return null;
    },
  },

  {
    name: 'evm-no-selfdestruct',
    types: ['selfdestruct-in-implementation'],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (!/selfdestruct/.test(fileContent)) {
        return 'No selfdestruct in implementation';
      }
      return null;
    },
  },

  {
    name: 'evm-initializer-modifier',
    types: [
      'unprotected-initializer',
      'proxy-uninitialized',
    ],
    chains: ['evm'],
    check: (finding, fileContent) => {
      const fn = finding.location?.function || 'initialize';
      const pattern = new RegExp(`function\\s+${fn}[^{]*initializer`, 's');
      if (pattern.test(fileContent)) {
        return `Function "${fn}" has initializer modifier from OpenZeppelin Initializable`;
      }
      return null;
    },
  },

  {
    name: 'evm-virtual-shares',
    types: [
      'token-first-depositor',
      'flash-loan-collateral',
      /first-depositor/,
    ],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/_decimalsOffset\(\)/.test(fileContent) || /virtualAssets/.test(fileContent)) {
        return 'Virtual shares/assets pattern mitigates first depositor and inflation attacks';
      }
      return null;
    },
  },

  {
    name: 'evm-past-votes-governance',
    types: [
      'flash-loan-governance',
      /flash-loan.*governance/,
    ],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/getPastVotes|proposalSnapshot|votingDelay\(\)/.test(fileContent)) {
        return 'Governance uses snapshot-based voting (getPastVotes) — flash loan resistant';
      }
      return null;
    },
  },

  {
    name: 'evm-force-approve',
    types: ['approval-race-condition'],
    chains: ['evm'],
    check: (_finding, fileContent) => {
      if (/forceApprove|safeIncreaseAllowance/.test(fileContent)) {
        return 'SafeERC20 forceApprove/safeIncreaseAllowance used — race condition mitigated';
      }
      return null;
    },
  },

  {
    name: 'evm-fee-on-transfer-balance-check',
    types: [
      'token-fee-on-transfer',
      /fee-on-transfer/,
    ],
    chains: ['evm'],
    check: (finding, fileContent) => {
      // Tightened: require balanceOf → transfer → balanceOf sequence within
      // the same function context, not just anywhere in the file
      const line = finding.location?.line || 0;
      const fn = finding.location?.function || '';
      const context = fn
        ? getFunctionContext(fileContent, line)
        : getLinesAround(fileContent, line, 30);

      // Look for balanceOf...transfer...balanceOf sequence
      const balanceOfPositions: number[] = [];
      const transferPositions: number[] = [];
      const contextLines = context.split('\n');
      for (let i = 0; i < contextLines.length; i++) {
        if (/\.balanceOf\(/.test(contextLines[i])) balanceOfPositions.push(i);
        if (/\.transfer\(|\.safeTransfer\(|\.transferFrom\(/.test(contextLines[i])) transferPositions.push(i);
      }

      // Need: balanceOf before transfer AND balanceOf after transfer
      for (const transferLine of transferPositions) {
        const hasBefore = balanceOfPositions.some(b => b < transferLine);
        const hasAfter = balanceOfPositions.some(b => b > transferLine);
        if (hasBefore && hasAfter) {
          return 'Balance-before/after pattern accounts for fee-on-transfer tokens';
        }
      }
      return null;
    },
  },

  {
    name: 'evm-view-pure-no-access-control',
    types: [
      'access-control-missing',
      /missing-access-control/,
    ],
    chains: ['evm'],
    check: (finding, fileContent) => {
      const fn = finding.location?.function || '';
      if (!fn) return null;
      const fnPattern = new RegExp(`function\\s+${fn}[^{]*(\\bview\\b|\\bpure\\b)`, 's');
      if (fnPattern.test(fileContent)) {
        return `Function "${fn}" is view/pure — no state changes, access control not required`;
      }
      return null;
    },
  },
];

// ─── File Path Resolution ───────────────────────────────────────────────────

/**
 * When a finding has "unknown" or garbage file paths, resolve the real
 * file by searching the code bundle for the evidence snippet and matching it
 * to the `### path` header structure.
 */
export function resolveFilePath(
  finding: HunterFinding,
  allFiles: FileContent[],
): string {
  const currentFile = finding.location?.file || 'unknown';

  // If the path looks valid already (contains a / and a file extension), keep it
  if (currentFile !== 'unknown' &&
      !currentFile.includes('hunter_user_message') &&
      /\.\w+$/.test(currentFile) &&
      !/^(N\/A|unknown|null)$/i.test(currentFile)) {
    const match = allFiles.find(f => f.path === currentFile || f.path.endsWith(currentFile));
    if (match) return match.path;
    if (currentFile.includes('/')) return currentFile;
  }

  // Need to resolve: search evidence snippets against file contents
  const evidenceStr = typeof finding.evidence === 'object'
    ? (finding.evidence.context || finding.evidence.unsafeCall || finding.evidence.code || JSON.stringify(finding.evidence))
    : String(finding.evidence || '');

  const fnName = finding.location?.function || '';

  for (const file of allFiles) {
    if (evidenceStr.length > 20) {
      const normalizedEvidence = evidenceStr.replace(/\s+/g, ' ').slice(0, 200);
      const normalizedContent = file.content.replace(/\s+/g, ' ');
      if (normalizedContent.includes(normalizedEvidence)) {
        return file.path;
      }
    }

    if (fnName && new RegExp(`\\bfn\\s+${fnName}\\b`).test(file.content)) {
      const line = finding.location?.line;
      if (line) {
        const lines = file.content.split('\n');
        const targetLine = lines[line - 1] || '';
        if (targetLine.includes(fnName) || /fn\s/.test(targetLine)) {
          return file.path;
        }
      }
      return file.path;
    }
  }

  return currentFile;
}

// ─── Main Post-Filter Entry Point ───────────────────────────────────────────

/**
 * Run all deterministic safe_when checks against a set of findings.
 * Returns the filtered list (rejected findings removed) plus stats.
 */
export function postFilterFindings(
  findings: HunterFinding[],
  allFiles: FileContent[],
  chain: 'solana' | 'evm' | 'stellar',
): { kept: HunterFinding[]; rejected: PostFilterResult[]; stats: { total: number; kept: number; rejected: number } } {
  const kept: HunterFinding[] = [];
  const rejected: PostFilterResult[] = [];

  const applicableRules = SAFE_WHEN_RULES.filter(r => r.chains.includes(chain));

  for (const finding of findings) {
    // Step 1: Resolve file path
    const resolvedPath = resolveFilePath(finding, allFiles);
    if (resolvedPath !== (finding.location?.file || 'unknown')) {
      finding.location = { ...finding.location, file: resolvedPath };
    }

    // Step 2: Get the source file
    const sourceFile = allFiles.find(f =>
      f.path === finding.location.file ||
      f.path.endsWith(finding.location.file)
    );
    const fileContent = sourceFile?.content || '';

    // Step 3: Run applicable rules
    let wasRejected = false;
    for (const rule of applicableRules) {
      const typeMatches = rule.types.some(t =>
        typeof t === 'string' ? finding.type === t : t.test(finding.type)
      );
      if (!typeMatches) continue;

      const reason = rule.check(finding, fileContent, allFiles);
      if (reason) {
        rejected.push({ finding, rejected: true, reason, rule: rule.name });
        wasRejected = true;
        break;
      }
    }

    if (!wasRejected) {
      kept.push(finding);
    }
  }

  return {
    kept,
    rejected,
    stats: { total: findings.length, kept: kept.length, rejected: rejected.length },
  };
}
