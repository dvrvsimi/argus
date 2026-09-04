/**
 * Source-read deterministic gate.
 *
 * Reads the file the candidate cites and greps for the guard the candidate
 * claims is missing. A positive match structurally refutes the claim —
 * stronger evidence than a fuzzy notABug rule, and kills the candidate
 * BEFORE we burn LLM tokens on it.
 *
 * Scope (intentional): only the cited file. No parent-contract traversal
 * (user-selected v1 simplicity); the inherited-guard case (e.g., a
 * GraphTokenLockWallet claim where the guard lives in base GraphTokenLock)
 * is handled by typed notABug rules, not by this gate.
 *
 * Also includes a self-acknowledgment classifier that kills candidates
 * whose own evidence admits "source was not loaded" or equivalent. The
 * hunter is telling us its own evidence is incomplete; we should not
 * promote it to the LLM falsifier.
 */

import type { FalsificationResult, FindingV2 } from '../types/index.js';
import type { SourceReadClaimClassifier } from '../types/notabug-rule.js';

// ─── Classifiers ────────────────────────────────────────────────────────────

/**
 * Each classifier owns:
 *   - claimRegex: shape of the claim it answers
 *   - presence patterns: regexes that, if found in the cited file, refute
 *     the claim
 *   - kill message renderer
 */

const CLAIM_TEXT_SEPARATOR = '\n----\n';

function makeClaimRegex(...sources: string[]): RegExp {
  return new RegExp(sources.join('|'), 'i');
}

const MISSING_INITIALIZER_CLAIM = makeClaimRegex(
  // `missing [the OZ etc.] initializer [modifier]` — allow 0-3 connecting
  // tokens between "missing"/"lacks" and "initializer" so phrasings like
  // "missing the OpenZeppelin initializer modifier" all match.
  String.raw`\b(?:missing|lacks?|absent|without)\s+(?:[a-z']+\s+){0,3}?initializ(?:er|ation)\b`,
  String.raw`\bdirectly\s+initiali[sz]able\b`,
  String.raw`\buninitialized\s+(?:contract|state|impl|implementation|proxy)\b`,
  String.raw`\brepeat(?:ed|able)\s+initialization\b`,
  String.raw`\breinitiali[sz]ation\b`,
  String.raw`\binitiali[sz]e\s*\(?\)?\s+can\s+be\s+called\s+(?:twice|multiple|again|repeatedly)\b`,
  String.raw`\binitialize\s+(?:can|may)\s+be\s+(?:re-?invoked|re-?run|re-?called)\b`,
  String.raw`\bno\s+(?:reinit|re-?init)\s+guard\b`,
);

const MISSING_INITIALIZER_PRESENCE: RegExp[] = [
  /\binitializer\s*(?:\(\s*\))?(?=\s*(?:public|external|internal|private|virtual|override|whenNotPaused|payable))/gi,
  /\bonlyInitializing\b/g,
  /\b_disableInitializers\s*\(/g,
  /\bonlyImpl\b/g,
  /\bisInitialized\b/g,
  /\brequire\s*\(\s*!\s*\w*[iI]nitiali[sz]ed/g,
  /\brequire\s*\(\s*\w*[iI]nitiali[sz]ed\s*==\s*false/g,
  /\bif\s*\(\s*\w*[iI]nitiali[sz]ed\s*\)\s*revert/g,
  /\bInitializableStorage\b/g,
  /modifier\s+initializer\b/g,
];

const MISSING_REENTRANCY_CLAIM = makeClaimRegex(
  String.raw`\bmissing\s+(?:reentrancy|re-?entrancy)\s+(?:guard|protection|lock)\b`,
  String.raw`\bno\s+nonReentrant\b`,
  String.raw`\blacks?\s+(?:reentrancy|nonReentrant)\b`,
  String.raw`\breentrancy\s+(?:guard|protection)\s+(?:missing|absent|not\s+applied|not\s+used)\b`,
  String.raw`\bunprotected\s+(?:against\s+)?reentrancy\b`,
  String.raw`\bvulnerable\s+to\s+(?:cross[- ]contract\s+)?reentrancy\b`,
);

const MISSING_REENTRANCY_PRESENCE: RegExp[] = [
  /\bnonReentrant\b/g,
  /\b_nonReentrantBefore\s*\(/g,
  /\bReentrancyGuard\b/g,
  /\bReentrancyGuardUpgradeable\b/g,
  /\b_reentrancyGuard\b/g,
  /\bmodifier\s+\w*[Rr]eentran/g,
];

const MISSING_ACCESS_CONTROL_CLAIM = makeClaimRegex(
  String.raw`\bmissing\s+(?:access[- ]control|caller\s+(?:check|validation))\b`,
  String.raw`\bno\s+(?:access[- ]control|caller\s+(?:check|validation))\b`,
  String.raw`\blacks?\s+(?:access[- ]control|onlyOwner|onlyRole|onlyGovernor|onlyController|onlyImpl|onlyAdmin)\b`,
  String.raw`\b(?:anyone|any\s+(?:caller|user|address|account))\s+can\s+(?:call|invoke|execute|trigger)\b`,
  String.raw`\bunprotected\s+(?:state[- ]changing|privileged|public|external)\s+(?:function|method|entry)\b`,
  String.raw`\bunauthenticated\s+(?:caller|access)\b`,
  String.raw`\bpermissionless\s+(?:re-?init|self[- ]destruct|upgrade|set-?\w+)\b`,
);

const MISSING_ACCESS_CONTROL_PRESENCE: RegExp[] = [
  /\bonly(?:Owner|Role|Governor|Impl|Controller|Authorized|Operator|Admin|Pauser|Minter|Burner|Strategist|Manager|Guardian|Council|Self|Indexer|Provider|Verifier|Dispatcher)\b/g,
  /\bhasRole\s*\(/g,
  /\brequire\s*\(\s*msg\.sender\s*==/g,
  /\brequire\s*\(\s*_msgSender\s*\(\s*\)\s*==/g,
  /\bif\s*\(\s*msg\.sender\s*!=\s*[^\)]+\)\s*revert/g,
  /\b_checkRole\s*\(/g,
  /\b_checkOwner\s*\(/g,
  /\b_onlyGovernor\s*\(/g,
  /\baccessControl(?:Upgradeable)?\b/gi,
  /\bAccessControl(?:Upgradeable)?(?:Enumerable)?\b/g,
];

const SELECTOR_COLLISION_CLAIM = makeClaimRegex(
  String.raw`\bfunction\s+selector\s+(?:collision|clash|conflict|ambiguity)\b`,
  String.raw`\bselector\s+(?:collision|clash|conflict)\b`,
  String.raw`\b(?:function|method)\s+names?\s+collide\b`,
  String.raw`\bproxy\s+selector\s+(?:collision|clash)\b`,
);

const SELECTOR_COLLISION_PRESENCE: RegExp[] = [
  // NatSpec lines or block comments mentioning collision design intent.
  /\/\/\/\s*@\w+\s+[^\n]*\bcollision\b/gi,
  /\/\/\/\s*@\w+\s+[^\n]*\bselector\b[^\n]*\b(?:reserved|disallow|differ|ensure|guarantee)\b/gi,
  /\/\*\*[\s\S]{0,2000}?\b(?:selector|method-?id)\s+(?:collision|clash|ambig)[\s\S]{0,2000}?\*\//gi,
  // Inline rationale comments.
  /\/\/[^\n]*\bcollision[^\n]*(?:by\s+design|intentional|documented|avoid)/gi,
];

// ─── missing-deadline ───────────────────────────────────────────────────────

const MISSING_DEADLINE_CLAIM = makeClaimRegex(
  String.raw`\bmissing\s+(?:[a-z']+\s+){0,3}?deadline\b`,
  String.raw`\bno\s+deadline\b`,
  String.raw`\blacks?\s+(?:a\s+)?deadline\b`,
  String.raw`\bdeadline\s+(?:check|parameter|argument|enforcement)\s+(?:missing|absent|not\s+enforced)\b`,
  String.raw`\btransaction\s+(?:can\s+be\s+|may\s+be\s+)?(?:delayed|stalled|held)\s+indefinitely\b`,
  String.raw`\b(?:swap|trade|order|permit|signature)\s+has\s+no\s+(?:deadline|expiration|expiry)\b`,
  String.raw`\bunbounded\s+(?:execution\s+window|time\s+window|validity)\b`,
);

const MISSING_DEADLINE_PRESENCE: RegExp[] = [
  /\brequire\s*\(\s*block\.timestamp\s*[<>=]/g,
  /\brequire\s*\(\s*\w+\s*[<>=]\s*deadline\b/gi,
  /\brequire\s*\(\s*deadline\s*[<>=]/gi,
  /\bif\s*\(\s*block\.timestamp\s*[><=]+\s*\w*deadline/gi,
  /\bif\s*\(\s*deadline\s*[<>=]/gi,
  /\bdeadline\s*[<>=]\s*block\.timestamp\b/g,
  /\brevert\s+\w*(?:Expired|Deadline|Stale|TooLate)\w*\s*\(/g,
  /\bif\s*\(\s*block\.timestamp\s*>\s*\w+\s*\)\s*revert\b/g,
];

// ─── missing-zero-address ───────────────────────────────────────────────────

const MISSING_ZERO_ADDRESS_CLAIM = makeClaimRegex(
  String.raw`\bmissing\s+(?:[a-z']+\s+){0,3}?zero[-\s]?address\b`,
  String.raw`\bno\s+zero[-\s]?address\s+(?:check|validation|guard)\b`,
  String.raw`\blacks?\s+zero[-\s]?address\b`,
  String.raw`\bzero\s+address\s+(?:can\s+be|may\s+be|is)\s+(?:set|accepted|passed)\b`,
  String.raw`\baddress\s*\(\s*0\s*\)\s+(?:can\s+be|may\s+be)\s+(?:set|passed|used)\b`,
  String.raw`\bconstructor\s+(?:accepts|allows)\s+(?:the\s+)?zero\s+address\b`,
  String.raw`\b(?:owner|admin|signer|recipient|treasury|beneficiary)\s+can\s+be\s+(?:set\s+to\s+)?(?:the\s+)?zero\s+address\b`,
);

const MISSING_ZERO_ADDRESS_PRESENCE: RegExp[] = [
  /\brequire\s*\(\s*\w+\s*!=\s*address\s*\(\s*0\s*\)/g,
  /\bif\s*\(\s*\w+\s*==\s*address\s*\(\s*0\s*\)\s*\)\s*revert\b/g,
  /\brevert\s+\w*(?:Zero(?:Address)?|InvalidAddress|InvalidRecipient|InvalidOwner)\w*\s*\(/g,
  /\b_checkNonZero(?:Address)?\s*\(/g,
  /\b_validateAddress\s*\(/g,
  /\b_revertIfZero(?:Address)?\s*\(/g,
  /\bassert\s*\(\s*\w+\s*!=\s*address\s*\(\s*0\s*\)/g,
];

// ─── fee-bps-uncapped ───────────────────────────────────────────────────────

const FEE_UNCAPPED_CLAIM = makeClaimRegex(
  String.raw`\bfee\s+(?:can\s+be\s+set\s+to|may\s+reach|is\s+set\s+to)\s+(?:100%|10000\s*bps|max)\b`,
  String.raw`\bno\s+(?:upper\s+)?(?:bound|cap|limit)\s+on\s+(?:the\s+)?fee\b`,
  String.raw`\bfee\s+(?:is\s+)?(?:not\s+(?:bounded|capped|limited)|unbounded|uncapped)\b`,
  String.raw`\b(?:fee|bps|basisPoints?|rate)\s+(?:can\s+exceed|may\s+exceed|exceeds)\s+(?:100%|the\s+max)\b`,
  String.raw`\badmin\s+can\s+(?:set|raise)\s+fee\s+to\s+(?:100%|arbitrary)\b`,
  String.raw`\bsetFee\w*\s+(?:has\s+no|missing|lacks)\s+(?:upper\s+)?(?:bound|cap)\b`,
  String.raw`\badmin\s+can\s+drain\s+(?:via|through|with)\s+(?:the\s+)?fee\b`,
);

const FEE_UNCAPPED_PRESENCE: RegExp[] = [
  // `require(<feeish-var> <= cap, ...)` direct check on a fee-named var.
  /\brequire\s*\(\s*\w*[Ff]ee\w*\s*[<≤]=?\s*\w+/g,
  /\brequire\s*\(\s*\w*[Bb]ps\w*\s*[<≤]=?\s*\w+/g,
  /\brequire\s*\(\s*\w*[Bb]asis\w*\s*[<≤]=?\s*\w+/g,
  // `require(<anything> <= MAX_FEE_*, ...)` — common pattern is `require(f <= MAX_FEE_BPS)`
  // where the var is short. The cap name carries the signal.
  /\brequire\s*\(\s*\w+\s*<=?\s*\w*(?:MAX|UPPER|MAXIMUM)_(?:FEE|BPS|BASIS_?POINTS?|RATE)\w*/gi,
  /\bif\s*\(\s*\w+\s*>\s*\w*(?:MAX|UPPER|MAXIMUM)_(?:FEE|BPS|BASIS_?POINTS?|RATE)\w*/gi,
  // Bare cap-constant occurrences. Drop trailing `\b` so `MAX_FEE` matches
  // inside `MAX_FEE_BPS` / `MAX_FEE_RATE` and similar compound names.
  /\b(?:MAX|UPPER|MAXIMUM)_(?:FEE|BPS|BASIS_?POINTS?|RATE)\w*/g,
  /\brevert\s+\w*(?:Fee|Bps|Rate)\w*(?:TooHigh|Exceed|OutOfRange|Invalid)\s*\(/g,
  /\b_validateFee\s*\(/g,
  /\b_checkFee(?:Cap|Limit|Bound)?\s*\(/g,
];

// ─── safemath-in-0.8 ────────────────────────────────────────────────────────

const SAFEMATH_OVERFLOW_CLAIM = makeClaimRegex(
  String.raw`\binteger\s+overflow\b`,
  String.raw`\b(?:uint|int)\s*(?:\d+)?\s+overflow\b`,
  String.raw`\b(?:arithmetic|integer)\s+(?:underflow|overflow)\b`,
  String.raw`\b(?:no|missing)\s+SafeMath\b`,
  String.raw`\boverflow\s+(?:on|in)\s+(?:transfer|mint|burn|add|sub|mul|division)\b`,
  String.raw`\bunchecked\s+(?:arithmetic|math)\s+(?:in|on)\s+\w+\b`,
);

const SAFEMATH_OVERFLOW_PRESENCE: RegExp[] = [
  // Solidity 0.8+ has built-in checked arithmetic — the version pragma is
  // the structural refutation. Match the pragma line.
  /\bpragma\s+solidity\s+(?:\^|>=?|~)?\s*0\s*\.\s*8\s*\.\s*\d+/g,
  /\bpragma\s+solidity\s+(?:\^|>=?|~)?\s*0\s*\.\s*9\s*\.\s*\d+/g,
  /\bpragma\s+solidity\s+(?:\^|>=?|~)?\s*1\s*\.\s*\d+\s*\.\s*\d+/g,
  // Explicit SafeMath import / using directive is the other valid form.
  /\busing\s+SafeMath\s+for\s+(?:uint|int)/g,
  /\bimport\s+["'][^"']*SafeMath[^"']*["']/g,
];

// ─── unchecked-signature ────────────────────────────────────────────────────

const UNCHECKED_SIGNATURE_CLAIM = makeClaimRegex(
  String.raw`\b(?:signature|sig)\s+(?:is\s+)?not\s+(?:verified|validated|checked|recovered)\b`,
  // Loose: any "missing ... ecrecover|signature|sig" within 0-5 words.
  String.raw`\b(?:missing|no)\s+(?:[a-z']+\s+){0,5}?(?:ecrecover|signature\s+(?:check|verification|validation|recovery|recover)|sig\s+(?:check|verification))\b`,
  String.raw`\bno\s+ecrecover\s+(?:check|call|validation)?\b`,
  String.raw`\b(?:anyone|any\s+caller)\s+can\s+submit\s+(?:a\s+)?(?:signature|sig)\b`,
  String.raw`\b(?:unauthenticated|unverified)\s+signature\b`,
  String.raw`\bsignature\s+(?:can\s+be|may\s+be)\s+forged\b`,
  String.raw`\bEIP-?712\s+(?:check|validation|recovery)\s+(?:missing|absent)\b`,
);

const UNCHECKED_SIGNATURE_PRESENCE: RegExp[] = [
  /\becrecover\s*\(/g,
  /\bECDSA\.recover\s*\(/g,
  /\b\.recover\s*\(\s*\w+,/g,
  /\bSignatureChecker\.(?:isValidSignature(?:Now)?|isValidERC1271)\s*\(/g,
  /\bisValidSignature\s*\(\s*bytes32/g,
  /\b_verifySignature\s*\(/g,
  /\b_verifySig\w*\s*\(/g,
  /\b_recoverSigner\s*\(/g,
  /\b_recoverAndCheck\w*\s*\(/g,
  /\b_checkSignature\s*\(/g,
  /\b(?:EIP712|EIP_712)\b/g,
  /\b_hashTypedData(?:V4)?\s*\(/g,
];

const SOURCE_NOT_READ_CLAIM = makeClaimRegex(
  String.raw`\b(?:source|source\s+file|file|implementation)\s+(?:(?:was|is|has|had)\s+)?(?:not|never)\s+(?:been\s+)?(?:loaded|read|fetched|inspected|reviewed|consulted|verified)\b`,
  String.raw`\b(?:source|source\s+file|file|implementation)\s+(?:wasn't|isn't|hasn't|hadn't)\s+(?:been\s+)?(?:loaded|read|fetched|inspected|reviewed|consulted|verified)\b`,
  String.raw`\b(?:could|can|did)\s+not\s+(?:load|read|fetch|inspect|review|consult|verify(?:\s+against)?)\s+(?:the\s+)?(?:source|source\s+file|file|implementation|[\w./-]+\.(?:sol|rs|vy))\b`,
  String.raw`\b(?:couldn't|can't|didn't)\s+(?:load|read|fetch|inspect|review|consult|verify(?:\s+against)?)\s+(?:the\s+)?(?:source|source\s+file|file|implementation|[\w./-]+\.(?:sol|rs|vy))\b`,
  String.raw`\b(?:source|source\s+file|file|implementation|[\w./-]+\.(?:sol|rs|vy))\s+(?:could|can)\s+not\s+be\s+(?:loaded|read|fetched|inspected|reviewed|consulted|verified)\b`,
  String.raw`\b(?:source|source\s+file|file|implementation|[\w./-]+\.(?:sol|rs|vy))\s+(?:couldn't|can't|cannot)\s+be\s+(?:loaded|read|fetched|inspected|reviewed|consulted|verified)\b`,
  String.raw`\bwithout\s+reading\s+the\s+(?:source|file|implementation)\b`,
  String.raw`\bunable\s+to\s+(?:load|read|fetch|inspect|review|consult|verify(?:\s+against)?)\s+(?:the\s+)?(?:source|source\s+file|file|implementation)\b`,
  String.raw`\bnot\s+yet\s+(?:read|loaded|inspected)\s+(?:the\s+)?(?:source|file)\b`,
);

const CLASSIFIERS: SourceReadClaimClassifier[] = [
  {
    id: 'missing-initializer-guard',
    matchesClaim: (text) => MISSING_INITIALIZER_CLAIM.test(text),
    presencePatterns: MISSING_INITIALIZER_PRESENCE,
    filePresencePatterns: [/\b_disableInitializers\s*\(/g],
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims initializer guard is missing, but ${file} contains an init/re-init guard at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation — claim is false on its own cited file.`,
  },
  {
    id: 'missing-reentrancy-guard',
    matchesClaim: (text) => MISSING_REENTRANCY_CLAIM.test(text),
    presencePatterns: MISSING_REENTRANCY_PRESENCE,
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims reentrancy guard is missing, but ${file} uses a reentrancy primitive at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation.`,
  },
  {
    id: 'missing-access-control',
    matchesClaim: (text) => MISSING_ACCESS_CONTROL_CLAIM.test(text),
    presencePatterns: MISSING_ACCESS_CONTROL_PRESENCE,
    stripCommentsBeforeMatch: true,
    // Prerequisites + exploitScenario describe attacker capabilities — phrases
    // like "Any caller can invoke X" are LEGITIMATE preconditions for many
    // permissionless-by-design entrypoints (squeezeLPP, resolveClaim, deposit,
    // etc.). Without this exclusion the access-control claim regex matches
    // those phrases and refutes the wrong bug. The claim must be in the
    // type/description/brokenAssumption to count.
    excludeFields: ['prerequisites', 'exploitScenario'],
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims access control is missing, but ${file} enforces caller restrictions at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation.`,
  },
  {
    id: 'selector-collision-documented',
    matchesClaim: (text) => SELECTOR_COLLISION_CLAIM.test(text),
    presencePatterns: SELECTOR_COLLISION_PRESENCE,
    // INTENTIONALLY keep comments — NatSpec is the signal here.
    stripCommentsBeforeMatch: false,
    presenceScope: 'file',
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate flags a selector collision that ${file} documents in NatSpec/comments at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Documented design — not a bug.`,
  },
  {
    id: 'missing-deadline',
    matchesClaim: (text) => MISSING_DEADLINE_CLAIM.test(text),
    presencePatterns: MISSING_DEADLINE_PRESENCE,
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims a deadline check is missing, but ${file} enforces a deadline / timestamp gate at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation.`,
  },
  {
    id: 'missing-zero-address',
    matchesClaim: (text) => MISSING_ZERO_ADDRESS_CLAIM.test(text),
    presencePatterns: MISSING_ZERO_ADDRESS_PRESENCE,
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims a zero-address check is missing, but ${file} has a non-zero-address guard at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation.`,
  },
  {
    id: 'fee-bps-uncapped',
    matchesClaim: (text) => FEE_UNCAPPED_CLAIM.test(text),
    presencePatterns: FEE_UNCAPPED_PRESENCE,
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims the fee/bps is uncapped, but ${file} bounds the fee at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation — verify the cap value if it's protocol-specific.`,
  },
  {
    id: 'safemath-not-needed-0.8',
    matchesClaim: (text) => SAFEMATH_OVERFLOW_CLAIM.test(text),
    presencePatterns: SAFEMATH_OVERFLOW_PRESENCE,
    // INTENTIONALLY keep comments — the pragma line is NOT a comment but
    // some SafeMath imports are commented during migration; we'd rather
    // miss those than over-kill.
    stripCommentsBeforeMatch: false,
    presenceScope: 'file',
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims integer overflow / missing SafeMath, but ${file} uses Solidity 0.8+ (built-in checked arithmetic) or imports SafeMath. Pragma / import at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation — unchecked{} blocks still need manual review.`,
  },
  {
    id: 'unchecked-signature',
    matchesClaim: (text) => UNCHECKED_SIGNATURE_CLAIM.test(text),
    presencePatterns: UNCHECKED_SIGNATURE_PRESENCE,
    stripCommentsBeforeMatch: true,
    killMessageFor: ({ file, matchedLineNumbers, matchedSnippets }) =>
      `Candidate claims a signature is not verified, but ${file} performs ecrecover / ECDSA / SignatureChecker recovery at line(s) ${matchedLineNumbers.join(', ')}: ${truncate(matchedSnippets[0] ?? '', 200)}. Structural refutation — verify the recovered signer is compared against the expected actor.`,
  },
];

/**
 * Replace comment textual content with spaces, preserving newlines so line
 * numbers stay aligned with the original file. Handles:
 *   - `/* ... *‎/` block comments (including `/** ... *‎/` NatSpec blocks)
 *   - `///` NatSpec line comments
 *   - `//` line comments
 *
 * String literals are NOT respected — for v1, candidates citing a `//`
 * inside a string literal are vanishingly rare for the patterns this gate
 * matches (initializer guards, nonReentrant, etc.). Promote to a proper
 * Solidity lexer if false negatives appear.
 */
function stripSolidityComments(content: string): string {
  let s = content;
  // Block comments (greedy newline-preserving wipe).
  s = s.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
  // /// NatSpec and // line comments — same line, replace to EOL.
  s = s.replace(/\/\/[^\n]*/g, (m) => ' '.repeat(m.length));
  return s;
}

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, max - 1) + '…';
}

// ─── Public API ─────────────────────────────────────────────────────────────

/**
 * Collect the candidate's claim text from the fields a claim might appear in.
 *
 * `excludeFields` lets per-classifier callers omit sections that legitimately
 * carry attacker-capability prose ("Any caller can invoke X") which would
 * otherwise mis-trigger claim regexes (especially `missing-access-control`).
 * Recognized values match the keys built below.
 */
function claimTextFor(finding: FindingV2, excludeFields: string[] = []): string {
  const exclude = new Set(excludeFields);
  const parts: string[] = [];
  if (!exclude.has('type')) parts.push(finding.type ?? '');
  if (!exclude.has('description')) parts.push(finding.description ?? '');
  if (!exclude.has('brokenAssumption')) parts.push(finding.brokenAssumption ?? '');
  if (!exclude.has('exploitScenario')) {
    if (Array.isArray(finding.exploitScenario)) parts.push(...finding.exploitScenario);
    else if (typeof finding.exploitScenario === 'string') parts.push(finding.exploitScenario);
  }
  if (!exclude.has('prerequisites')) {
    if (Array.isArray(finding.prerequisites)) parts.push(...finding.prerequisites);
    else if (typeof finding.prerequisites === 'string') parts.push(finding.prerequisites);
  }
  if (!exclude.has('codeSnippet') && finding.codeSnippet) parts.push(finding.codeSnippet);
  if (!exclude.has('recommendation') && finding.recommendation) parts.push(finding.recommendation);
  if (!exclude.has('reasoning') && finding.reasoning) {
    parts.push(...(finding.reasoning.evidence_for ?? []));
    parts.push(...(finding.reasoning.evidence_against ?? []));
    if (finding.reasoning.resolution_reason) parts.push(finding.reasoning.resolution_reason);
  }
  return parts.filter((p) => typeof p === 'string' && p.length > 0).join(CLAIM_TEXT_SEPARATOR);
}

/**
 * Public, finding-shape-free helper: detect a "source was not loaded /
 * could not read the file" self-acknowledgment in arbitrary text. The
 * candidate-promotion phase calls this BEFORE building a FindingV2 so the
 * gate kills self-admitted-incomplete candidates before they pollute the
 * candidate ledger and waste falsifier cycles.
 *
 * Returns the (truncated) matched quote, or null if no self-ack is found.
 */
export function detectSourceNotLoadedSelfAck(text: string): string | null {
  if (typeof text !== 'string' || text.length === 0) return null;
  if (!SOURCE_NOT_READ_CLAIM.test(text)) return null;

  const flag = SOURCE_NOT_READ_CLAIM.flags.includes('g')
    ? SOURCE_NOT_READ_CLAIM.flags
    : `${SOURCE_NOT_READ_CLAIM.flags}g`;
  const claimRe = new RegExp(SOURCE_NOT_READ_CLAIM.source, flag);
  const m = claimRe.exec(text);
  if (!m) return null;
  const start = Math.max(0, m.index - 60);
  const end = Math.min(text.length, m.index + m[0].length + 60);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

/**
 * Scan the candidate's own evidence_against / evidence_for / etc. for a
 * self-acknowledgment that the source was not loaded. Distinct from the
 * other classifiers because the refutation is in the FINDING, not the file.
 */
function checkSourceNotLoadedSelfAck(finding: FindingV2): FalsificationResult | null {
  const text = claimTextFor(finding);
  if (!SOURCE_NOT_READ_CLAIM.test(text)) return null;

  // Pull the specific quote that triggered the match, for traceable evidence.
  let matchedQuote = '';
  const flag = SOURCE_NOT_READ_CLAIM.flags.includes('g')
    ? SOURCE_NOT_READ_CLAIM.flags
    : `${SOURCE_NOT_READ_CLAIM.flags}g`;
  const claimRe = new RegExp(SOURCE_NOT_READ_CLAIM.source, flag);
  const m = claimRe.exec(text);
  if (m) {
    // Grab ~120 chars around the match for context.
    const start = Math.max(0, m.index - 60);
    const end = Math.min(text.length, m.index + m[0].length + 60);
    matchedQuote = text.slice(start, end).replace(/\s+/g, ' ').trim();
  }

  return {
    finding_id: finding.id,
    trace_id: '',
    survived: false,
    status: 'failed-validation',
    proofLevel: 'static',
    reportabilityBlocker: 'Candidate self-acknowledges the source was not loaded/read; promotion requires actually reading the cited file first.',
    attempts: [
      {
        method: 'invariant_check',
        description: 'Source-read self-acknowledgment gate',
        result: 'disproved',
        evidence: `Candidate's own evidence admits source was not loaded/read: "${truncate(matchedQuote, 240)}". Pre-LLM kill — hunter should re-run with the file loaded before promotion.`,
      },
    ],
  };
}

/**
 * Run all source-read classifiers against the finding. Returns:
 *   - null if no classifier applies, or if classifiers apply but no
 *     presence pattern matches in the cited file
 *   - a FalsificationResult with status='failed-validation' if any
 *     classifier's claim shape matches AND any presence pattern matches
 *     the cited file (structural refutation)
 *
 * Conservative ordering: self-acknowledgment kill runs first because it
 * requires no file content. Then file-bound classifiers run only if we
 * have file content for the cited path.
 */
export function runSourceReadGate(
  finding: FindingV2,
  ctx: { fileContentMap: Map<string, string> },
  traceId: string,
): FalsificationResult | null {
  // (1) Self-acknowledgment — kills without needing the file.
  const selfAck = checkSourceNotLoadedSelfAck(finding);
  if (selfAck) {
    return { ...selfAck, trace_id: traceId };
  }

  // (2) File-bound classifiers — require the cited file to be loaded.
  const fileContent = ctx.fileContentMap.get(finding.file);
  if (!fileContent) return null;

  const fileLines = fileContent.split('\n');
  const codeOnlyContent = stripSolidityComments(fileContent);
  const codeOnlyLines = codeOnlyContent.split('\n');

  for (const classifier of CLAIM_BOUND_BY_FILE()) {
    // Per-classifier claim text — some classifiers exclude fields that
    // carry attacker-capability prose (which would mis-trigger their regex).
    const claimText = claimTextFor(finding, classifier.excludeFields);
    if (!classifier.matchesClaim(claimText)) continue;

    const stripComments = classifier.stripCommentsBeforeMatch ?? true;
    const source = classifier.presenceScope === 'file'
      ? {
          content: stripComments ? codeOnlyContent : fileContent,
          lines: stripComments ? codeOnlyLines : fileLines,
          lineOffset: 0,
        }
      : stripComments
        ? sourceWindowForFinding(codeOnlyLines, finding)
        : sourceWindowForFinding(fileLines, finding);
    const matched = findPresence(source.content, source.lines, classifier.presencePatterns, source.lineOffset);
    let effectiveMatched = matched;
    if (effectiveMatched.lineNumbers.length === 0 && classifier.filePresencePatterns?.length) {
      effectiveMatched = findPresence(
        stripComments ? codeOnlyContent : fileContent,
        stripComments ? codeOnlyLines : fileLines,
        classifier.filePresencePatterns,
        0,
      );
    }
    if (effectiveMatched.lineNumbers.length === 0) continue;

    return {
      finding_id: finding.id,
      trace_id: traceId,
      survived: false,
      status: 'failed-validation',
      proofLevel: 'static',
      reportabilityBlocker: classifier.killMessageFor({
        file: finding.file,
        matchedLineNumbers: effectiveMatched.lineNumbers.slice(0, 6),
        matchedSnippets: effectiveMatched.snippets.slice(0, 6),
      }),
      attempts: [
        {
          method: 'invariant_check',
          description: `Source-read deterministic gate: ${classifier.id}`,
          result: 'disproved',
          evidence: classifier.killMessageFor({
            file: finding.file,
            matchedLineNumbers: effectiveMatched.lineNumbers.slice(0, 6),
            matchedSnippets: effectiveMatched.snippets.slice(0, 6),
          }),
        },
      ],
    };
  }

  return null;
}

function CLAIM_BOUND_BY_FILE(): SourceReadClaimClassifier[] {
  return CLASSIFIERS;
}

interface PresenceMatch {
  lineNumbers: number[];
  snippets: string[];
}

function sourceWindowForFinding(lines: string[], finding: FindingV2): {
  content: string;
  lines: string[];
  lineOffset: number;
} {
  const functionSpan = solidityFunctionSpan(lines, finding);
  const cited = finding.lines;
  const hasValidCitedRange = Boolean(
    cited &&
    cited[0] >= 1 &&
    cited[0] <= lines.length &&
    cited[1] >= cited[0],
  );
  // Prefer the exact named function body (signature + modifiers + checks).
  // If it cannot be resolved, use only the cited line range. The former ±8
  // line heuristic could see a guard on an adjacent function and suppress a
  // true finding before the falsifier ever assessed it.
  const start = functionSpan?.start ?? (hasValidCitedRange ? cited![0] : 1);
  const end = functionSpan?.end ?? (hasValidCitedRange ? Math.min(lines.length, cited![1]) : 0);
  if (end < start) return { content: '', lines: [], lineOffset: 0 };
  const windowLines = lines.slice(start - 1, end);
  return {
    content: windowLines.join('\n'),
    lines: windowLines,
    lineOffset: start - 1,
  };
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function stripStringLiteralsPreserveLayout(value: string): string {
  const chars = [...value];
  let quote: '"' | "'" | null = null;
  let escaped = false;
  for (let index = 0; index < chars.length; index++) {
    const char = chars[index];
    if (!quote) {
      if (char === '"' || char === "'") {
        quote = char;
        chars[index] = ' ';
      }
      continue;
    }
    if (char === '\n') continue;
    chars[index] = ' ';
    if (escaped) {
      escaped = false;
    } else if (char === '\\') {
      escaped = true;
    } else if (char === quote) {
      quote = null;
    }
  }
  return chars.join('');
}

/** Resolve a named Solidity function/constructor to its brace-balanced span. */
function solidityFunctionSpan(
  lines: string[],
  finding: FindingV2,
): { start: number; end: number } | null {
  const rawName = finding.function?.trim();
  if (!rawName) return null;
  const tail = rawName.split('.').at(-1) ?? rawName;
  const name = tail.replace(/\s*\(.*$/s, '').trim();
  if (!/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && name !== 'constructor') return null;

  // Comments are already stripped by the caller for code classifiers. Strip
  // string contents too before brace matching: braces or fake declarations
  // inside revert text must not widen a function span into its neighbour.
  const content = stripStringLiteralsPreserveLayout(lines.join('\n'));
  const collectSpans = (declaration: RegExp): Array<{ start: number; end: number }> => {
    const found: Array<{ start: number; end: number }> = [];
    declaration.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = declaration.exec(content)) !== null) {
      let open = -1;
      for (let index = match.index + match[0].length; index < content.length; index++) {
        if (content[index] === ';') break; // interface/abstract declaration
        if (content[index] === '{') {
          open = index;
          break;
        }
      }
      if (open < 0) continue;
      let depth = 0;
      let close = -1;
      for (let index = open; index < content.length; index++) {
        if (content[index] === '{') depth++;
        else if (content[index] === '}' && --depth === 0) {
          close = index;
          break;
        }
      }
      if (close < 0) continue;
      found.push({
        start: content.slice(0, match.index).split('\n').length,
        end: content.slice(0, close).split('\n').length,
      });
    }
    return found;
  };

  const declaration = name === 'constructor'
    ? /\bconstructor\s*\(/g
    : new RegExp(`\\bfunction\\s+${escapeRegex(name)}\\b`, 'g');
  let spans = collectSpans(declaration);
  if (spans.length === 0) {
    // A malformed model location must not widen to the entire file. A
    // single executable declaration is unambiguous, however, and preserves
    // the useful deterministic gate when only the metadata name drifted.
    const allSpans = collectSpans(
      /\b(?:function\s+[A-Za-z_$][A-Za-z0-9_$]*|constructor)\s*\(/g,
    );
    if (allSpans.length !== 1) return null;
    spans = allSpans;
  }

  const cited = finding.lines;
  if (cited) {
    const overlapping = spans.find((span) => span.start <= cited[1] && span.end >= cited[0]);
    if (overlapping) return overlapping;
    return [...spans].sort((a, b) =>
      Math.abs(a.start - cited[0]) - Math.abs(b.start - cited[0]),
    )[0];
  }
  return spans[0];
}

function findPresence(content: string, lines: string[], patterns: RegExp[], lineOffset = 0): PresenceMatch {
  const lineNumbers: number[] = [];
  const snippets: string[] = [];
  const seenLines = new Set<number>();

  for (const pattern of patterns) {
    const re = pattern.flags.includes('g')
      ? new RegExp(pattern.source, pattern.flags)
      : new RegExp(pattern.source, pattern.flags + 'g');
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(content)) !== null) {
      const upTo = content.slice(0, m.index);
      const lineNum = upTo.split('\n').length;
      const absoluteLineNum = lineNum + lineOffset;
      if (seenLines.has(lineNum)) continue;
      seenLines.add(lineNum);
      lineNumbers.push(absoluteLineNum);
      const snippet = (lines[lineNum - 1] ?? '').trim();
      snippets.push(snippet.length > 0 ? snippet : m[0]);
      // bound iterations on the same pattern to avoid pathological globs
      if (lineNumbers.length >= 12) break;
    }
    if (lineNumbers.length >= 12) break;
  }

  lineNumbers.sort((a, b) => a - b);
  return { lineNumbers, snippets };
}

// Exported for tests.
export const __test = {
  CLASSIFIERS,
  claimTextFor,
  checkSourceNotLoadedSelfAck,
  findPresence,
  solidityFunctionSpan,
  stripSolidityComments,
};
