/**
 * Deterministic Context Extraction (Layer 1)
 *
 * Grep-based, no API calls. Extracts a structural fingerprint from the target
 * repo that the protocol matcher can use to decide which curated protocol
 * context entry to load.
 *
 * Design rule: every signal here must be cheap, boring, and wrong-is-OK.
 * If a signal is ambiguous, return more candidates and let the matcher
 * rank them — do NOT try to be clever here. Cleverness belongs in the
 * curated protocol library, not in this extractor.
 */
import { join } from 'path';
import { existsSync, lstatSync, readdirSync } from 'fs';
import { detectSemantics } from '../knowledge/semantic-graph.js';
import type { FileContent } from '../types/index.js';
import { readContainedTextFile } from './scope-resolver.js';

export type { FileContent };

// ─── Call-Graph & State-Access Types ──────────────────────────────────────────

export interface CallGraphEdge {
  caller: { file: string; function: string; line: number };
  callee: string; // function name or cross-contract target
  type: 'internal' | 'external' | 'cross_contract';
  args?: string[];  // NEW: resolved argument names/expressions
}

export interface StateAccess {
  file: string;
  function: string;
  line: number;
  state: string; // storage key, state variable, or account name
  accessType: 'read' | 'write';
  guarded?: boolean;  // NEW: is this access protected by a guard?
  guardCondition?: string | null;  // NEW: what condition guards this?
}

export interface FunctionScope {
  name: string;
  file: string;
  startLine: number;
  endLine: number;
  containingType: string | null;
  visibility: 'public' | 'internal' | 'unknown';
  params: string[];
}

export interface GuardInfo {
  file: string;
  function: string;
  line: number;
  condition: string;
  protectedRange: [number, number];
}

export interface CallGraph {
  edges: CallGraphEdge[];
  stateAccesses: StateAccess[];
  functions: FunctionScope[];  // NEW
  guards: GuardInfo[];  // NEW
}

export interface DeterministicContext {
  /** Protocol-type hints extracted from deps, dir names, and symbol names. */
  protocolHints: string[];
  /** Raw dependency names from Cargo.toml / package.json [dependencies] section. */
  dependencies: string[];
  /** Top-level directory names (normalized lowercase). */
  topLevelDirs: string[];
  /** Struct / enum names found in source (Rust + Solidity). */
  structs: string[];
  /** Function / instruction names found in source. */
  functions: string[];
  /** Test-name keywords — what the dev team believes they're protecting against. */
  testKeywords: string[];
  /** Build-profile flags of interest (e.g., overflow-checks=true). */
  buildFlags: { overflowChecks: boolean | null };
  /** Raw README text, truncated to 4KB. */
  readmeSnippet: string;
  /** Deterministic call-graph and state-access map. */
  callGraph: CallGraph;
  /** Detected DeFi semantics from the semantic-vulnerability graph. */
  detectedSemantics: Array<{
    semanticId: string;
    confidence: number;
    matchedSignals: string[];
  }>;
}

/** Very small TOML [section] parser — only extracts key = "value" under named sections. */
function parseTomlSections(content: string): Record<string, string[]> {
  const sections: Record<string, string[]> = {};
  let current = '';
  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (trimmed.startsWith('#') || !trimmed) continue;
    const sectionMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (sectionMatch) {
      current = sectionMatch[1];
      sections[current] ||= [];
      continue;
    }
    if (current) {
      const keyMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s*=/);
      if (keyMatch) {
        sections[current].push(keyMatch[1]);
      }
    }
  }
  return sections;
}

/** Extract dep names from a Cargo.toml string. */
function extractCargoDeps(content: string): string[] {
  const sections = parseTomlSections(content);
  const deps = new Set<string>();
  for (const sectionName of Object.keys(sections)) {
    if (/^(dependencies|dev-dependencies|workspace\.dependencies)$/.test(sectionName)) {
      for (const dep of sections[sectionName]) {
        deps.add(dep);
      }
    }
  }
  return [...deps];
}

/** Extract dep names from a package.json string. */
function extractNpmDeps(content: string): string[] {
  try {
    const pkg = JSON.parse(content);
    const deps = new Set<string>();

    // Package name itself is a strong identity signal
    if (pkg.name && typeof pkg.name === 'string') {
      deps.add(pkg.name);
    }

    // Git remote URL org/repo name — helps match protocol identity
    const repoUrl = typeof pkg.repository === 'string'
      ? pkg.repository
      : pkg.repository?.url;
    if (typeof repoUrl === 'string') {
      // Extract "org/repo" from URLs like git+https://github.com/org/repo.git
      const m = repoUrl.match(/(?:github|gitlab|bitbucket)\.[^/]+\/([^/]+\/[^/.]+)/);
      if (m) deps.add(m[1]);  // e.g., "debridge-finance/debridge-contracts-v1"
    }

    for (const field of ['dependencies', 'devDependencies', 'peerDependencies']) {
      if (pkg[field] && typeof pkg[field] === 'object') {
        for (const name of Object.keys(pkg[field])) {
          deps.add(name);
        }
      }
    }
    return [...deps];
  } catch {
    return [];
  }
}

/** Check Cargo.toml [profile.release] for overflow-checks. */
function extractOverflowChecks(cargoContent: string): boolean | null {
  // Look for [profile.release] section and overflow-checks line within it
  const profileMatch = cargoContent.match(
    /\[profile\.release\]([^\[]*)/,
  );
  if (!profileMatch) return null;
  const body = profileMatch[1];
  const m = body.match(/overflow-checks\s*=\s*(true|false)/);
  if (!m) return null;
  return m[1] === 'true';
}

/** Protocol-type mapping from dep/dir/symbol signals. */
function inferProtocolHints(
  deps: string[],
  dirs: string[],
  symbols: string[],
): string[] {
  const hints = new Set<string>();

  const blob = (deps.join(' ') + ' ' + dirs.join(' ') + ' ' + symbols.join(' ')).toLowerCase();

  // Bridge signals
  if (/layerzero|wormhole|axelar|hyperlane|across|ccip|endpoint|relayer|bridge|dvn|messaging/.test(blob)) {
    hints.add('bridge');
  }
  // DEX signals
  if (/uniswap|curve|balancer|orca|raydium|soroswap|\bamm\b|\bpool\b|\bpair\b|\bswap\b/.test(blob)) {
    hints.add('dex');
  }
  // Lending signals
  if (/aave|compound|morpho|euler|blend|lending|borrow|collateral|liquidat/.test(blob)) {
    hints.add('lending');
  }
  // AMM-specific
  if (/tick|sqrtprice|cpmm|constant.product/.test(blob)) {
    hints.add('amm');
  }
  // Staking
  if (/staking|stake_pool|unbond|reward_index/.test(blob)) {
    hints.add('staking');
  }
  // Governance
  if (/governance|governor|timelock|proposal|vote_snapshot/.test(blob)) {
    hints.add('governance');
  }
  // Vault
  if (/erc4626|vault_strategy|\byearn\b|strategy/.test(blob)) {
    hints.add('vault');
  }

  return [...hints];
}

/** Extract struct/enum names from Rust and Solidity source. */
function extractStructs(content: string): string[] {
  const names = new Set<string>();
  // Rust: struct Foo, enum Foo, pub struct Foo<T>
  for (const m of content.matchAll(/(?:pub\s+)?(?:struct|enum)\s+([A-Z][A-Za-z0-9_]*)/g)) {
    names.add(m[1]);
  }
  // Solidity: contract Foo, library Foo, interface Foo, struct Foo
  for (const m of content.matchAll(/(?:contract|library|interface|struct|enum)\s+([A-Z][A-Za-z0-9_]*)/g)) {
    names.add(m[1]);
  }
  return [...names];
}

function extractAbiStructs(content: string): string[] {
  const names = new Set<string>();
  try {
    const parsed = JSON.parse(content);
    if (!Array.isArray(parsed)) return [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      if (typeof item.name === 'string' && /^[A-Z][A-Za-z0-9_]*$/.test(item.name)) {
        names.add(item.name);
      }
      const internalType = typeof item.internalType === 'string' ? item.internalType : undefined;
      if (internalType) {
        const m = internalType.match(/\b(?:contract|struct|enum)\s+([A-Z][A-Za-z0-9_]*)/);
        if (m) names.add(m[1]);
      }
      if (Array.isArray(item.inputs)) {
        for (const input of item.inputs) {
          const t = typeof input?.internalType === 'string' ? input.internalType : undefined;
          const m = t?.match(/\b(?:struct|contract|enum)\s+([A-Z][A-Za-z0-9_]*)/);
          if (m) names.add(m[1]);
        }
      }
    }
  } catch {
    return [];
  }
  return [...names];
}

/** Extract function names from Rust and Solidity source. */
function extractFunctions(content: string): string[] {
  const names = new Set<string>();
  // Rust: fn foo(, pub fn foo(
  for (const m of content.matchAll(/(?:pub\s+)?fn\s+([a-z_][a-z0-9_]*)\s*(?:<|\()/g)) {
    names.add(m[1]);
  }
  // Solidity: function foo(
  for (const m of content.matchAll(/function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)) {
    names.add(m[1]);
  }
  return [...names];
}

function extractAbiFunctions(content: string): string[] {
  const names = new Set<string>();
  try {
    const parsed = JSON.parse(content);
    if (!Array.isArray(parsed)) return [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      if ((item.type === 'function' || item.type === 'event' || item.type === 'error') && typeof item.name === 'string') {
        names.add(item.name);
      }
    }
  } catch {
    return [];
  }
  return [...names];
}

/** Extract test descriptions / names — what the devs believe they're protecting. */
function extractTestKeywords(files: FileContent[]): string[] {
  const keywords = new Set<string>();
  const testFiles = files.filter((f) => /\btest/i.test(f.path) || f.path.endsWith('.t.sol'));
  for (const f of testFiles) {
    // Rust: #[test] fn name_of_test
    for (const m of f.content.matchAll(/#\[test\][\s\S]{0,80}?fn\s+([a-z_][a-z0-9_]*)/g)) {
      keywords.add(m[1]);
    }
    // Solidity foundry: function testSomething(
    for (const m of f.content.matchAll(/function\s+(test[A-Z][A-Za-z0-9_]*)/g)) {
      keywords.add(m[1]);
    }
    // JS/TS: it("description", or describe("foo"
    for (const m of f.content.matchAll(/(?:it|describe|test)\(\s*["'`]([^"'`]{3,80})["'`]/g)) {
      keywords.add(m[1]);
    }
  }
  return [...keywords].slice(0, 200); // cap to avoid prompt bloat
}

// ─── Call-Graph Extraction (Multi-Pass) ──────────────────────────────────────

// Hoisted outside — compiled once, used on every Solidity line
const SOL_STATE_PATTERN = /\b(balances?|deposits?|shares?|allowances?|totalSupply|reserves?|nonces?|_balances|_totalSupply|_allowances|locked|staked|rewards?|debt|collateral|liquidity|positions?|orders?|slots?|owners?|approved|operators?)\b/;

/**
 * Pass 1: Structure Extraction
 * Identify function boundaries (Rust fn, Solidity function, Vyper def).
 * Also detect impl blocks, contract definitions, module/struct context.
 */
function pass1StructureExtraction(files: FileContent[]): FunctionScope[] {
  const functions: FunctionScope[] = [];

  for (const f of files) {
    if (!/\.(rs|sol|vy)$/.test(f.path)) continue;
    const lines = f.content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;

      // Detect containing type (impl block for Rust, contract for Solidity)
      let containingType: string | null = null;
      for (let j = i; j >= Math.max(0, i - 100); j--) {
        const checkLine = lines[j];
        const implMatch = checkLine.match(/impl\s+(?:<[^>]*>\s+)?([A-Z][A-Za-z0-9_]*)/);
        if (implMatch) {
          containingType = implMatch[1];
          break;
        }
        const contractMatch = checkLine.match(/(?:contract|library|interface)\s+([A-Z][A-Za-z0-9_]*)/);
        if (contractMatch) {
          containingType = contractMatch[1];
          break;
        }
      }

      // Rust: pub fn foo(, fn foo(
      const rustFn = line.match(/(?:pub\s+)?fn\s+([a-z_][a-z0-9_]*)\s*(?:<|\()/);
      if (rustFn) {
        const fnName = rustFn[1];
        // Extract params from function signature
        const paramsMatch = line.match(/fn\s+[a-z_][a-z0-9_]*\s*(?:<[^>]*>)?\s*\(([^)]*)/);
        const params = paramsMatch ? extractParams(paramsMatch[1]) : [];
        // Determine visibility
        const visibility = line.includes('pub') ? 'public' : 'internal';
        // Find function end using brace counting
        const endLine = findFunctionEnd(lines, i);
        functions.push({
          name: fnName,
          file: f.path,
          startLine: lineNum,
          endLine,
          containingType,
          visibility,
          params,
        });
        continue;
      }

      // Solidity: function foo(
      const solFn = line.match(/function\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/);
      if (solFn) {
        const fnName = solFn[1];
        const paramsMatch = line.match(/function\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\(([^)]*)/);
        const params = paramsMatch ? extractParams(paramsMatch[1]) : [];
        // Extract visibility from Solidity modifiers
        const visibility = /\b(?:public|external)\b/.test(line) ? 'public' : 'internal';
        const endLine = findFunctionEnd(lines, i);
        functions.push({
          name: fnName,
          file: f.path,
          startLine: lineNum,
          endLine,
          containingType,
          visibility,
          params,
        });
        continue;
      }

      // Vyper: def foo(
      const vyperFn = line.match(/^def\s+([a-z_][a-z0-9_]*)\s*\(/);
      if (vyperFn) {
        const fnName = vyperFn[1];
        const paramsMatch = line.match(/def\s+[a-z_][a-z0-9_]*\s*\(([^)]*)/);
        const params = paramsMatch ? extractParams(paramsMatch[1]) : [];
        const visibility = /@external/.test(lines.slice(Math.max(0, i - 5), i).join('\n')) ? 'public' : 'internal';
        const endLine = findVyperFunctionEnd(lines, i);
        functions.push({
          name: fnName,
          file: f.path,
          startLine: lineNum,
          endLine,
          containingType,
          visibility,
          params,
        });
        continue;
      }
    }
  }

  return functions;
}

/**
 * Helper: Extract parameter names from a parameter list string.
 */
function extractParams(paramStr: string): string[] {
  const params: string[] = [];
  // Simple split by comma and extract names
  // Handles "a: u32, b: &str" → ['a', 'b']
  // Handles "address token, uint amount" → ['token', 'amount']
  const parts = paramStr.split(',');
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    // Rust/Vyper: "name: type"
    const rustMatch = trimmed.match(/^([a-z_][a-z0-9_]*)\s*:/);
    if (rustMatch) {
      params.push(rustMatch[1]);
      continue;
    }
    // Solidity: "type name" (or with memory/calldata)
    const solMatch = trimmed.match(/(?:calldata|memory)?\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*$/);
    if (solMatch) {
      params.push(solMatch[1]);
      continue;
    }
  }
  return params;
}

/**
 * Helper: Find the end line of a function using brace counting.
 * Works for Rust, Solidity, and Vyper with { }.
 */
function findFunctionEnd(lines: string[], startIdx: number): number {
  let braceCount = 0;
  let foundOpening = false;

  for (let i = startIdx; i < lines.length; i++) {
    const line = lines[i];
    for (const char of line) {
      if (char === '{') {
        braceCount++;
        foundOpening = true;
      } else if (char === '}') {
        braceCount--;
        if (foundOpening && braceCount === 0) {
          return i + 1;
        }
      }
    }
  }

  return lines.length;
}

/**
 * Helper: Find the end line of a Vyper function using indentation.
 * Vyper functions are indent-based; the function ends when indentation
 * returns to function-definition level or lower on a non-blank line.
 */
function findVyperFunctionEnd(lines: string[], startIdx: number): number {
  const defLineIndent = lines[startIdx].match(/^(\s*)/)?.[1].length || 0;

  for (let i = startIdx + 1; i < lines.length; i++) {
    const line = lines[i];
    // Skip blank lines and comments
    if (/^\s*$/.test(line) || /^\s*#/.test(line)) continue;
    const lineIndent = line.match(/^(\s*)/)?.[1].length || 0;
    // If we return to the definition indentation level or lower, function ends
    if (lineIndent <= defLineIndent) {
      return i;
    }
  }

  return lines.length;
}

/**
 * Pass 2: Symbol Resolution
 * Extract local variable assignments, parameter names, self/this/msg.sender refs.
 */
function pass2SymbolResolution(files: FileContent[], functions: FunctionScope[]): Map<string, Map<string, { varName: string; assignedFrom: string; line: number }[]>> {
  const symbolTables = new Map<string, Map<string, { varName: string; assignedFrom: string; line: number }[]>>();

  for (const f of files) {
    const fnKey = (fn: FunctionScope) => `${fn.file}::${fn.name}`;
    const linesMap = new Map<string, string[]>();
    if (/\.(rs|sol|vy)$/.test(f.path)) {
      linesMap.set(f.path, f.content.split('\n'));
    }

    for (const fn of functions.filter((x) => x.file === f.path)) {
      const key = fnKey(fn);
      const symbols = new Map<string, { varName: string; assignedFrom: string; line: number }[]>();
      const lines = linesMap.get(f.path) || [];

      // Add parameters as symbols
      for (const param of fn.params) {
        symbols.set(param, [{ varName: param, assignedFrom: 'param', line: fn.startLine }]);
      }

      // Add self/this/msg.sender
      symbols.set('self', [{ varName: 'self', assignedFrom: 'implicit', line: fn.startLine }]);
      symbols.set('this', [{ varName: 'this', assignedFrom: 'implicit', line: fn.startLine }]);
      symbols.set('msg.sender', [{ varName: 'msg.sender', assignedFrom: 'implicit', line: fn.startLine }]);

      // Extract variable assignments within function bounds
      for (let i = fn.startLine - 1; i < fn.endLine && i < lines.length; i++) {
        const line = lines[i];
        const lineNum = i + 1;

        // Rust: let var = expr
        for (const m of line.matchAll(/let\s+([a-z_][a-z0-9_]*)\s*(?::\s*[A-Za-z0-9_<>:]+)?\s*=/g)) {
          const varName = m[1];
          const entry = { varName, assignedFrom: line.slice((m.index || 0) + m[0].length, (m.index || 0) + 40).trim(), line: lineNum };
          if (!symbols.has(varName)) symbols.set(varName, []);
          symbols.get(varName)!.push(entry);
        }

        // Solidity: type var = expr or var = expr
        for (const m of line.matchAll(/(?:uint|int|address|bool|bytes|string|mapping)\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g)) {
          const varName = m[1];
          const entry = { varName, assignedFrom: line.slice((m.index || 0) + m[0].length, (m.index || 0) + 40).trim(), line: lineNum };
          if (!symbols.has(varName)) symbols.set(varName, []);
          symbols.get(varName)!.push(entry);
        }

        // Generic: var = expr
        for (const m of line.matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\s*=/g)) {
          const varName = m[1];
          if (/^(?:if|else|for|while|require|assert)$/.test(varName)) continue;
          const entry = { varName, assignedFrom: line.slice((m.index || 0) + m[0].length, (m.index || 0) + 40).trim(), line: lineNum };
          if (!symbols.has(varName)) symbols.set(varName, []);
          symbols.get(varName)!.push(entry);
        }
      }

      symbolTables.set(key, symbols);
    }
  }

  return symbolTables;
}

/**
 * Pass 3: Call Graph with Argument Tracking
 */
function pass3CallGraphExtraction(
  files: FileContent[],
  functions: FunctionScope[],
  symbolTables: Map<string, Map<string, { varName: string; assignedFrom: string; line: number }[]>>,
): CallGraphEdge[] {
  const edges: CallGraphEdge[] = [];

  for (const f of files) {
    if (!/\.(rs|sol|vy)$/.test(f.path)) continue;
    const lines = f.content.split('\n');
    const fnMap = new Map<number, FunctionScope>();
    for (const fn of functions.filter((x) => x.file === f.path)) {
      for (let i = fn.startLine; i <= fn.endLine; i++) {
        fnMap.set(i, fn);
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const currentFn = fnMap.get(lineNum);
      if (!currentFn) continue;

      const caller = { file: f.path, function: currentFn.name, line: lineNum };
      // Symbol table available for future argument resolution
      void symbolTables.get(`${f.path}::${currentFn.name}`);

      // ── Internal calls ──

      // Rust: self.function_name( — extract args
      for (const m of line.matchAll(/self\.([a-z_][a-z0-9_]*)\s*\(([^)]*)/g)) {
        const argStr = m[2];
        const args = argStr ? argStr.split(',').map((a) => a.trim()).filter(Boolean) : [];
        edges.push({ caller, callee: m[1], type: 'internal', args });
      }

      // Rust: Self::function_name(
      for (const m of line.matchAll(/Self::([a-z_][a-z0-9_]*)\s*\(([^)]*)/g)) {
        const argStr = m[2];
        const args = argStr ? argStr.split(',').map((a) => a.trim()).filter(Boolean) : [];
        edges.push({ caller, callee: m[1], type: 'internal', args });
      }

      // Rust: module::function(
      for (const m of line.matchAll(/([a-z_][a-z0-9_]*)::([a-z_][a-z0-9_]*)\s*\(([^)]*)/g)) {
        if (/^(?:Vec|HashMap|BTreeMap|Option|Result|String|Box|Arc|Rc|u8|u16|u32|u64|u128|i8|i16|i32|i64|i128|Err|Ok|Some|None)$/.test(m[1])) continue;
        const argStr = m[3];
        const args = argStr ? argStr.split(',').map((a) => a.trim()).filter(Boolean) : [];
        edges.push({ caller, callee: `${m[1]}::${m[2]}`, type: 'internal', args });
      }

      // Solidity: _internalFunction( or this.func(
      for (const m of line.matchAll(/(?:_[a-z][a-zA-Z0-9_]*|this\.[a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)/g)) {
        const name = m[0].replace(/\s*\($/, '').replace(/^this\./, '');
        const argStr = m[1];
        const args = argStr ? argStr.split(',').map((a) => a.trim()).filter(Boolean) : [];
        edges.push({ caller, callee: name, type: 'internal', args });
      }

      // Solidity: super.method(
      if (/super\.\w+\s*\(/.test(line)) {
        const superMatch = line.match(/super\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\(([^)]*)/);
        if (superMatch) {
          const argStr = superMatch[2];
          const args = argStr ? argStr.split(',').map((a) => a.trim()).filter(Boolean) : [];
          edges.push({ caller, callee: `super.${superMatch[1]}`, type: 'internal', args });
        }
      }

      // ── External / cross-contract calls ──

      if (/env\.(invoke_contract|call|try_invoke)/.test(line)) {
        edges.push({ caller, callee: 'cross_contract', type: 'cross_contract' });
      }

      for (const m of line.matchAll(/([a-z_][a-z0-9_]*_client|client)\.([a-z_][a-z0-9_]*)\s*\(/g)) {
        edges.push({ caller, callee: `${m[1]}.${m[2]}`, type: 'cross_contract' });
      }

      if (/\.call\{|\.delegatecall\(|\.staticcall\(/.test(line)) {
        edges.push({ caller, callee: 'external_call', type: 'external' });
      }

      for (const m of line.matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\.(?:transfer|transferFrom|approve|safeTransfer|safeTransferFrom|safeApprove|mint|burn|swap|deposit|withdraw|borrow|repay|liquidate|flashLoan|getReserves|getAmountsOut|swapExactTokensForTokens)\s*\(/g)) {
        const calleeMethod = m[0].split('.')[1]?.replace(/\s*\($/, '') || '';
        edges.push({ caller, callee: `${m[1]}.${calleeMethod}`, type: 'external' });
      }

      for (const m of line.matchAll(/([A-Z][a-zA-Z0-9_]*)\s*\([^)]*\)\s*\.([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/g)) {
        edges.push({ caller, callee: `${m[1]}.${m[2]}`, type: 'external' });
      }

      if (/(?:invoke|invoke_signed|invoke_signed_unchecked)\s*\(/.test(line)) {
        edges.push({ caller, callee: 'cpi_invoke', type: 'cross_contract' });
      }

      if (/raw_call\s*\(/.test(line)) {
        edges.push({ caller, callee: 'raw_call', type: 'external' });
      }
      if (/(?:extcall|staticcall)\s+/.test(line)) {
        const vyperExt = line.match(/(?:extcall|staticcall)\s+([a-zA-Z_][a-zA-Z0-9_.]*)/);
        if (vyperExt) {
          edges.push({ caller, callee: vyperExt[1], type: 'external' });
        }
      }

      for (const m of line.matchAll(/([A-Z][a-zA-Z0-9_]*)\(([^)]*)\)\.([a-z_][a-z0-9_]*)\s*\(/g)) {
        edges.push({ caller, callee: `${m[1]}.${m[3]}`, type: 'external' });
      }
    }
  }

  return edges;
}

/**
 * Pass 4: Control Flow Guards
 * Identify require(), assert(), if guards.
 */
function pass4ControlFlowGuards(files: FileContent[], functions: FunctionScope[]): GuardInfo[] {
  const guards: GuardInfo[] = [];

  for (const f of files) {
    if (!/\.(rs|sol|vy)$/.test(f.path)) continue;
    const lines = f.content.split('\n');
    const fnMap = new Map<number, FunctionScope>();
    for (const fn of functions.filter((x) => x.file === f.path)) {
      for (let i = fn.startLine; i <= fn.endLine; i++) {
        fnMap.set(i, fn);
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const currentFn = fnMap.get(lineNum);
      if (!currentFn) continue;

      // require(condition)
      const requireMatch = line.match(/require\s*\(([^;)]+)/);
      if (requireMatch) {
        guards.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          condition: requireMatch[1].trim(),
          protectedRange: [lineNum, currentFn.endLine],
        });
      }

      // assert(condition)
      const assertMatch = line.match(/assert\s*\(([^;)]+)/);
      if (assertMatch) {
        guards.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          condition: assertMatch[1].trim(),
          protectedRange: [lineNum, currentFn.endLine],
        });
      }

      // Solidity: require_auth(), ensure!() — Rust/Soroban
      if (/require_auth\s*\(/.test(line)) {
        guards.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          condition: 'require_auth',
          protectedRange: [lineNum, currentFn.endLine],
        });
      }
      if (/ensure!\s*\(/.test(line)) {
        guards.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          condition: 'ensure',
          protectedRange: [lineNum, currentFn.endLine],
        });
      }

      // if !condition { return/revert }
      const ifNotMatch = line.match(/if\s+!([a-zA-Z_][a-zA-Z0-9_(.]*)\s*\{/);
      if (ifNotMatch) {
        guards.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          condition: `!${ifNotMatch[1]}`,
          protectedRange: [lineNum, currentFn.endLine],
        });
      }
    }
  }

  return guards;
}

/**
 * Pass 5: State Access with Context
 * Extract state reads/writes, tagging with guard info.
 */
function pass5StateAccessExtraction(files: FileContent[], functions: FunctionScope[], guards: GuardInfo[]): StateAccess[] {
  const stateAccesses: StateAccess[] = [];

  for (const f of files) {
    if (!/\.(rs|sol|vy)$/.test(f.path)) continue;
    const lines = f.content.split('\n');
    const fnMap = new Map<number, FunctionScope>();
    for (const fn of functions.filter((x) => x.file === f.path)) {
      for (let i = fn.startLine; i <= fn.endLine; i++) {
        fnMap.set(i, fn);
      }
    }

    const guardsByFn = new Map<string, GuardInfo[]>();
    for (const g of guards.filter((x) => x.file === f.path)) {
      const key = g.function;
      if (!guardsByFn.has(key)) guardsByFn.set(key, []);
      guardsByFn.get(key)!.push(g);
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNum = i + 1;
      const currentFn = fnMap.get(lineNum);
      if (!currentFn) continue;

      const fnGuards = guardsByFn.get(currentFn.name) || [];

      // Helper: check if line is guarded
      const checkGuarded = (line: number): { guarded: boolean; guardCondition: string | null } => {
        for (const g of fnGuards) {
          if (line >= g.line && line <= g.protectedRange[1]) {
            return { guarded: true, guardCondition: g.condition };
          }
        }
        return { guarded: false, guardCondition: null };
      };

      // Soroban: env.storage()...get(
      if (/env\.storage\(\)\.\w+\(\)\.(?:get|has|try_get)\s*\(/.test(line)) {
        const keyMatch = line.match(/(?:get|has|try_get)\s*\(\s*&?(\S+)/);
        const guardInfo = checkGuarded(lineNum);
        stateAccesses.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          state: keyMatch ? keyMatch[1].replace(/[,)]/g, '') : 'storage_read',
          accessType: 'read',
          ...guardInfo,
        });
      }

      // Rust .rs: self.field reads
      if (f.path.endsWith('.rs')) {
        for (const m of line.matchAll(/self\.([a-z_][a-z0-9_]*)/g)) {
          const afterIdx = (m.index || 0) + m[0].length;
          const after = line.slice(afterIdx).trimStart();
          if (after.startsWith('(')) continue;
          if (/^\s*=[^=]/.test(after)) continue;
          const guardInfo = checkGuarded(lineNum);
          stateAccesses.push({
            file: f.path,
            function: currentFn.name,
            line: lineNum,
            state: `self.${m[1]}`,
            accessType: 'read',
            ...guardInfo,
          });
        }
      }

      // Solidity: state reads
      const solStateRead = SOL_STATE_PATTERN.exec(line);
      if (solStateRead && solStateRead.index !== undefined) {
        const matchIdx = solStateRead.index;
        const beforeMatch = line.slice(0, matchIdx);
        const afterContext = line.slice(matchIdx + solStateRead[0].length);
        const isWrite = /[\[\]a-zA-Z0-9_.]*\s*(?:\+|-|\*|\/)?=(?!=)/.test(afterContext.slice(0, 20)) && !beforeMatch.includes('=');
        if (!isWrite) {
          const guardInfo = checkGuarded(lineNum);
          stateAccesses.push({
            file: f.path,
            function: currentFn.name,
            line: lineNum,
            state: solStateRead[1],
            accessType: 'read',
            ...guardInfo,
          });
        }
      }

      // Solidity: generic mappings
      for (const m of line.matchAll(/([a-zA-Z_][a-zA-Z0-9_]*)\[/g)) {
        if (/^(?:bytes|string|uint|int|address|bool|abi|msg|block|memory|calldata)$/.test(m[1])) continue;
        if (SOL_STATE_PATTERN.test(m[1])) continue;
        const afterBracket = line.slice((m.index || 0) + m[0].length);
        const bracketClose = afterBracket.indexOf(']');
        if (bracketClose !== -1) {
          const afterClose = afterBracket.slice(bracketClose + 1).trimStart();
          const isWrite = /^(?:\[.*\])?\s*(?:\+|-|\*|\/)?=(?!=)/.test(afterClose);
          const guardInfo = checkGuarded(lineNum);
          stateAccesses.push({
            file: f.path,
            function: currentFn.name,
            line: lineNum,
            state: m[1],
            accessType: isWrite ? 'write' : 'read',
            ...guardInfo,
          });
        }
      }

      // Vyper: self.variable reads
      for (const m of line.matchAll(/self\.([a-z_][a-z0-9_]*)/g)) {
        const after = line.slice((m.index || 0) + m[0].length).trimStart();
        if (after.startsWith('(')) continue;
        if (/^\s*(?:\[.*\])?\s*(?:\+|-|\*|\/)?=(?!=)/.test(after)) continue;
        const guardInfo = checkGuarded(lineNum);
        stateAccesses.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          state: `self.${m[1]}`,
          accessType: 'read',
          ...guardInfo,
        });
      }

      // ── State writes ──

      // Soroban: env.storage()...set(
      if (/env\.storage\(\)\.\w+\(\)\.(?:set|remove|update)\s*\(/.test(line)) {
        const keyMatch = line.match(/(?:set|remove|update)\s*\(\s*&?(\S+)/);
        const guardInfo = checkGuarded(lineNum);
        stateAccesses.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          state: keyMatch ? keyMatch[1].replace(/[,)]/g, '') : 'storage_write',
          accessType: 'write',
          ...guardInfo,
        });
      }

      // Soroban/Rust: self.field =
      for (const m of line.matchAll(/self\.([a-z_][a-z0-9_]*)\s*(?:\+|-|\*|\/)?=(?!=)/g)) {
        const guardInfo = checkGuarded(lineNum);
        stateAccesses.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          state: `self.${m[1]}`,
          accessType: 'write',
          ...guardInfo,
        });
      }

      // Solidity: state writes
      if (solStateRead && solStateRead.index !== undefined) {
        const writeAfterCtx = line.slice(solStateRead.index + solStateRead[0].length);
        const isWrite = /[\[\]a-zA-Z0-9_.]*\s*(?:\+|-|\*|\/)?=(?!=)/.test(writeAfterCtx.slice(0, 20));
        if (isWrite) {
          const guardInfo = checkGuarded(lineNum);
          stateAccesses.push({
            file: f.path,
            function: currentFn.name,
            line: lineNum,
            state: solStateRead[1],
            accessType: 'write',
            ...guardInfo,
          });
        }
      }

      // Vyper: self.variable =
      for (const m of line.matchAll(/self\.([a-z_][a-z0-9_]*)\s*(?:\[.*\])?\s*(?:\+|-|\*|\/)?=(?!=)/g)) {
        const guardInfo = checkGuarded(lineNum);
        stateAccesses.push({
          file: f.path,
          function: currentFn.name,
          line: lineNum,
          state: `self.${m[1]}`,
          accessType: 'write',
          ...guardInfo,
        });
      }
    }
  }

  return stateAccesses;
}

/**
 * Main Call Graph Extraction — Multi-Pass approach.
 * Orchestrates all five passes in sequence.
 */
export function extractCallGraph(files: FileContent[]): CallGraph {
  // Pass 1: Structure Extraction
  const functions = pass1StructureExtraction(files);

  // Pass 2: Symbol Resolution
  const symbolTables = pass2SymbolResolution(files, functions);

  // Pass 3: Call Graph with Argument Tracking
  const edges = pass3CallGraphExtraction(files, functions, symbolTables);

  // Pass 4: Control Flow Guards
  const guards = pass4ControlFlowGuards(files, functions);

  // Pass 5: State Access with Context
  const stateAccesses = pass5StateAccessExtraction(files, functions, guards);

  // Deduplicate edges by caller+callee+type
  const edgeKey = (e: CallGraphEdge) => `${e.caller.file}:${e.caller.function}:${e.callee}:${e.type}`;
  const seenEdges = new Set<string>();
  const dedupedEdges = edges.filter((e) => {
    const k = edgeKey(e);
    if (seenEdges.has(k)) return false;
    seenEdges.add(k);
    return true;
  });

  // Cap to avoid prompt bloat
  return {
    edges: dedupedEdges.slice(0, 500),
    stateAccesses: stateAccesses.slice(0, 500),
    functions: functions.slice(0, 200),
    guards: guards.slice(0, 200),
  };
}

/**
 * Extract all deterministic signals from the loaded file set.
 *
 * @param repoPath repository root (used to locate top-level files like README)
 * @param files loaded in-scope source files
 */
export async function extractDeterministic(
  repoPath: string,
  files: FileContent[],
): Promise<DeterministicContext> {
  // 1. Dependencies from Cargo.toml / package.json
  const deps: string[] = [];
  let overflowChecks: boolean | null = null;
  const readOptionalControlFile = async (path: string, maxBytes: number): Promise<string | null> => {
    const result = await readContainedTextFile(repoPath, path, { maxBytes });
    return result.ok ? result.content : null;
  };

  const cargoContent = await readOptionalControlFile('Cargo.toml', 1024 * 1024);
  if (cargoContent !== null) {
    deps.push(...extractCargoDeps(cargoContent));
    overflowChecks = extractOverflowChecks(cargoContent);
  }
  const pkgContent = await readOptionalControlFile('package.json', 2 * 1024 * 1024);
  if (pkgContent !== null) {
    deps.push(...extractNpmDeps(pkgContent));
  }

  // Foundry: extract dependency names from remappings.txt and lib/ subdirectories.
  // This covers Foundry repos that use `forge install` instead of npm for deps.
  const remappingsContent = await readOptionalControlFile('remappings.txt', 1024 * 1024);
  if (remappingsContent !== null) {
    try {
      // remappings.txt lines look like: @openzeppelin/=lib/openzeppelin-contracts/
      for (const line of remappingsContent.split('\n')) {
        const m = line.match(/^@?([^/=]+)/);
        if (m && m[1].length > 2) deps.push(m[1]);
      }
    } catch { /* ignore */ }
  }
  // Also scan lib/ directory names as dependency signals
  const libDir = join(repoPath, 'lib');
  let safeLibDirectory = false;
  try {
    safeLibDirectory = existsSync(libDir) &&
      lstatSync(libDir).isDirectory() &&
      !lstatSync(libDir).isSymbolicLink();
  } catch {
    safeLibDirectory = false;
  }
  if (safeLibDirectory) {
    try {
      for (const entry of readdirSync(libDir, { withFileTypes: true })) {
        if (entry.isDirectory()) deps.push(entry.name);
      }
    } catch { /* ignore */ }
  }

  // Also scan nested Cargo.tomls for monorepo workspaces
  for (const f of files) {
    if (f.path.endsWith('Cargo.toml')) {
      deps.push(...extractCargoDeps(f.content));
      if (overflowChecks === null) {
        overflowChecks = extractOverflowChecks(f.content);
      }
    }
  }

  // 2. Top-level directory names from the file set
  const dirSet = new Set<string>();
  for (const f of files) {
    const parts = f.path.split('/').filter(Boolean);
    for (let i = 0; i < Math.min(parts.length - 1, 3); i++) {
      dirSet.add(parts[i].toLowerCase());
    }
  }

  // 3. Symbol extraction
  const allStructs = new Set<string>();
  const allFunctions = new Set<string>();
  for (const f of files) {
    if (/\babis?\//i.test(f.path) && f.path.endsWith('.json')) {
      for (const s of extractAbiStructs(f.content)) allStructs.add(s);
      for (const fn of extractAbiFunctions(f.content)) allFunctions.add(fn);
      continue;
    }
    if (!/\.(rs|sol|vy|ts|js)$/.test(f.path)) continue;
    for (const s of extractStructs(f.content)) allStructs.add(s);
    for (const fn of extractFunctions(f.content)) allFunctions.add(fn);
  }

  // 4. Protocol hints from deps + dirs + symbols
  const hints = inferProtocolHints(
    deps,
    [...dirSet],
    [...allStructs, ...allFunctions],
  );

  // 5. Test keywords
  const testKeywords = extractTestKeywords(files);

  // 6. README snippet
  let readmeSnippet = '';
  const readmeCandidates = ['README.md', 'README.MD', 'Readme.md', 'readme.md'];
  for (const name of readmeCandidates) {
    const content = await readOptionalControlFile(name, 64 * 1024);
    if (content !== null) {
      readmeSnippet = content.slice(0, 4000);
      break;
    }
  }

  // 7. Call-graph and state-access map
  const callGraph = extractCallGraph(files);

  // 8. Semantic detection — identify DeFi economic mechanisms in the code
  const detectedSemanticResults = detectSemantics(files, readmeSnippet);

  return {
    protocolHints: hints,
    dependencies: [...new Set(deps)],
    topLevelDirs: [...dirSet],
    structs: [...allStructs].slice(0, 200),
    functions: [...allFunctions].slice(0, 200),
    testKeywords,
    buildFlags: { overflowChecks },
    readmeSnippet,
    callGraph,
    detectedSemantics: detectedSemanticResults.map(r => ({
      semanticId: r.semantic.id,
      confidence: r.confidence,
      matchedSignals: r.matchedSignals,
    })),
  };
}
