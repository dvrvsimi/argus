/**
 * A1-inspired Solidity code sanitizer (Feature 5).
 *
 * Fixes common LLM code generation mistakes BEFORE compilation,
 * reducing wasted compiler feedback rounds.
 *
 * Based on A1 (2025) "code sanitizer" tool findings:
 *   - 42% of ReX failures were syntactic Solidity errors
 *   - Many are trivially fixable (missing semicolons, wrong pragma, bad imports)
 *   - Pre-fixing these before the compiler loop saves iterations
 *
 * This is purely regex/string-based — no AST parsing needed.
 */

export interface SanitizeResult {
  sanitized: string;
  fixes: string[];
}

/**
 * Sanitize one model-editable function-body fragment. This deliberately does
 * not add pragmas/imports, deduplicate functions, or otherwise inspect the
 * immutable harness. The caller reinserts the fragment into a pristine
 * wrapper after this limited pass.
 */
export function sanitizeSolidityEditableSection(source: string): SanitizeResult {
  const fixes: string[] = [];
  const lines = source.split('\n');
  const fixedLines: string[] = [];
  let semicolonFixes = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trimEnd();
    if (!trimmed || trimmed.trimStart().startsWith('//') || trimmed.trimStart().startsWith('*') ||
        trimmed.endsWith('{') || trimmed.endsWith('}') || trimmed.endsWith(',') || trimmed.endsWith('*/') ||
        /^\s*(if|else|for|while|do|try|catch)\b/.test(trimmed)) {
      fixedLines.push(line);
      continue;
    }
    if (/\)\s*$/.test(trimmed) && !trimmed.includes('{')) {
      const nextTrimmed = lines[i + 1]?.trim() ?? '';
      if (!nextTrimmed || (!nextTrimmed.startsWith('.') && !nextTrimmed.startsWith(')'))) {
        fixedLines.push(`${line};`);
        semicolonFixes++;
        continue;
      }
    }
    fixedLines.push(line);
  }

  if (semicolonFixes > 0) fixes.push(`Added ${semicolonFixes} missing semicolon(s)`);
  return { sanitized: fixedLines.join('\n').replace(/\n{4,}/g, '\n\n\n'), fixes };
}

/**
 * Apply all sanitization passes to a Solidity source string.
 * Returns the cleaned source and a human-readable list of fixes applied.
 */
export function sanitizeSoliditySource(source: string): SanitizeResult {
  const fixes: string[] = [];
  let s = source;

  // ─── Pass 1: SPDX License ─────────────────────────────────────────────
  // LLMs sometimes emit duplicate SPDX lines or forget them entirely
  const spdxMatches = s.match(/\/\/\s*SPDX-License-Identifier:.*$/gm);
  if (!spdxMatches) {
    s = '// SPDX-License-Identifier: MIT\n' + s;
    fixes.push('Added missing SPDX-License-Identifier');
  } else if (spdxMatches.length > 1) {
    // Keep first, remove duplicates
    let first = true;
    s = s.replace(/\/\/\s*SPDX-License-Identifier:.*$/gm, (match) => {
      if (first) { first = false; return match; }
      return '';
    });
    fixes.push(`Removed ${spdxMatches.length - 1} duplicate SPDX-License-Identifier(s)`);
  }

  // ─── Pass 2: Pragma Solidity ──────────────────────────────────────────
  // Normalize pragma to ^0.8.0 (Foundry default, broadest compat)
  // LLMs emit random versions: 0.8.17, 0.8.19, 0.8.24, etc.
  const pragmaMatch = s.match(/pragma\s+solidity\s+[^;]+;/);
  if (!pragmaMatch) {
    // Insert after SPDX line
    s = s.replace(/(\/\/\s*SPDX-License-Identifier:.*\n)/, '$1pragma solidity ^0.8.0;\n');
    fixes.push('Added missing pragma solidity');
  }

  // ─── Pass 3: Import Path Normalization ────────────────────────────────
  // Common LLM mistakes with Foundry import paths:
  //   - "forge-std/Test.sol" instead of "forge-std/Test.sol" (usually correct)
  //   - "@openzeppelin/..." — works if remapping exists, but often missing
  //   - Relative paths that don't exist in generated test context

  // Fix: forge-std imports — ensure they use the standard path
  s = s.replace(
    /import\s+["'](?:\.\.?\/)*(?:lib\/)?forge-std\/([\w]+)\.sol["']/g,
    'import "forge-std/$1.sol"'
  );

  // ─── Pass 4: Missing Semicolons ───────────────────────────────────────
  // LLMs occasionally drop semicolons after statements.
  // Only fix obvious cases: lines ending with ) or a value that should have ;
  // Don't touch function/contract/if/for/while lines.
  const lines = s.split('\n');
  const fixedLines: string[] = [];
  let semicolonFixes = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trimEnd();

    // Skip empty lines, comments, braces, control structures
    if (!trimmed || trimmed.startsWith('//') || trimmed.startsWith('*') ||
        trimmed.endsWith('{') || trimmed.endsWith('}') ||
        /^\s*(function|contract|interface|struct|enum|modifier|constructor|if|else|for|while|do|try|catch|import|pragma|\/\/)/.test(trimmed) ||
        trimmed.endsWith(',') || trimmed.endsWith('*/')) {
      fixedLines.push(line);
      continue;
    }

    // Lines ending with ) that look like function calls without ;
    if (/\)\s*$/.test(trimmed) && !trimmed.includes('{') &&
        !/^\s*(function|if|else\s+if|for|while|constructor|modifier|returns)/.test(trimmed)) {
      // Check if next non-empty line starts with something that suggests this is a multi-line expression
      const nextTrimmed = (i + 1 < lines.length) ? lines[i + 1].trim() : '';
      if (nextTrimmed && !nextTrimmed.startsWith('.') && !nextTrimmed.startsWith(')')) {
        fixedLines.push(line + ';');
        semicolonFixes++;
        continue;
      }
    }

    fixedLines.push(line);
  }

  if (semicolonFixes > 0) {
    s = fixedLines.join('\n');
    fixes.push(`Added ${semicolonFixes} missing semicolon(s)`);
  }

  // ─── Pass 5: Duplicate Function Definitions ───────────────────────────
  // LLMs sometimes define the same function twice (especially receive/fallback)
  const functionDefs = new Map<string, number>();
  const finalLines = s.split('\n');
  const deduped: string[] = [];
  let inDuplicate = false;
  let braceDepth = 0;
  let duplicatesRemoved = 0;

  for (const line of finalLines) {
    if (inDuplicate) {
      // Track braces to skip the entire duplicate function body
      braceDepth += (line.match(/{/g) || []).length;
      braceDepth -= (line.match(/}/g) || []).length;
      if (braceDepth <= 0) {
        inDuplicate = false;
        braceDepth = 0;
      }
      continue;
    }

    // Match function declarations (including receive/fallback)
    const funcMatch = line.match(/^\s*(function\s+(\w+)|receive\s*\(|fallback\s*\()/);
    if (funcMatch) {
      const funcName = funcMatch[2] || funcMatch[1].trim().split('(')[0];
      const count = (functionDefs.get(funcName) || 0) + 1;
      functionDefs.set(funcName, count);

      if (count > 1) {
        // This is a duplicate — skip it and its body
        inDuplicate = true;
        braceDepth = (line.match(/{/g) || []).length - (line.match(/}/g) || []).length;
        if (braceDepth <= 0) inDuplicate = false;
        duplicatesRemoved++;
        continue;
      }
    }

    deduped.push(line);
  }

  if (duplicatesRemoved > 0) {
    s = deduped.join('\n');
    fixes.push(`Removed ${duplicatesRemoved} duplicate function definition(s)`);
  }

  // ─── Pass 6: Cheatcode Signature Fixes ────────────────────────────────
  // Common LLM mistakes with Foundry cheatcodes:
  //   - vm.prank() used when vm.startPrank()/vm.stopPrank() intended
  //   - vm.warp vs vm.roll confusion (timestamp vs block number)
  //
  // NOTE: do NOT rewrite vm.deal( → deal(. `vm.deal(address,uint256)` IS a real
  // Foundry cheatcode (sets ETH balance); the 3-arg `deal(token,to,amount)` is the
  // StdCheats ERC20 helper and the 2-arg `deal` just forwards to vm.deal. A blanket
  // rewrite corrupts valid ETH-funding PoCs (arity error → compile failure → can
  // demote a real finding). [CORR-3]

  // ─── Pass 7: Clean up blank lines ────────────────────────────────────
  // LLMs sometimes produce excessive blank lines
  s = s.replace(/\n{4,}/g, '\n\n\n');

  return { sanitized: s, fixes };
}
