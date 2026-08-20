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
