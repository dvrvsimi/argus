/** Syntax-aware source import discovery shared by acquisition and context expansion. */

export interface SourceImportReference {
  specifier: string;
  /** One-indexed source line containing the import directive. */
  line: number;
}

/** Replace Solidity comments with whitespace while preserving strings and
 * newlines. Import-like text in comments must never authorize derived
 * evidence, while quoted import specifiers must remain parseable. */
function stripSolidityComments(content: string): { code: string; codePositions: Uint8Array } {
  let output = '';
  const codePositions = new Uint8Array(content.length);
  let state: 'code' | 'line-comment' | 'block-comment' | 'single-string' | 'double-string' = 'code';
  let escaped = false;

  for (let index = 0; index < content.length; index++) {
    const char = content[index];
    const next = content[index + 1];

    if (state === 'line-comment') {
      if (char === '\n') {
        output += '\n';
        state = 'code';
      } else {
        output += ' ';
      }
      continue;
    }
    if (state === 'block-comment') {
      if (char === '*' && next === '/') {
        output += '  ';
        index++;
        state = 'code';
      } else {
        output += char === '\n' ? '\n' : ' ';
      }
      continue;
    }
    if (state === 'single-string' || state === 'double-string') {
      output += char;
      if (escaped) {
        escaped = false;
      } else if (char === '\\') {
        escaped = true;
      } else if (
        (state === 'single-string' && char === "'") ||
        (state === 'double-string' && char === '"')
      ) {
        state = 'code';
      }
      continue;
    }

    codePositions[index] = 1;
    if (char === '/' && next === '/') {
      output += '  ';
      index++;
      state = 'line-comment';
    } else if (char === '/' && next === '*') {
      output += '  ';
      index++;
      state = 'block-comment';
    } else {
      output += char;
      if (char === "'") state = 'single-string';
      else if (char === '"') state = 'double-string';
    }
  }
  return { code: output, codePositions };
}

/** Extract real Solidity import directives, excluding comments. Supports all
 * Solidity forms: bare imports, string aliases, namespace aliases, and named
 * imports (including multiline named-import lists). */
export function extractSolidityImportReferences(content: string): SourceImportReference[] {
  const { code, codePositions } = stripSolidityComments(content);
  const imports: SourceImportReference[] = [];
  const directive = /\bimport\s+(?:(?:\*\s+as\s+[A-Za-z_$][\w$]*|\{[\s\S]*?\})\s+from\s+)?(["'])(.*?)\1(?:\s+as\s+[A-Za-z_$][\w$]*)?\s*;/g;
  let match: RegExpExecArray | null;
  let previousIndex = 0;
  let line = 1;
  while ((match = directive.exec(code)) !== null) {
    for (let index = previousIndex; index < match.index; index++) {
      if (code[index] === '\n') line++;
    }
    previousIndex = match.index;
    if (codePositions[match.index] !== 1) continue;
    imports.push({
      specifier: match[2],
      line,
    });
  }
  return imports;
}

export function extractSolidityImportSpecifiers(content: string): string[] {
  return extractSolidityImportReferences(content).map((reference) => reference.specifier);
}
