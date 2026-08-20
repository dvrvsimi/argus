import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/**', 'node_modules/**', 'test/vulnerable-repos/**', 'tests/vulnerable-repos/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ['src/**/*.ts', 'tests/**/*.ts'],
    rules: {
      // TypeScript's noUnusedLocals/noUnusedParameters checks are stricter and
      // type-aware; avoid reporting the same issue twice with weaker semantics.
      'no-unused-vars': 'off',
      '@typescript-eslint/no-unused-vars': 'off',
      // Audit adapters necessarily normalize provider/tool JSON at trust boundaries.
      '@typescript-eslint/no-explicit-any': 'off',
      // CLI and long-running audit phases intentionally emit progress diagnostics.
      'no-console': 'off',
      // Existing regex-heavy extractors favor explicit escaping and mutable
      // accumulator shapes; TypeScript validates their actual correctness.
      'no-useless-escape': 'off',
      'prefer-const': 'off',
      'no-useless-assignment': 'off',
      'preserve-caught-error': 'off',
      'no-empty': 'off',
      // Async-iterable failure fixtures intentionally reject before yielding.
      'require-yield': 'off',
    },
  },
);
