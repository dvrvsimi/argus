import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['test/unit/**/*.test.ts', 'tests/unit/**/*.test.ts'],
    exclude: [
      'dist/**',
      'node_modules/**',
      'test/vulnerable-repos/**',
      'test/results/**',
      'test/output/**',
    ],
  },
});
