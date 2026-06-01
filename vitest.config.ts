import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: [
      'test/unit/**/*.test.ts',
      'tests/unit/**/*.test.ts',
      'tests/integration/**/*.test.ts',
      'tests/regression/structural/**/*.test.ts',
    ],
    exclude: [
      'dist/**',
      'node_modules/**',
      'test/vulnerable-repos/**',
      'test/results/**',
      'test/output/**',
    ],
    testTimeout: 60_000, // integration tests load real repos
  },
});
