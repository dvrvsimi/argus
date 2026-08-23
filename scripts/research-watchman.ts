import { resolve } from 'node:path';

import { runResearchWatchman } from '../src/research/watchman.js';

const planPath = process.argv[2];
if (!planPath) {
  process.stdout.write(`${JSON.stringify({ schemaVersion: 1, status: 'rejected', diagnostic: 'plan-invalid' })}\n`);
  process.exit(2);
}

try {
  const summary = await runResearchWatchman(resolve(planPath));
  process.stdout.write(`${JSON.stringify(summary)}\n`);
  if (summary.status !== 'ok') process.exitCode = 1;
} catch {
  process.stdout.write(`${JSON.stringify({ schemaVersion: 1, status: 'rejected', diagnostic: 'plan-invalid' })}\n`);
  process.exitCode = 2;
}
