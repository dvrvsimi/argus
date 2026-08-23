import { rename, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';

import { executeResearchDoer } from '../src/research/watchman-doer.js';

const [planPath, executionRoot, nonce] = process.argv.slice(2);
if (!planPath || !executionRoot || !nonce) process.exit(2);
const canonicalExecutionRoot = resolve(executionRoot);
const outcome = await executeResearchDoer(resolve(planPath), canonicalExecutionRoot, nonce);
const exitPath = join(canonicalExecutionRoot, 'control/doer-exit.json');
const temporary = `${exitPath}.tmp`;
await writeFile(temporary, `${JSON.stringify({ schemaVersion: 1, pid: process.pid, ...outcome })}\n`, { mode: 0o600 });
await rename(temporary, exitPath);
process.exit(outcome.exitCode);
