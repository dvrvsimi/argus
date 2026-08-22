import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';

import { reduceTraceForDiagnostics } from '../src/trace/reducer.js';

const input = process.argv[2];
if (!input) {
  throw new Error('usage: node --import tsx scripts/reduce-trace.ts <trace.json>');
}

const parsed = JSON.parse(await readFile(resolve(input), 'utf8')) as unknown;
process.stdout.write(`${JSON.stringify(reduceTraceForDiagnostics(parsed), null, 2)}\n`);
