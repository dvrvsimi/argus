import { basename, resolve } from 'node:path';

import {
  profileValidationPlan,
  sandboxBuildPlanFromBinding,
  writeWatchmanPlan,
} from '../src/research/watchman-plan.js';

const [kind, outputPath, ...args] = process.argv.slice(2);
if (!kind || !outputPath) throw new Error('usage: create-watchman-plan.ts <sandbox-build|profile-validation> <output> ...');
const taskId = `${kind}-${Date.now()}`;
let plan;
if (kind === 'sandbox-build') {
  const [bindingSummaryPath, forbiddenRoot] = args;
  if (!bindingSummaryPath || !forbiddenRoot) throw new Error('sandbox-build requires binding summary and forbidden root');
  plan = await sandboxBuildPlanFromBinding({
    bindingSummaryPath: resolve(bindingSummaryPath),
    forbiddenRoots: [resolve(forbiddenRoot)],
    taskId,
  });
} else if (kind === 'profile-validation') {
  const [outputParent, ...profilePaths] = args;
  if (!outputParent || profilePaths.length === 0) throw new Error('profile-validation requires output parent and profile paths');
  plan = profileValidationPlan({ profilePaths, outputParent, taskId });
} else {
  throw new Error('unknown watchman plan kind');
}
const written = await writeWatchmanPlan(resolve(outputPath), plan);
process.stdout.write(`${JSON.stringify({ taskId, file: basename(written.path), sha256: written.sha256 })}\n`);
