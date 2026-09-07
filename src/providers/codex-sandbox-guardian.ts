/** Fixed trusted launcher, materialized privately; never accepts an action registry or target path. */
export const CODEX_GUARDIAN_SOURCE = String.raw`
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, realpath, rm } from 'node:fs/promises';

let child;
let plan;
let cause;
let escalation;
let timer;
let started = false;
let finished = false;
let stdoutBytes = 0;
let stderrBytes = 0;
const pendingWrites = new Set();

function kill(signal) {
  if (!child?.pid) return;
  try { process.kill(-child.pid, signal); } catch { try { child.kill(signal); } catch {} }
}
function terminate(reason) {
  if (finished) return;
  cause ??= reason;
  for (const release of pendingWrites) release();
  pendingWrites.clear();
  if (!child) return;
  if (!escalation) {
    kill('SIGTERM');
    escalation = new Promise(resolve => setTimeout(() => { kill('SIGKILL'); resolve(); }, 1500));
  }
}
process.on('disconnect', () => {
  if (!started) process.exit(2);
  terminate('cancelled');
});
process.on('SIGTERM', () => terminate('cancelled'));
process.on('SIGINT', () => terminate('cancelled'));
process.stdin.on('error', () => terminate('spawn-error'));
process.stdout.on('error', () => terminate('cancelled'));
process.stderr.on('error', () => terminate('cancelled'));

async function finish(code, signal) {
  if (finished) return;
  finished = true;
  clearTimeout(timer);
  await escalation;
  try {
    for (const pin of plan.stagedPins) {
      const info = await lstat(pin.path);
      if (!info.isFile() || info.nlink !== 1 || info.size !== pin.bytes || info.dev !== pin.dev || info.ino !== pin.ino || await realpath(pin.path) !== pin.path) throw Error();
      const hash = createHash('sha256');
      let observed = 0;
      for await (const bytes of createReadStream(pin.path)) {
        observed += bytes.length;
        if (observed > pin.bytes) throw Error();
        hash.update(bytes);
      }
      if (hash.digest('hex') !== pin.sha256) throw Error();
    }
  } catch { cause = 'runtime-drift'; }
  const result = { kind: 'done', status: cause ?? (code === 0 ? 'ok' : 'failed'), code, signal, stdoutBytes, stderrBytes };
  if (process.connected) await new Promise(resolve => process.send(result, () => resolve()));
  await rm(plan.root, { recursive: true, force: true }).catch(() => {});
  process.exit(cause || code !== 0 ? 1 : 0);
}
async function forward(source, destination, stream) {
  let retained = 0;
  const cap = stream === 'stdout' ? plan.limits.maxOutputBytes : plan.limits.maxStderrBytes;
  try {
    for await (const raw of source) {
      const bytes = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
      if (stream === 'stdout') stdoutBytes += bytes.length;
      else stderrBytes += bytes.length;
      const length = Math.min(bytes.length, Math.max(0, cap - retained));
      retained += length;
      if (length < bytes.length) terminate('output-limit');
      if (length > 0 && process.connected && !cause) {
        // Await completion, not only drain, so parent loss does not leave an unbounded queue.
        await new Promise(resolve => {
          const release = () => { pendingWrites.delete(release); resolve(); };
          pendingWrites.add(release);
          destination.write(bytes.subarray(0, length), release);
        });
      }
    }
  } catch { terminate('spawn-error'); }
}
process.on('message', message => {
  if (message?.kind === 'cancel') { terminate('cancelled'); return; }
  if (message?.kind !== 'start' || started) return;
  started = true;
  plan = message;
  child = spawn(plan.sandbox, ['-f', plan.profilePath, plan.executable, ...plan.args], {
    cwd: plan.cwd, env: plan.env, detached: true, stdio: ['pipe', 'pipe', 'pipe'],
  });
  child.once('spawn', () => { if (process.connected) process.send({ kind: 'ready', pid: child.pid }); });
  process.stdin.pipe(child.stdin);
  child.stdin.on('error', () => {});
  timer = setTimeout(() => terminate('timeout'), plan.limits.timeoutMs);
  const pipes = Promise.all([forward(child.stdout, process.stdout, 'stdout'), forward(child.stderr, process.stderr, 'stderr')]);
  child.once('error', () => { cause = 'spawn-error'; });
  child.once('close', (code, signal) => { void pipes.then(() => finish(code, signal)); });
  if (cause) terminate(cause);
});
`;
