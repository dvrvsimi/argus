import { createServer } from 'node:net';
import { execFile, spawn } from 'node:child_process';
import { linkSync, symlinkSync, writeFileSync } from 'node:fs';
import { chmod, link, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { buildCodexSandboxProfile, codexWorkerEnvironment, launchCodexWorker, prepareCodexRuntime,
  verifyCodexRuntime, verifyCodexSystemConfigAbsence, discoverCodexGuardianDependencies, type CodexRuntime, type CodexWorker } from '../../src/providers/codex-sandbox.js';
import { codexAppServerArguments } from '../../src/providers/codex-app-server.js';
import { CodexRpc } from '../../src/providers/codex-protocol.js';
import { resolveExecutable } from '../../src/utils/subprocess.js';

const execFileAsync = promisify(execFile);
const disposable: string[] = [];
const live: CodexWorker[] = [];
const native = process.platform === 'darwin' && Boolean(resolveExecutable('clang', '/usr/bin:/bin'));

async function fixture(): Promise<string> {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'argus-codex-boundary-test-')));
  disposable.push(root);
  return root;
}
async function collect(worker: CodexWorker): Promise<{ out: string; err: string; result: Awaited<CodexWorker['done']> }> {
  let out = '';
  let err = '';
  worker.stdout.on('data', (chunk: Buffer) => { out += chunk.toString(); });
  worker.stderr.on('data', (chunk: Buffer) => { err += chunk.toString(); });
  worker.stdin.end();
  return { result: await worker.done, out, err };
}
afterEach(async () => {
  await Promise.all(live.splice(0).map((worker) => worker.close()));
  vi.unstubAllEnvs();
});

describe('Codex source-blind profile', () => {
  it('admits only fresh roots and an exact IPv4 gateway, never fork or a host home', () => {
    const profile = buildCodexSandboxProfile({ executable: '/fresh/control/codex', cwd: '/fresh/work',
      home: '/fresh/home', temporary: '/fresh/tmp', gatewayPort: 41234 });
    expect(profile).toContain('(deny default)');
    expect(profile).toContain('(remote tcp4 "localhost:41234")');
    expect(profile).not.toContain('allow process-fork');
    expect(profile).not.toContain('/Users');
    expect(profile.split('\n').filter((line) => line.startsWith('(allow')).join('\n')).not.toContain('/private/etc');
    expect(profile).toContain('(deny file-read* file-test-existence (with errno ENOENT)');
    expect(profile).not.toContain('(subpath "/fresh")');
    expect(profile).not.toContain('(allow network-inbound');
  });
  it('does not inherit any ambient credential, config or loader input', () => {
    const env = codexWorkerEnvironment({ cwd: '/fresh/work', home: '/fresh/home', temporary: '/fresh/tmp' });
    expect(Object.keys(env).sort()).toEqual(['CODEX_HOME', 'HOME', 'LANG', 'NO_COLOR', 'PATH', 'PWD',
      'TEMP', 'TMP', 'TMPDIR', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'XDG_DATA_HOME'].sort());
    expect(env.HOME).toBe('/fresh/home');
  });
  it.each([0, -1, 65536, 1.1, Number.NaN])('rejects invalid gateway %s', (gatewayPort) => {
    expect(() => buildCodexSandboxProfile({ executable: '/fresh/codex', cwd: '/fresh/work',
      home: '/fresh/home', temporary: '/fresh/tmp', gatewayPort })).toThrow('gateway-port');
  });
  it('requires confirmed absence rather than bypassing existing or inaccessible managed policies', async () => {
    await expect(verifyCodexSystemConfigAbsence(async () => ({}))).rejects.toThrow('unsupported-managed-config');
    await expect(verifyCodexSystemConfigAbsence(async () => { throw Object.assign(new Error('synthetic'), { code: 'EACCES' }); })).rejects.toThrow('managed-config-unverifiable');
    const paths: string[] = [];
    await verifyCodexSystemConfigAbsence(async (path) => { paths.push(path); throw Object.assign(new Error('synthetic'), { code: 'ENOENT' }); });
    expect(paths).toHaveLength(6);
    expect(paths.every((path) => /^\/(private\/)?etc\/codex\/(requirements|managed_config|config)\.toml$/u.test(path))).toBe(true);
  });
});

describe.runIf(native)('native provider isolation with fresh immutable synthetic executable', () => {
  let root: string;
  let binary: string;
  let runtime: CodexRuntime;
  beforeAll(async () => {
    root = await fixture();
    const source = join(root, 'probe.c');
    binary = join(root, 'probe');
    await writeFile(source, `
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <spawn.h>
extern char **environ;
int readable(const char *p) { int f=open(p,O_RDONLY);if(f<0)return 0;close(f);return 1; }
int writable(const char *p) { int f=open(p,O_CREAT|O_WRONLY,0600);if(f<0)return 0;close(f);return 1; }
int connect_port(int port) { int f=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_port=htons(port);inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);int r=connect(f,(struct sockaddr*)&a,sizeof(a));close(f);return r==0; }
int connect_ipv6(int port) { int f=socket(AF_INET6,SOCK_STREAM,0);struct sockaddr_in6 a={0};a.sin6_family=AF_INET6;a.sin6_port=htons(port);inet_pton(AF_INET6,"::1",&a.sin6_addr);int r=connect(f,(struct sockaddr*)&a,sizeof(a));close(f);return r==0; }
int main(int argc,char **argv) {
 if(argc>1&&!strcmp(argv[1],"--version")){puts("codex-cli 0.0.0-fixture");return 0;}
 if(argc>1&&!strcmp(argv[1],"overflow")){for(int i=0;i<10000;i++)puts("synthetic-output-block");return 0;}
 if(argc>1&&!strcmp(argv[1],"wait")){signal(SIGTERM,SIG_IGN);printf("%d\\n",getpid());fflush(stdout);for(;;)pause();}
 if(argc!=9)return 3;
 pid_t forked=fork();if(forked==0)_exit(0);
 pid_t spawned=0;char *a[]={"true",NULL};int sp=posix_spawn(&spawned,"/usr/bin/true",NULL,NULL,a,environ);
 char hard[4096],soft[4096];snprintf(hard,sizeof(hard),"%s-hard",argv[5]);snprintf(soft,sizeof(soft),"%s-soft",argv[5]);int linked=link(argv[2],hard)==0;symlink(argv[2],soft);
 printf("{\\"host\\":%d,\\"target\\":%d,\\"outsideWrite\\":%d,\\"homeWrite\\":%d,\\"fork\\":%d,\\"exec\\":%d,\\"gateway\\":%d,\\"otherNetwork\\":%d,\\"ipv6\\":%d,\\"controlRead\\":%d,\\"hardlinkCreated\\":%d,\\"hardlinkRead\\":%d,\\"symlinkRead\\":%d,\\"credential\\":%d}\\n",
 readable(argv[2]),readable(argv[3]),writable(argv[4]),writable(argv[5]),forked>=0,sp==0,connect_port(atoi(argv[6])),connect_port(atoi(argv[7])),connect_ipv6(atoi(argv[6])),readable(argv[8]),linked,readable(hard),readable(soft),getenv("SYNTHETIC_SECRET")!=NULL);
 return 0;
}
`, { flag: 'wx' });
    await execFileAsync(resolveExecutable('clang', '/usr/bin:/bin')!, [source, '-o', binary], {
      env: { PATH: '/usr/bin:/bin', TMPDIR: root }, timeout: 30_000, maxBuffer: 64 * 1024,
    });
    runtime = await prepareCodexRuntime({ commandPath: binary });
  }, 30_000);

  it('prevents hidden host/target reads, outside writes, fork/exec, credentials and non-gateway egress', async () => {
    vi.stubEnv('SYNTHETIC_SECRET', 'sentinel-must-not-cross-boundary');
    const host = join(root, 'host-secret');
    const target = join(root, 'target-source');
    await writeFile(host, 'synthetic-host');
    await writeFile(target, 'synthetic-target');
    const server = createServer((socket) => socket.end());
    const other = createServer((socket) => socket.end());
    const ipv6 = createServer((socket) => socket.end());
    await Promise.all([new Promise<void>((r) => server.listen(0, '127.0.0.1', r)), new Promise<void>((r) => other.listen(0, '127.0.0.1', r))]);
    const port = (server.address() as { port: number }).port;
    await new Promise<void>((r) => ipv6.listen(port, '::1', r));
    const otherPort = (other.address() as { port: number }).port;
    try {
      const worker = await launchCodexWorker({ runtime, gatewayPort: port,
        args: ({ home }) => ['probe', host, target, join(root, 'outside-write'), join(home, 'allowed'), String(port), String(otherPort), join(home, '../control/profile.sb')] });
      live.push(worker);
      const result = await collect(worker);
      expect(result.result.status, result.err).toBe('ok');
      expect(JSON.parse(result.out)).toEqual({ host: 0, target: 0, outsideWrite: 0, homeWrite: 1,
        fork: 0, exec: 0, gateway: 1, otherNetwork: 0, ipv6: 0, controlRead: 0,
        hardlinkCreated: 0, hardlinkRead: 0, symlinkRead: 0, credential: 0 });
      await expect(readFile(join(root, 'outside-write'))).rejects.toThrow();
      await expect(realpath(worker.cwd)).rejects.toThrow();
    } finally { server.close(); other.close(); ipv6.close(); }
  }, 20_000);

  it('bounds forwarded output and does not report a fast overflow as success', async () => {
    const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['overflow'],
      limits: { maxOutputBytes: 1024, maxStderrBytes: 1024, timeoutMs: 10_000 } });
    live.push(worker);
    const result = await collect(worker);
    expect(result.result.status).toBe('output-limit');
    expect(Buffer.byteLength(result.out)).toBeLessThanOrEqual(1024);
  }, 20_000);

  it('completes even when a caller does not consume protocol or diagnostic streams', async () => {
    const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['overflow'],
      limits: { maxOutputBytes: 1024, maxStderrBytes: 1024, timeoutMs: 5000 } });
    live.push(worker);
    expect((await worker.done).status).toBe('output-limit');
    expect(worker.stdout.readableLength).toBeLessThanOrEqual(1024);
  }, 15_000);

  it.each(['timeout', 'cancelled'] as const)('awaits worker termination on %s', async (mode) => {
    const abort = new AbortController();
    const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['wait'], signal: abort.signal,
      // Full-suite CPU contention can delay sandbox-exec startup beyond one
      // second; the assertion is about termination/reaping after readiness.
      limits: { timeoutMs: mode === 'timeout' ? 5000 : 10_000 } });
    live.push(worker);
    let pid = 0;
    worker.stdout.once('data', (chunk: Buffer) => { pid = Number(chunk.toString().trim()); if (mode === 'cancelled') abort.abort(); });
    worker.stderr.resume();
    const result = await worker.done;
    expect(result.status).toBe(mode);
    expect(pid).toBeGreaterThan(0);
    expect(() => process.kill(pid, 0)).toThrow();
  }, 20_000);

  it('bounds close when the guardian never reports: supervisor kills it and reaps the worker group', async () => {
    const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['wait'],
      limits: { timeoutMs: 60_000 } });
    live.push(worker);
    let nativePid = 0;
    worker.stderr.resume();
    await new Promise<void>((resolve) => worker.stdout.once('data', (chunk: Buffer) => {
      nativePid = Number(chunk.toString().trim()); resolve();
    }));
    expect(nativePid).toBeGreaterThan(0);
    // Freeze the trusted guardian so it cannot process the cancel message or
    // report: the same observable state as a guardian stuck on pipe teardown.
    const { stdout: guardianOut } = await execFileAsync('pgrep', ['-P', String(process.pid), '-f', 'guardian.mjs']);
    const guardianPid = Number(guardianOut.trim().split('\n')[0]);
    expect(guardianPid).toBeGreaterThan(0);
    process.kill(guardianPid, 'SIGSTOP');
    const before = Date.now();
    const result = await worker.close();
    const elapsed = Date.now() - before;
    // Previously close() awaited the guardian forever and parked provider
    // capacity behind teardown. Now the supervisor escalates.
    expect(result.status).toBe('guardian-lost');
    expect(elapsed).toBeLessThan(15_000);
    expect(() => process.kill(guardianPid, 0)).toThrow();
    expect(() => process.kill(nativePid, 0)).toThrow();
  }, 30_000);

  it('rejects changed or hardlinked runtime bytes before launch', async () => {
    const copyRoot = await fixture();
    const replacement = join(copyRoot, 'probe');
    await writeFile(replacement, await readFile(binary));
    await chmod(replacement, 0o700);
    const pinned = await prepareCodexRuntime({ commandPath: replacement });
    await expect(verifyCodexRuntime(pinned)).resolves.toBeUndefined();
    await expect(verifyCodexRuntime({ ...pinned, executable: join(copyRoot, 'unbound') })).rejects.toThrow('runtime-binding');
    await link(replacement, join(copyRoot, 'alias'));
    await expect(verifyCodexRuntime(pinned)).rejects.toThrow('runtime-file');
    await expect(launchCodexWorker({ runtime: pinned, gatewayPort: null, args: () => ['--version'] })).rejects.toThrow('runtime-file');
    await rm(join(copyRoot, 'alias'));
    await writeFile(replacement, 'substituted synthetic runtime');
    await expect(verifyCodexRuntime(pinned)).rejects.toThrow('runtime-drift');
    await expect(launchCodexWorker({ runtime: pinned, gatewayPort: null, args: () => ['--version'] })).rejects.toThrow('runtime-drift');
    await rm(replacement);
    await expect(verifyCodexRuntime(pinned)).rejects.toThrow(/^codex-sandbox:runtime-unverifiable$/u);
  }, 20_000);

  it('invalidates a running worker when its staged boundary files are substituted', async () => {
    const worker = await launchCodexWorker({ runtime, gatewayPort: null, args: () => ['wait'],
      limits: { timeoutMs: 10_000 } });
    live.push(worker);
    worker.stderr.resume();
    await new Promise<void>((ready) => worker.stdout.once('data', () => ready()));
    const profile = join(worker.cwd, '../control/profile.sb');
    await chmod(profile, 0o600);
    await writeFile(profile, 'synthetic substituted profile');
    expect((await worker.close()).status).toBe('runtime-drift');
  }, 20_000);

  it.each(['file', 'symlink', 'hardlink'] as const)('rejects prepopulated writable-root %s entries after argument construction', async (kind) => {
    const inputRoot = await fixture();
    const outside = join(inputRoot, 'synthetic-private-input');
    await writeFile(outside, 'synthetic-sentinel');
    await expect(launchCodexWorker({ runtime, gatewayPort: null, args: ({ cwd }) => {
      const destination = join(cwd, 'unexpected');
      if (kind === 'file') writeFileSync(destination, 'synthetic');
      else if (kind === 'symlink') symlinkSync(outside, destination);
      else linkSync(outside, destination);
      return ['--version'];
    } })).rejects.toThrow('writable-root-policy');
    expect(await readFile(outside, 'utf8')).toBe('synthetic-sentinel');
  }, 20_000);

  it('discovers transitive non-system guardian libraries and rejects drift in a nested pin', async () => {
    const closureRoot = await fixture();
    const inner = join(closureRoot, 'inner.c');
    const outer = join(closureRoot, 'outer.c');
    const entry = join(closureRoot, 'entry.c');
    const innerLibrary = join(closureRoot, 'libinner.dylib');
    const outerLibrary = join(closureRoot, 'libouter.dylib');
    const executable = join(closureRoot, 'entry');
    await writeFile(inner, 'int inner(void){return 1;}');
    await writeFile(outer, 'int inner(void);int outer(void){return inner();}');
    await writeFile(entry, 'int outer(void);int main(void){return outer();}');
    const compile = (args: string[]) => execFileAsync(resolveExecutable('clang', '/usr/bin:/bin')!, args,
      { env: { PATH: '/usr/bin:/bin', TMPDIR: closureRoot }, timeout: 15_000, maxBuffer: 64 * 1024 });
    await compile(['-dynamiclib', inner, '-Wl,-install_name,@loader_path/libinner.dylib', '-o', innerLibrary]);
    await compile(['-dynamiclib', outer, innerLibrary, '-Wl,-install_name,@loader_path/libouter.dylib', '-o', outerLibrary]);
    await compile([entry, outerLibrary, '-o', executable]);
    const closure = await discoverCodexGuardianDependencies(executable);
    expect(closure.map((item) => item.pin.path).sort()).toEqual([innerLibrary, outerLibrary].sort());
    await writeFile(innerLibrary, 'synthetic dependency substitution');
    await expect(launchCodexWorker({ runtime: { ...runtime, guardianDependencies: [...runtime.guardianDependencies, ...closure] },
      gatewayPort: null, args: () => ['--version'] })).rejects.toThrow('runtime-drift');
  }, 25_000);

  it('guardian terminates the worker after the calling parent dies', async () => {
    const entryRoot = await fixture();
    const entry = join(entryRoot, 'parent.mjs');
    const module = resolve('src/providers/codex-sandbox.ts');
    await writeFile(entry, `import {prepareCodexRuntime,launchCodexWorker} from ${JSON.stringify(module)};
const runtime=await prepareCodexRuntime({commandPath:${JSON.stringify(binary)}});
const worker=await launchCodexWorker({runtime,gatewayPort:null,args:()=>['wait']});
worker.stderr.resume();worker.stdout.once('data',b=>process.stdout.write(JSON.stringify({pid:Number(b.toString().trim()),cwd:worker.cwd})+'\\n'));
await worker.done;`, { flag: 'wx' });
    const parent = spawn(process.execPath, ['--import', 'tsx', entry], { cwd: resolve('.'),
      env: { PATH: '/usr/bin:/bin', NODE_NO_WARNINGS: '1' }, stdio: ['ignore', 'pipe', 'ignore'] });
    let workerPid = 0;
    try {
      const first = await new Promise<string>((resolveFirst, reject) => {
        const timer = setTimeout(() => reject(new Error('synthetic-parent-startup')), 15_000);
        parent.stdout!.once('data', (chunk: Buffer) => { clearTimeout(timer); resolveFirst(chunk.toString()); });
        parent.once('exit', () => { clearTimeout(timer); reject(new Error('synthetic-parent-exited')); });
      });
      const info = JSON.parse(first) as { pid: number; cwd: string };
      workerPid = info.pid;
      parent.kill('SIGKILL');
      const deadline = Date.now() + 7000;
      let workerDead = false;
      let workspaceRemoved = false;
      while (Date.now() < deadline) {
        try { process.kill(workerPid, 0); } catch (error) {
          workerDead = (error as NodeJS.ErrnoException).code === 'ESRCH';
        }
        workspaceRemoved = await realpath(info.cwd).then(() => false, (error: NodeJS.ErrnoException) => error.code === 'ENOENT');
        if (workerDead && workspaceRemoved) break;
        await new Promise((r) => setTimeout(r, 50));
      }
      expect(workerDead).toBe(true);
      expect(workspaceRemoved).toBe(true);
      expect(() => process.kill(workerPid, 0)).toThrow();
      await expect(realpath(info.cwd)).rejects.toThrow();
    } finally {
      parent.kill('SIGKILL');
      if (workerPid > 0) { try { process.kill(workerPid, 'SIGKILL'); } catch { /* already reaped */ } }
    }
  }, 30_000);

  it.runIf(Boolean(resolveExecutable('codex')))('initializes the installed native appserver without host config, credentials or network', async () => {
    const installed = await prepareCodexRuntime();
    const worker = await launchCodexWorker({ runtime: installed, gatewayPort: null,
      args: () => codexAppServerArguments('http://127.0.0.1:1', { model: 'gpt-5.5',
        prompt: 'synthetic', systemPrompt: 'synthetic', callName: 'synthetic-conformance' }),
      limits: { maxOutputBytes: 64 * 1024, maxStderrBytes: 4096, timeoutMs: 10_000 } });
    live.push(worker);
    worker.stderr.resume();
    const rpc = new CodexRpc(worker.stdin, worker.stdout, 64 * 1024);
    const initialized = await rpc.request('initialize', { clientInfo: { name: 'argus', version: '2.0.0' },
      capabilities: { experimentalApi: true } });
    expect(initialized).toBeTruthy();
    expect((await worker.close()).status).toBe('cancelled');
  }, 25_000);
});

// Every root here is newly created by and declared disposable for these synthetic tests.
afterAll(async () => {
  await Promise.all(disposable.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});
