import { createHash } from 'node:crypto';
import { link, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { TargetInspectionBroker, MAX_INSPECTION_EVIDENCE_BYTES } from '../../src/inspection/target-inspection.js';

const disposable: string[] = [];
afterEach(async () => { for (const path of disposable.splice(0)) await rm(path, { recursive: true, force: true }); });
async function fixture() {
  const quarantineDir = await mkdtemp(join(tmpdir(), 'argus-evidence-sink-test-'));
  disposable.push(quarantineDir);
  return { quarantineDir, broker: new TargetInspectionBroker({ auditId: `synthetic-${disposable.length}`, roots: [], quarantineDir }) };
}
const request = { offset: 0, maxBytes: 65536, reason: 'synthetic protocol review' };

describe('broker-owned bounded provider evidence sinks', () => {
  it('persists only redacted content across arbitrary chunk boundaries and logs exact hydration', async () => {
    const { broker, quarantineDir } = await fixture();
    const sentinel = 'synthetic-literal-sensitive-value';
    const text = `hello 😀 ${sentinel}\nAuthorization: Bearer synthetic.authorization.value\n{"api_key":"synthetic_json_value"}\nCookie: synthetic_cookie_value\nend`;
    const sink = broker.createEvidenceSink({ label: 'call-protocol', media: 'stdout', maxBytes: 4096, secrets: [sentinel] });
    for (const byte of Buffer.from(text)) expect(sink.write(Buffer.from([byte]))).toBe(true);
    expect(await readdir(quarantineDir)).toEqual([]);
    const handle = await sink.close();
    expect(await sink.close()).toBe(handle);
    expect(sink.write('late')).toBe(false);
    expect(Object.isFrozen(handle)).toBe(true);
    const [file] = await readdir(quarantineDir);
    const saved = await readFile(join(quarantineDir, file), 'utf8');
    for (const secret of [sentinel, 'synthetic.authorization.value', 'synthetic_json_value', 'synthetic_cookie_value']) expect(saved).not.toContain(secret);
    expect(saved).toContain('hello 😀');
    expect(handle).toMatchObject({ representation: 'redacted-utf8', truncated: false, totalBytes: Buffer.byteLength(text),
      sha256: createHash('sha256').update(saved).digest('hex') });
    const page = await broker.hydrateEvidence(handle, { ...request, offset: 2, maxBytes: 5 });
    expect(page.bytes).toEqual(Buffer.from(saved).subarray(2, 7));
    expect(broker.evidenceHydrationLog()[0]).toMatchObject({ handleId: handle.id, offset: 2, maxBytes: 5, reason: request.reason, returnedBytes: 5 });
    expect(JSON.stringify(broker.evidenceHydrationLog())).not.toContain('hello');
    expect((await broker.readEvidence(handle)).status).toBe('invalid');
    expect((await broker.inspect({ operation: 'read', rootId: 'repo', relativePath: 'anything' })).status).toBe('rejected');
  });

  it('retains above the legacy 4MiB cap and rehashes each bounded read', async () => {
    const { broker, quarantineDir } = await fixture();
    const bytes = Buffer.alloc(4 * 1024 * 1024 + 37, 'x');
    const sink = broker.createEvidenceSink({ label: 'large-response', media: 'file', maxBytes: bytes.length });
    expect(sink.write(bytes)).toBe(true);
    const handle = await sink.close();
    expect(handle.bytes).toBe(bytes.length);
    const last = await broker.hydrateEvidence(handle, { ...request, offset: bytes.length - 10, maxBytes: 10 });
    expect(last.status).toBe('ok'); expect(last.bytes.length).toBe(10);
    expect(last.bytes.buffer.byteLength).toBe(10);
    const first = await broker.hydrateEvidence(handle, request);
    const second = await broker.hydrateEvidence(handle, { ...request, offset: request.maxBytes });
    for (const page of [first, second]) {
      expect(page.status).toBe('too_large');
      expect(page.bytes).toEqual(bytes.subarray(0, request.maxBytes));
      expect(page.bytes.buffer.byteLength).toBe(request.maxBytes);
    }
    expect(first.bytes.buffer).not.toBe(second.bytes.buffer);
    first.bytes.fill(0);
    expect(second.bytes[0]).toBe('x'.charCodeAt(0));
    const eof = await broker.hydrateEvidence(handle, { ...request, offset: bytes.length });
    expect(eof.bytes.buffer.byteLength).toBe(0);
    const beyond = await broker.hydrateEvidence(handle, { ...request, offset: bytes.length + 1 });
    expect(beyond.status).toBe('ok');
    expect(beyond.bytes.buffer.byteLength).toBe(0);
    await writeFile(join(quarantineDir, `${handle.id}.bin`), 'substituted');
    expect((await broker.hydrateEvidence(handle, request)).status).toBe('invalid');
    expect(broker.evidenceHydrationLog().at(-1)?.status).toBe('invalid');
  });

  it('drops overflowed raw bytes instead of retaining a clipped secret prefix', async () => {
    const { broker, quarantineDir } = await fixture();
    const sink = broker.createEvidenceSink({ label: 'overflow', media: 'stderr', maxBytes: 8, secrets: ['synthetic-secret-value'] });
    expect(sink.write('synthet')).toBe(true);
    expect(sink.write('ic-secret-value')).toBe(false);
    const handle = await sink.close();
    expect(handle.truncated).toBe(true);
    const saved = await readFile(join(quarantineDir, `${handle.id}.bin`), 'utf8');
    expect(saved).not.toContain('synthet');
    expect(handle.bytes).toBeLessThanOrEqual(8);
    expect((await broker.hydrateEvidence(handle, request)).truncated).toBe(true);
  });

  it('rejects bad limits and omits invalid UTF8 instead of mislabeling raw binary', async () => {
    const { broker } = await fixture();
    for (const maxBytes of [0, -1, 1.5, NaN, MAX_INSPECTION_EVIDENCE_BYTES + 1]) {
      expect(() => broker.createEvidenceSink({ label: 'invalid', media: 'stdout', maxBytes })).toThrow('options');
    }
    const sink = broker.createEvidenceSink({ label: 'binary', media: 'stdout', maxBytes: 128 });
    sink.write(Buffer.from([0xff]));
    const handle = await sink.close();
    expect(handle.truncated).toBe(true);
    expect((await broker.hydrateEvidence(handle, request)).bytes.toString()).toContain('invalid UTF-8');
  });

  it('rejects unknown/forged handles, invalid hydration requests and hardlinked evidence', async () => {
    const { broker, quarantineDir } = await fixture();
    const sink = broker.createEvidenceSink({ label: 'identity', media: 'file', maxBytes: 128 });
    sink.write('synthetic');
    const handle = await sink.close();
    const other = (await fixture()).broker;
    expect((await other.hydrateEvidence(handle, request)).status).toBe('invalid');
    expect((await broker.hydrateEvidence({ ...handle, totalBytes: 999 }, request)).status).toBe('invalid');
    for (const invalid of [{ ...request, offset: -1 }, { ...request, maxBytes: 65537 }, { ...request, reason: '' }]) {
      expect((await broker.hydrateEvidence(handle, invalid)).status).toBe('invalid');
    }
    await link(join(quarantineDir, `${handle.id}.bin`), join(quarantineDir, 'alias'));
    expect((await broker.hydrateEvidence(handle, request)).status).toBe('invalid');
  });

  it('uses unique handles for identical concurrent streams and freezes option snapshots', async () => {
    const { broker } = await fixture();
    const options = { label: 'same', media: 'stdout' as const, maxBytes: 128 };
    const sinks = [broker.createEvidenceSink(options), broker.createEvidenceSink(options)];
    options.maxBytes = 1;
    sinks.forEach((sink) => expect(sink.write('synthetic')).toBe(true));
    const [one, two] = await Promise.all(sinks.map((sink) => sink.close()));
    expect(one.id).not.toBe(two.id); expect(one.sha256).toBe(two.sha256);
  });
});
