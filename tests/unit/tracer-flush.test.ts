import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { Tracer } from '../../src/trace/tracer.js';

describe('Tracer durable flush lifecycle', () => {
  let dir = '';

  afterEach(async () => {
    if (dir) await rm(dir, { recursive: true, force: true });
  });

  it('retains spans when a caller defers clearing until publication commits', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-trace-flush-'));
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'unit-audit');
    tracer.endSpan(root);

    const temporaryPath = join(dir, 'trace.tmp');
    await tracer.flush(temporaryPath, false);

    expect(tracer.getSpanCount()).toBe(1);
    expect(JSON.parse(await readFile(temporaryPath, 'utf8')).spans_flat).toHaveLength(1);

    tracer.clear();
    expect(tracer.getSpanCount()).toBe(0);
  });

  it('preserves the legacy clear-after-write default', async () => {
    dir = await mkdtemp(join(tmpdir(), 'argus-trace-flush-'));
    const tracer = new Tracer();
    tracer.startSpan('audit', 'unit-audit');

    await tracer.flush(join(dir, 'trace.json'));

    expect(tracer.getSpanCount()).toBe(0);
  });
});
