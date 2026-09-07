/** Version-independent subset of the native app-server protocol used by Argus. */
import type { Readable, Writable } from 'node:stream';
import { z } from 'zod';
import packageMetadata from '../../package.json' with { type: 'json' };
import { errorFromFailure, extractProviderFailure, providerFailureKindDefaults, type ProviderFailureKind } from './outcomes.js';

export const ARGUS_CODEX_CLIENT = Object.freeze({ name: 'argus', version: packageMetadata.version });

export function codexFailure(kind: ProviderFailureKind, message: string, model = ''): Error {
  return errorFromFailure({ kind, provider: 'codex', model, message,
    ...providerFailureKindDefaults(kind) });
}

export function record(value: unknown): Record<string, any> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw codexFailure('schema_contract', 'Codex transport returned an invalid object');
  }
  return value as Record<string, any>;
}

export function validateJson(value: unknown, schema: Record<string, unknown>): void {
  try {
    z.fromJSONSchema(schema as Parameters<typeof z.fromJSONSchema>[0]).parse(value);
  } catch {
    throw codexFailure('schema_contract', 'Codex tool or terminal output violated its registered schema');
  }
}

/** No unsolicited server method is executed without an explicit host handler. */
export class CodexRpc {
  private id = 0;
  private pending = new Map<number, { resolve(value: any): void; reject(error: unknown): void }>();
  private buffer = '';
  private failed: Error | undefined;
  onRequest: (method: string, params: any) => Promise<unknown> = async () => {
    throw codexFailure('capability_mismatch', 'Unregistered native Codex request denied');
  };
  onNotification: (method: string, params: any) => void = () => {};
  onFailure: (error: Error) => void = () => {};

  constructor(private input: Writable, output: Readable, private maxMessageBytes: number) {
    output.setEncoding('utf8');
    output.on('data', (chunk: string) => {
      this.buffer += chunk;
      if (Buffer.byteLength(this.buffer) > this.maxMessageBytes) {
        this.fail(codexFailure('transport', 'Codex protocol output limit exceeded'));
        return;
      }
      let newline: number;
      while ((newline = this.buffer.indexOf('\n')) >= 0 && !this.failed) {
        const line = this.buffer.slice(0, newline);
        this.buffer = this.buffer.slice(newline + 1);
        if (!line.trim()) continue;
        try { this.accept(record(JSON.parse(line))); }
        catch { this.fail(codexFailure('schema_contract', 'Malformed Codex protocol message')); }
      }
    });
    output.on('error', () => this.fail(codexFailure('transport', 'Codex protocol stream failed')));
    output.on('end', () => this.fail(codexFailure('transport', 'Codex protocol stream closed')));
    input.on('error', () => this.fail(codexFailure('transport', 'Codex protocol input failed')));
  }

  request(method: string, params: unknown): Promise<any> {
    if (this.failed) return Promise.reject(this.failed);
    const id = ++this.id;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.send({ id, method, params });
    });
  }

  notify(method: string, params?: unknown): void { this.send({ method, ...(params ? { params } : {}) }); }

  fail(error: Error): void {
    if (this.failed) return;
    this.failed = error;
    for (const pending of this.pending.values()) pending.reject(error);
    this.pending.clear();
    this.onFailure(error);
  }

  private send(value: unknown): void {
    if (this.failed) return;
    const line = JSON.stringify(value) + '\n';
    if (Buffer.byteLength(line) > this.maxMessageBytes) {
      this.fail(codexFailure('invalid_request', 'Codex protocol input limit exceeded'));
      return;
    }
    this.input.write(line);
  }

  private accept(message: Record<string, any>): void {
    if (typeof message.method === 'string') {
      if (message.id !== undefined) {
        void this.onRequest(message.method, message.params).then(
          result => this.send({ id: message.id, result }),
          (error: unknown) => {
            this.send({ id: message.id, error: { code: -32601, message: 'Argus denied native request' } });
            this.fail(extractProviderFailure(error) && error instanceof Error ? error : codexFailure('tool_execution', 'Codex requested an unavailable or invalid tool'));
          },
        );
      } else this.onNotification(message.method, message.params);
      return;
    }
    const pending = this.pending.get(message.id);
    if (!pending) throw new Error('Unknown response');
    this.pending.delete(message.id);
    // Native diagnostics may include source or credential data; never echo them.
    if (message.error) pending.reject(codexFailure('capability_mismatch', 'Codex app-server rejected the required protocol contract'));
    else pending.resolve(message.result);
  }
}
