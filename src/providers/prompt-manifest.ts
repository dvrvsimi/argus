import { createHash } from 'node:crypto';

import type { ModelCallOptions } from './types.js';

export interface PromptComponentDigest {
  sha256: string;
  bytes: number;
}

/**
 * Content-free description of the material sent in one logical provider call.
 * The manifest is safe to place in metrics and traces: it contains hashes and
 * byte counts only, never prompt, source, or prior-candidate prose.
 */
export interface PromptManifest {
  id: string;
  totalBytes: number;
  components: Record<string, PromptComponentDigest>;
}

function digest(value: string): PromptComponentDigest {
  return {
    sha256: createHash('sha256').update(value, 'utf8').digest('hex'),
    bytes: Buffer.byteLength(value, 'utf8'),
  };
}

function stableJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`;
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${stableJson(record[key])}`).join(',')}}`;
}

export function buildPromptManifest(
  options: Pick<ModelCallOptions, 'prompt' | 'cacheableUserPrefix' | 'systemPrompt' | 'outputSchema' | 'promptComponents'>,
): PromptManifest {
  const components: Record<string, PromptComponentDigest> = {
    system_prompt: digest(options.systemPrompt),
    user_prompt: digest(options.prompt),
  };
  if (options.cacheableUserPrefix) {
    components.cacheable_user_prefix = digest(options.cacheableUserPrefix);
  }
  if (options.outputSchema) {
    components.output_schema = digest(stableJson(options.outputSchema));
  }
  for (const [name, value] of Object.entries(options.promptComponents ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    components[`declared:${name}`] = digest(value);
  }

  const canonical = stableJson(components);
  return {
    id: createHash('sha256').update(canonical, 'utf8').digest('hex'),
    totalBytes: Object.values(components).reduce((sum, component) => sum + component.bytes, 0),
    components,
  };
}
