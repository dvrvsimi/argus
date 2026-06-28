import type { ModelCallOptions } from './types.js';

export function joinCacheableUserPrompt(options: Pick<ModelCallOptions, 'prompt' | 'cacheableUserPrefix'>): string {
  return typeof options.cacheableUserPrefix === 'string' && options.cacheableUserPrefix.length > 0
    ? `${options.cacheableUserPrefix}\n\n${options.prompt}`
    : options.prompt;
}

function normalizeNestedJsonSchema(
  schema: Record<string, unknown>,
  options?: { forceClosedObjects?: boolean },
): Record<string, unknown> {
  const normalized: Record<string, unknown> = { ...schema };

  if (normalized.properties && typeof normalized.properties === 'object' && !Array.isArray(normalized.properties)) {
    const properties = normalized.properties as Record<string, unknown>;
    normalized.properties = Object.fromEntries(
      Object.entries(properties).map(([key, value]) => [
        key,
        value && typeof value === 'object' && !Array.isArray(value)
          ? normalizeNestedJsonSchema(value as Record<string, unknown>, options)
          : value,
      ]),
    );
    if (options?.forceClosedObjects) {
      normalized.additionalProperties = false;
      normalized.required = Object.keys(properties);
    }
  }

  if (normalized.items && typeof normalized.items === 'object' && !Array.isArray(normalized.items)) {
    normalized.items = normalizeNestedJsonSchema(normalized.items as Record<string, unknown>, options);
  }

  if (
    normalized.additionalProperties &&
    typeof normalized.additionalProperties === 'object' &&
    !Array.isArray(normalized.additionalProperties)
  ) {
    normalized.additionalProperties = normalizeNestedJsonSchema(
      normalized.additionalProperties as Record<string, unknown>,
      options,
    );
  }

  return normalized;
}

export function normalizeJsonSchemaForOpenAI(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema);
}

export function normalizeSchemaForCodex(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema, { forceClosedObjects: true });
}
