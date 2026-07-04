import type { ModelCallOptions } from './types.js';

export function joinCacheableUserPrompt(options: Pick<ModelCallOptions, 'prompt' | 'cacheableUserPrefix'>): string {
  return typeof options.cacheableUserPrefix === 'string' && options.cacheableUserPrefix.length > 0
    ? `${options.cacheableUserPrefix}\n\n${options.prompt}`
    : options.prompt;
}

function normalizeNestedJsonSchema(
  schema: Record<string, unknown>,
  options?: { forceClosedObjects?: boolean; nullableOptionalProperties?: boolean },
): Record<string, unknown> {
  const normalized: Record<string, unknown> = { ...schema };

  if (normalized.properties && typeof normalized.properties === 'object' && !Array.isArray(normalized.properties)) {
    const properties = normalized.properties as Record<string, unknown>;
    const required = Array.isArray(normalized.required)
      ? new Set(normalized.required.filter((item): item is string => typeof item === 'string'))
      : new Set<string>();
    normalized.properties = Object.fromEntries(
      Object.entries(properties).map(([key, value]) => {
        const nested = value && typeof value === 'object' && !Array.isArray(value)
          ? normalizeNestedJsonSchema(value as Record<string, unknown>, options)
          : value;
        return [
          key,
          options?.nullableOptionalProperties && !required.has(key) && nested && typeof nested === 'object' && !Array.isArray(nested)
            ? makeNullable(nested as Record<string, unknown>)
            : nested,
        ];
      }),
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

function makeNullable(schema: Record<string, unknown>): Record<string, unknown> {
  if (schema.type === undefined) {
    return {
      anyOf: [
        schema,
        { type: 'null' },
      ],
    };
  }
  if (Array.isArray(schema.type)) {
    return schema.type.includes('null') ? schema : { ...schema, type: [...schema.type, 'null'] };
  }
  if (schema.type === 'null') return schema;
  return { ...schema, type: [schema.type, 'null'] };
}

export function normalizeJsonSchemaForOpenAI(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema, {
    forceClosedObjects: true,
    nullableOptionalProperties: true,
  });
}

export function normalizeSchemaForCodex(schema: Record<string, unknown>): Record<string, unknown> {
  return normalizeNestedJsonSchema(schema, {
    forceClosedObjects: true,
    nullableOptionalProperties: true,
  });
}
