import { z } from 'zod';
import { codexFailure, validateJson } from './codex-protocol.js';
import { normalizeSchemaForCodex } from './transport-helpers.js';

type Schema = Record<string, unknown>;

function schemaObject(value: unknown): value is Schema {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function freezeSchema(value: unknown): void {
  if (value === null || typeof value !== 'object') return;
  Object.values(value).forEach(freezeSchema);
  Object.freeze(value);
}

/** Preserve null when a standalone subschema cannot establish its semantics (e.g. an external ref). */
function acceptsNull(schema: Schema, cache: WeakMap<Schema, boolean>): boolean {
  const known = cache.get(schema);
  if (known !== undefined) return known;
  let accepts = true;
  try { accepts = z.fromJSONSchema(schema as Parameters<typeof z.fromJSONSchema>[0]).safeParse(null).success; }
  catch { /* Preserve rather than guess unresolved null semantics. */ }
  cache.set(schema, accepts);
  return accepts;
}

/** Follow exactly the locations transformed by normalizeSchemaForCodex, not arbitrary union branches. */
function removeIntroducedNulls(value: unknown, original: Schema, wire: Schema, nullability: WeakMap<Schema, boolean>): unknown {
  if (Array.isArray(value)) {
    return schemaObject(original.items) && schemaObject(wire.items)
      ? value.map((item) => removeIntroducedNulls(item, original.items as Schema, wire.items as Schema, nullability))
      : value;
  }
  if (!schemaObject(value)) return value;
  const properties = schemaObject(original.properties) ? original.properties : {};
  const wireProperties = schemaObject(wire.properties) ? wire.properties : {};
  const required = new Set(Array.isArray(original.required) ? original.required : []);
  return Object.fromEntries(Object.entries(value).flatMap(([key, item]) => {
    const property = Object.hasOwn(properties, key) ? properties[key] : undefined;
    const wireProperty = Object.hasOwn(wireProperties, key) ? wireProperties[key] : undefined;
    if (schemaObject(property) && schemaObject(wireProperty)) {
      // Only this optional-property transformation can introduce a null placeholder.
      if (item === null && !required.has(key) && !acceptsNull(property, nullability)) return [];
      return [[key, removeIntroducedNulls(item, property, wireProperty, nullability)]];
    }
    if (!Object.hasOwn(properties, key) && schemaObject(original.additionalProperties) && schemaObject(wire.additionalProperties)) {
      return [[key, removeIntroducedNulls(item, original.additionalProperties, wire.additionalProperties, nullability)]];
    }
    return [[key, item]];
  }));
}

/** One immutable outgoing schema and its inverse projection back to the caller's domain contract. */
export function createCodexOutputSchemaContract(schema: Schema): {
  readonly wireSchema: Schema;
  decode(text: string): string;
} {
  const original = structuredClone(schema);
  const wireSchema = normalizeSchemaForCodex(original);
  freezeSchema(original);
  freezeSchema(wireSchema);
  const nullability = new WeakMap<Schema, boolean>();
  return Object.freeze({
    wireSchema,
    decode(text: string): string {
      let value: unknown;
      try { value = JSON.parse(text); }
      catch { throw codexFailure('output_parse', 'Codex final response is not structured JSON'); }
      validateJson(value, wireSchema);
      const domain = removeIntroducedNulls(value, original, wireSchema, nullability);
      validateJson(domain, original);
      return JSON.stringify(domain);
    },
  });
}
