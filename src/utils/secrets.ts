/**
 * Secret handling for target-affected subprocesses (roadmap §3.2).
 *
 * RPC URLs and similar operator-supplied secrets must reach exactly one fork
 * subprocess and must never appear in logs, traces, diagnostics, or reports.
 * `SecretValue` is a deliberate stringification guard: accidental
 * `String(secret)` / `JSON.stringify(secret)` / template interpolation yields
 * `[redacted]`; the raw value is available only through the explicit
 * {@link SecretValue.expose} call at the subprocess boundary.
 */

export const REDACTED_PLACEHOLDER = '[redacted]';

export class SecretValue {
  // A non-enumerable private field keeps the raw value out of JSON.stringify
  // and object spreads.
  readonly #value: string;

  constructor(value: string) {
    if (!value || !value.trim()) {
      throw new Error('SecretValue requires a non-empty value');
    }
    this.#value = value;
  }

  /** Expose the raw secret for the single sanctioned consumer (subprocess env/argv). */
  expose(): string {
    return this.#value;
  }

  toString(): string {
    return REDACTED_PLACEHOLDER;
  }

  toJSON(): string {
    return REDACTED_PLACEHOLDER;
  }
}

function rawSecret(secret: string | SecretValue): string {
  return typeof secret === 'string' ? secret : secret.expose();
}

/**
 * Replace every occurrence of each secret in `text` with `[redacted]`.
 * Literal substring replacement (no regex) so secrets containing regex
 * metacharacters are handled correctly. Empty secrets are ignored — masking
 * the empty string would destroy the text.
 */
export function redactSecrets(
  text: string,
  secrets: Iterable<string | SecretValue>,
): string {
  let out = text;
  for (const secret of secrets) {
    const raw = rawSecret(secret);
    if (!raw) continue;
    out = out.split(raw).join(REDACTED_PLACEHOLDER);
  }
  return out;
}
