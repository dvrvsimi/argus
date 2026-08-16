/** Parse finite numeric environment variables without treating zero as absent. */
export function envNumber(name: string): number | undefined {
  const raw = process.env[name]?.trim();
  if (raw === undefined || raw === '') return undefined;
  const value = Number(raw);
  return Number.isFinite(value) ? value : undefined;
}

export function envNonNegativeNumber(name: string): number | undefined {
  const value = envNumber(name);
  return value !== undefined && value >= 0 ? value : undefined;
}

export function envPositiveNumber(name: string): number | undefined {
  const value = envNumber(name);
  return value !== undefined && value > 0 ? value : undefined;
}

export function envNonNegativeInt(name: string): number | undefined {
  const value = envNonNegativeNumber(name);
  return value === undefined ? undefined : Math.floor(value);
}

export function envPositiveInt(name: string): number | undefined {
  const value = envPositiveNumber(name);
  if (value === undefined) return undefined;
  const integer = Math.floor(value);
  return integer >= 1 ? integer : undefined;
}
