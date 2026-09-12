import { CliUsageError } from './cli-errors.js';
import { parseImmunefiProgramUrl } from './context/immunefi-program.js';

export interface ScopeOptionSet {
  scopeFile?: string;
  scope?: string[];
  immunefiUrl?: string;
}

export function validateAuditScopeOptions(options: ScopeOptionSet): void {
  const sources = [
    options.scopeFile ? '--scope' : null,
    options.scope?.length ? '--include' : null,
    options.immunefiUrl ? '--immunefi' : null,
  ].filter((value): value is string => value !== null);
  if (sources.length > 1) {
    throw new CliUsageError(`Choose exactly one authoritative scope source; received ${sources.join(', ')}`);
  }
  if (options.immunefiUrl) {
    try {
      parseImmunefiProgramUrl(options.immunefiUrl);
    } catch (error) {
      throw new CliUsageError(error instanceof Error ? error.message : String(error));
    }
  }
}
