import { CommanderError } from 'commander';

export class CliUsageError extends Error {
  readonly exitCode = 2;

  constructor(message: string) {
    super(message);
    this.name = 'CliUsageError';
  }
}

export class CliConfigurationError extends Error {
  readonly code = 'ARGUS_CONFIGURATION_ERROR';
  readonly exitCode = 2;

  constructor(message: string, options?: ErrorOptions) {
    super(message, options);
    this.name = 'CliConfigurationError';
  }
}

export function cliExitCode(error: unknown): 1 | 2 | 130 {
  if (error instanceof CommanderError) return error.exitCode === 0 ? 1 : 2;
  if (error instanceof CliUsageError || error instanceof CliConfigurationError) return 2;
  if (error && typeof error === 'object' && 'code' in error && error.code === 'ARGUS_CONFIGURATION_ERROR') return 2;
  if (error && typeof error === 'object' && 'code' in error && error.code === 'ARGUS_AUDIT_CANCELLED') return 130;
  return 1;
}
