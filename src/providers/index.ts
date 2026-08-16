/**
 * Providers Module
 *
 * Exports model provider abstractions for swapping between
 * Anthropic, OpenAI, and other model providers.
 */

// Types
export type {
  EffortLevel,
  ToolDefinition,
  ToolResult,
  ModelCallOptions,
  ToolCallRecord,
  ModelCallResult,
  ModelProvider,
  ProviderRole,
  ProviderName,
  RouterConfig,
  ProviderFailureKind,
  RedactedProviderDiagnostics,
  ProviderFailure,
  ProviderAttempt,
  ProviderCallOutcome,
  CallIntent,
} from './types.js';

// Typed outcome helpers (roadmap §2.1–§2.3)
export {
  attachProviderFailure,
  classifyErrorKind,
  classifyProviderError,
  errorFromFailure,
  extractProviderFailure,
  providerFailureKindDefaults,
  redactDiagnostics,
  refusalFailureFromResult,
} from './outcomes.js';

// Logical-call runner + audit-scoped attempt ledger (roadmap §2.2)
export { ProviderCallRunner, type ProviderRunResult } from './runner.js';
export {
  AttemptLedger,
  clearAttemptLedger,
  getAttemptLedger,
  setAttemptLedger,
  type LogicalCallRecord,
} from './attempt-ledger.js';

// Providers
export { AnthropicProvider } from './anthropic.js';
export { OpenAIProvider } from './openai.js';
export { CodexProvider } from './codex.js';
export { ClaudeDirectProvider } from './claude-direct.js';
export {
  isPolicyRefusalReason,
  isPolicyRefusalStopReason,
  isPolicyRefusalText,
  normalizePolicyStopReason,
} from './refusal.js';

// Router
export {
  ModelRouter,
  getRouter,
  resetRouter,
  loadConfigFromEnv,
  initRouterFromEnv,
} from './router.js';
