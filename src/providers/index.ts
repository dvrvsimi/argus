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
  ConcreteProviderName,
  RouterConfig,
  ProviderFailureKind,
  RedactedProviderDiagnostics,
  ProviderFailure,
  ProviderAttempt,
  ProviderRequestContext,
  ProviderRequestRecord,
  ProviderRequestVisibility,
  ProviderCallOutcome,
  CallIntent,
} from './types.js';

// Typed outcome helpers (roadmap §2.1–§2.3)
export {
  attachProviderFailure,
  classifyErrorKind,
  classifyProviderError,
  contentFilterFailureFromResult,
  errorFromFailure,
  extractProviderFailure,
  interruptedFailureFromResult,
  turnLimitFailureFromResult,
  providerFailureKindDefaults,
  redactDiagnostics,
  refusalFailureFromResult,
  sanitizeProviderFailure,
  sanitizeProviderMessage,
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
export { buildPromptManifest } from './prompt-manifest.js';
export type { PromptManifest, PromptComponentDigest } from './prompt-manifest.js';

// Providers
export { AnthropicProvider } from './anthropic.js';
export { OpenAIProvider } from './openai.js';
export { CodexProvider } from './codex.js';
export { ClaudeDirectProvider } from './claude-direct.js';
export { KimiProvider } from './kimi.js';
export {
  KimiCircuitOpenError,
  KimiConfigError,
  KimiContentFilterError,
  KimiProviderError,
  classifyKimiError,
  isKimiRetryable,
} from './kimi-errors.js';
export {
  defaultKimiModel,
  defaultKimiModelForRole,
  inferKimiSurface,
  kimiLane,
  kimiRoleCeiling,
  loadKimiConfig,
  supportedKimiModels,
  type KimiProviderConfig,
  type KimiSurface,
} from './kimi-config.js';
export {
  isPolicyRefusalReason,
  isPolicyRefusalStopReason,
  isPolicyRefusalText,
  normalizePolicyStopReason,
} from './refusal.js';

// Router
export {
  ModelRouter,
  getGlobalRouterSnapshot,
  getRouter,
  resetRouter,
} from './router.js';
