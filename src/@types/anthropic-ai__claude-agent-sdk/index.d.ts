/**
 * Type stubs for @anthropic-ai/claude-agent-sdk.
 * Remove this file after running: npm install @anthropic-ai/claude-agent-sdk
 *
 * Based on: https://code.claude.com/docs/en/agent-sdk/typescript (April 2026)
 */

export interface SDKMessage {
  type: string;
  subtype?: string;
  uuid?: string;
  session_id?: string;
  message?: {
    content: Array<{
      type: string;
      text?: string;
      name?: string;
      input?: Record<string, unknown>;
    }>;
  };
  result?: string;
  total_cost_usd?: number;
  num_turns?: number;
  stop_reason?: string;
  usage?: {
    input_tokens: number;
    output_tokens: number;
  };
  [key: string]: unknown;
}

export type EffortLevel = 'low' | 'medium' | 'high' | 'xhigh' | 'max';

export type PermissionMode =
  | 'default'
  | 'acceptEdits'
  | 'bypassPermissions'
  | 'plan'
  | 'dontAsk'
  | 'auto';

export interface ThinkingConfig {
  type: 'adaptive' | 'enabled' | 'disabled';
  budget_tokens?: number;
}

export interface QueryOptions {
  model?: string;
  maxTurns?: number;
  maxBudgetUsd?: number;
  permissionMode?: PermissionMode;
  cwd?: string;
  env?: Record<string, string>;
  tools?: string[];
  allowedTools?: string[];
  disallowedTools?: string[];
  systemPrompt?: string;
  mcpServers?: Record<string, unknown>;
  persistSession?: boolean;
  continue?: boolean;
  resume?: string;
  forkSession?: boolean;
  effort?: EffortLevel;
  thinking?: ThinkingConfig;
  agents?: Record<string, AgentDefinition>;
  hooks?: Record<string, unknown>;
  includePartialMessages?: boolean;
}

export interface AgentDefinition {
  description?: string;
  prompt?: string;
  model?: string;
  [key: string]: unknown;
}

export interface Query extends AsyncGenerator<SDKMessage, void> {
  interrupt(): Promise<void>;
  close(): void;
}

export function query(params: {
  prompt: string;
  options?: QueryOptions;
}): Query;

export interface ToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface ToolResult {
  content: Array<{
    type: 'text';
    text: string;
  }>;
  isError?: boolean;
}

export type SdkMcpTool = unknown;

export function tool<T extends import('zod').ZodTypeAny>(
  name: string,
  description: string,
  schema: T,
  handler: (args: T['_output']) => Promise<ToolResult>,
  options?: { annotations?: ToolAnnotations },
): SdkMcpTool;

export function createSdkMcpServer(config: {
  name: string;
  version?: string;
  tools: SdkMcpTool[];
}): unknown;
