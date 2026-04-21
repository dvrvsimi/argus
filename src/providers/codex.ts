/**
 * Codex Provider
 *
 * Uses the local `codex exec` CLI, which can authenticate via the user's
 * existing Codex desktop/CLI session. This avoids requiring OPENAI_API_KEY
 * when Argus is launched inside a Codex environment.
 */

import { execFile, execFileSync } from 'child_process';
import { existsSync } from 'fs';
import { mkdtemp, readFile, rm } from 'fs/promises';
import { homedir } from 'os';
import { join } from 'path';
import { tmpdir } from 'os';
import { promisify } from 'util';
import { jsonrepair } from 'jsonrepair';
import type {
  ModelProvider,
  ModelCallOptions,
  ModelCallResult,
  ToolCallRecord,
} from './types.js';
import type { Tracer } from '../trace/tracer.js';

const execFileAsync = promisify(execFile);
const CODEX_AUTH_PATH = join(homedir(), '.codex', 'auth.json');

interface WrappedToolCall {
  name: string;
  arguments: Record<string, unknown>;
}

interface WrappedToolResponse {
  text: string;
  tool_calls: WrappedToolCall[];
}

/** Cache the binary check — only run once per process. */
let codexBinaryAvailable: boolean | null = null;

function isCodexBinaryOnPath(): boolean {
  if (codexBinaryAvailable !== null) return codexBinaryAvailable;
  try {
    execFileSync('codex', ['--version'], {
      timeout: 3000,
      stdio: 'pipe', // suppress output
    });
    codexBinaryAvailable = true;
  } catch {
    codexBinaryAvailable = false;
  }
  return codexBinaryAvailable;
}

function supportsCodexCli(): boolean {
  const hasCredentials = existsSync(CODEX_AUTH_PATH) || !!process.env.CODEX_THREAD_ID;
  if (!hasCredentials) return false;
  return isCodexBinaryOnPath();
}

function shouldWrapWithToolProtocol(options: ModelCallOptions): boolean {
  return (options.tools?.length ?? 0) > 0;
}

function buildToolProtocolPrompt(options: ModelCallOptions): string {
  const tools = options.tools ?? [];
  const toolSpecs = tools.map((tool) => ({
    name: tool.name,
    description: tool.description,
    input_schema: tool.inputSchema,
  }));

  return [
    '<system_instructions>',
    options.systemPrompt,
    '</system_instructions>',
    '',
    '<user_request>',
    options.prompt,
    '</user_request>',
    '',
    'You must answer ONLY with a JSON object matching this structure:',
    '{',
    '  "text": "short summary of what you found",',
    '  "tool_calls": [',
    '    {',
    '      "name": "tool name from the list below",',
    '      "arguments": { "tool-specific arguments": "..." }',
    '    }',
    '  ]',
    '}',
    '',
    'Available tools:',
    JSON.stringify(toolSpecs, null, 2),
    '',
    'Rules:',
    '- Use tool_calls to report findings or rejections.',
    '- Do not include markdown fences.',
    '- Do not include any keys other than "text" and "tool_calls".',
    '- If there are no tool calls, return {"text":"...", "tool_calls":[]}.',
  ].join('\n');
}

function buildPlainPrompt(options: ModelCallOptions): string {
  return [
    '<system_instructions>',
    options.systemPrompt,
    '</system_instructions>',
    '',
    '<user_request>',
    options.prompt,
    '</user_request>',
    '',
    'Return only the final answer requested by the user request.',
  ].join('\n');
}

/**
 * Extract → repair → parse JSON from LLM text output.
 *
 * Pipeline:
 * 1. Strip markdown fences if present
 * 2. Extract the outermost JSON object via brace-counting (handles prose around it)
 * 3. Run jsonrepair to fix trailing commas, unquoted keys, etc.
 * 4. JSON.parse the repaired string
 *
 * Returns null on unrecoverable failure instead of throwing.
 */
function extractAndParseJson(raw: string): WrappedToolResponse | null {
  let text = raw.trim();

  // Strip markdown fences
  if (text.startsWith('```')) {
    const lines = text.split('\n');
    lines.shift(); // remove opening fence
    if (lines[lines.length - 1]?.trim() === '```') lines.pop();
    text = lines.join('\n').trim();
  }

  // Extract outermost {...} by brace-counting — more reliable than regex
  // for nested structures.
  const start = text.indexOf('{');
  if (start === -1) return null;
  let depth = 0;
  let end = -1;
  for (let i = start; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') depth--;
    if (depth === 0) { end = i; break; }
  }
  if (end === -1) return null;
  const jsonCandidate = text.slice(start, end + 1);

  // Repair common LLM JSON mistakes (trailing commas, single quotes, etc.)
  let repaired: string;
  try {
    repaired = jsonrepair(jsonCandidate);
  } catch {
    repaired = jsonCandidate; // repair failed — try raw parse anyway
  }

  try {
    const parsed = JSON.parse(repaired);
    // Minimal shape validation: must have 'text' string
    if (typeof parsed === 'object' && parsed !== null && typeof parsed.text === 'string') {
      return {
        text: parsed.text,
        tool_calls: Array.isArray(parsed.tool_calls) ? parsed.tool_calls : [],
      };
    }
    return null;
  } catch {
    return null;
  }
}

async function invokeLocalTools(
  options: ModelCallOptions,
  toolCalls: WrappedToolCall[],
): Promise<ToolCallRecord[]> {
  const records: ToolCallRecord[] = [];
  const tools = new Map((options.tools ?? []).map((tool) => [tool.name, tool]));

  for (const call of toolCalls) {
    const tool = tools.get(call.name);
    if (!tool) continue;
    await tool.handler(call.arguments);
    records.push({
      toolName: call.name,
      input: call.arguments,
    });
  }

  return records;
}

export class CodexProvider implements ModelProvider {
  readonly name = 'codex';

  supportsModel(model: string): boolean {
    return (
      model.startsWith('gpt-') ||
      model.startsWith('o1') ||
      model.startsWith('o3') ||
      model.startsWith('o4') ||
      model.startsWith('codex-')
    );
  }

  supportsEffort(): boolean {
    return false;
  }

  supportsBuiltInTools(): boolean {
    // Codex uses a prompt-wrapped JSON protocol for tool calls, not native
    // built-in tools. Returning false lets the router log its warning and
    // callers know they're on the fragile path.
    return false;
  }

  static isAvailable(): boolean {
    return supportsCodexCli();
  }

  async call(
    options: ModelCallOptions,
    tracer?: Tracer,
    parentSpanId?: string,
  ): Promise<ModelCallResult> {
    const startMs = Date.now();
    let spanId: string | undefined;

    if (tracer && parentSpanId) {
      spanId = tracer.startSpan('agent_call', options.callName, parentSpanId);
    }

    const tempDir = await mkdtemp(join(tmpdir(), 'argus-codex-'));
    const outputPath = join(tempDir, 'last-message.txt');

    try {
      const prompt = shouldWrapWithToolProtocol(options)
        ? buildToolProtocolPrompt(options)
        : buildPlainPrompt(options);

      const args = [
        'exec',
        '--skip-git-repo-check',
        '--sandbox',
        'read-only',
        '--output-last-message',
        outputPath,
      ];

      if (options.cwd) {
        args.push('-C', options.cwd);
      }
      if (options.model) {
        args.push('--model', options.model);
      }

      args.push(prompt);

      await execFileAsync('codex', args, {
        cwd: options.cwd,
        maxBuffer: 10 * 1024 * 1024,
        env: process.env,
      });

      const rawText = await readFile(outputPath, 'utf-8');
      let text = rawText.trim();
      let toolCalls: ToolCallRecord[] = [];

      if (shouldWrapWithToolProtocol(options)) {
        const parsed = extractAndParseJson(text);
        if (parsed) {
          toolCalls = await invokeLocalTools(options, parsed.tool_calls);
          text = parsed.text;
        } else {
          // Graceful degradation: return raw output as text, zero tool calls.
          // The audit continues with this phase producing no findings rather
          // than crashing the entire pipeline.
          console.warn(
            `[Codex] Failed to parse tool-call JSON from model output. ` +
            `Returning raw text. First 200 chars: ${text.slice(0, 200)}`,
          );
        }
      }

      const durationMs = Date.now() - startMs;
      const result: ModelCallResult = {
        text,
        toolCalls,
        costUsd: 0,
        usage: {
          input_tokens: 0,
          output_tokens: 0,
        },
        durationMs,
        stopReason: null,
        sessionId: null,
        numTurns: 0,
      };

      if (spanId && tracer) {
        tracer.endSpan(spanId, {
          model: options.model,
          provider: 'codex',
          effort: options.effort,
          findings_count: toolCalls.filter((t) => t.toolName === 'report_finding').length,
          cost_usd: 0,
        });
      }

      return result;
    } catch (err) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      if (spanId && tracer) {
        tracer.endSpan(spanId, { error: errorMsg });
      }
      throw err;
    } finally {
      await rm(tempDir, { recursive: true, force: true }).catch(() => {});
    }
  }
}
