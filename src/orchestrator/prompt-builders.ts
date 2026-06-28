import { readFile } from 'fs/promises';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

export async function loadPrompt(name: string): Promise<string> {
  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/orchestrator\b/, '/src');
  }
  const promptPath = resolve(baseDir, `../prompts/${name}.md`);
  return readFile(promptPath, 'utf-8');
}

export function extractAndRepairJSON(text: string): string {
  let cleaned = text.trim();
  if (cleaned.startsWith('```')) {
    const lines = cleaned.split('\n');
    lines.shift();
    while (lines.length && lines[lines.length - 1].trim().startsWith('```')) lines.pop();
    cleaned = lines.join('\n');
  }

  const firstBrace = cleaned.search(/[\{\[]/);
  if (firstBrace > 0) cleaned = cleaned.slice(firstBrace);
  const lastBrace = Math.max(cleaned.lastIndexOf('}'), cleaned.lastIndexOf(']'));
  if (lastBrace >= 0 && lastBrace < cleaned.length - 1) cleaned = cleaned.slice(0, lastBrace + 1);

  try {
    JSON.parse(cleaned);
    return cleaned;
  } catch {
    // continue
  }

  try {
    return jsonrepair(cleaned);
  } catch {
    const requoted = cleaned
      .replace(/([\{,]\s*)'([^'\\]+)'(\s*:)/g, '$1"$2"$3')
      .replace(/:\s*'([^'\\]*)'/g, ': "$1"');
    try {
      JSON.parse(requoted);
      return requoted;
    } catch {
      return jsonrepair(requoted);
    }
  }
}

const MAX_RECON_FILE_LIST = 400;
const MAX_RECON_TOP_LEVEL_BUCKETS = 40;
const MAX_RECON_SAMPLE_FILES = 120;

export function summarizeRepositoryStructure(allFiles: string[]): string {
  if (allFiles.length <= MAX_RECON_FILE_LIST) {
    return `Files found:\n${allFiles.map((file) => `- ${file}`).join('\n')}`;
  }

  const topLevelCounts = new Map<string, number>();
  const extCounts = new Map<string, number>();

  for (const file of allFiles) {
    const top = file.includes('/') ? file.split('/')[0] : '.';
    topLevelCounts.set(top, (topLevelCounts.get(top) ?? 0) + 1);

    const match = file.match(/(\.[A-Za-z0-9]+)$/);
    const ext = match ? match[1].toLowerCase() : '(no-ext)';
    extCounts.set(ext, (extCounts.get(ext) ?? 0) + 1);
  }

  const topLevelLines = [...topLevelCounts.entries()]
    .sort((left, right) => right[1] - left[1])
    .slice(0, MAX_RECON_TOP_LEVEL_BUCKETS)
    .map(([dir, count]) => `- ${dir}: ${count} files`);

  const extensionLines = [...extCounts.entries()]
    .sort((left, right) => right[1] - left[1])
    .slice(0, 12)
    .map(([ext, count]) => `- ${ext}: ${count}`);

  const representativeFiles = allFiles.filter((file) =>
    file.endsWith('.sol') ||
    file.endsWith('.rs') ||
    file.endsWith('.vy') ||
    file.endsWith('.json') ||
    file.endsWith('.ts') ||
    file.endsWith('.js') ||
    file.endsWith('.md')
  ).slice(0, MAX_RECON_SAMPLE_FILES);

  return [
    `Repository too large to list verbatim (${allFiles.length} files). Use the summary below instead of assuming unseen files.`,
    '',
    'Top-level layout:',
    ...topLevelLines,
    '',
    'Extension counts:',
    ...extensionLines,
    '',
    'Representative files:',
    ...representativeFiles.map((file) => `- ${file}`),
  ].join('\n');
}

export function buildReconPrompt(input: {
  allFiles: string[];
  contextFiles: string;
  scopeContext?: string;
  preferredChain?: string;
}): string {
  const scopeSection = input.scopeContext ? `${input.scopeContext}\n\n` : '';
  const chainHintSection = input.preferredChain
    ? `## Operator Hint\n\nPrefer ${input.preferredChain} as the target chain unless the repository clearly contradicts that hint.\n\n`
    : '';
  const repoStructure = summarizeRepositoryStructure(input.allFiles);
  return `${scopeSection}${chainHintSection}## Repository Structure\n\n${repoStructure}\n\n## Configuration & Source Files\n${input.contextFiles}\n\nAnalyze this repository and return the recon JSON.`;
}

export async function loadSynthesisExamples(): Promise<string> {
  const exampleFiles = ['layerzero-v2.json', 'lending-generic.json'];
  const examples: string[] = [];

  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/orchestrator\b/, '/src');
  }
  const protocolDir = resolve(baseDir, '../knowledge/protocols');

  for (const file of exampleFiles) {
    try {
      const raw = await readFile(resolve(protocolDir, file), 'utf-8');
      const entry = JSON.parse(raw);
      const { fingerprint: _fp, _citations: _c, entryPoints: _e, ...rest } = entry;
      examples.push(`<example protocol="${entry.id}">\n${JSON.stringify(rest, null, 2)}\n</example>`);
    } catch {
      // skip missing seed examples
    }
  }
  return examples.join('\n\n');
}

export function buildProtocolSynthesisSystemPrompt(examples: string): string {
  return `You are a blockchain security researcher analyzing a new protocol that is not in your curated library.

Below are REAL curated protocol entries from the library. Study them carefully — your output must match their structure, specificity, and depth. Pay attention to:
- How trustModel names specific actors and their powers (not vague "admin can do things")
- How invariants are concrete properties (not "be secure" but "A payload identified by (srcEid, sender, receiver, nonce) can never be delivered twice")
- How notABug entries explain WHY the pattern is by design (not just "X is intentional")
- How auditorHeuristics are phrased as actionable checks (not "is it secure?" but "For every lzReceive entry point: trace backwards to confirm nonce consumption is atomic with state change")

${examples}

Now produce a JSON object for the TARGET protocol with EXACTLY these fields:

{
  "id": "<kebab-case-id>-synthetic",
  "displayName": "<Human Name>",
  "type": "<one of: dex, lending, bridge, oracle, nft, dao, token, staking, vault, unknown>",
  "trustModel": "<2-3 sentences naming specific actors, trust assumptions, and compromise consequences — match the depth of the examples above>",
  "invariants": ["<each is a concrete property that MUST hold, phrased like the examples>"],
  "historicalExploitClasses": ["<exploit classes relevant to this protocol type>"],
  "notABug": ["<patterns that are BY DESIGN — each must explain WHY, like the examples>"],
  "auditorHeuristics": ["<actionable checks phrased as 'For every [entry point/function]: [specific check]', like the examples>"]
}

Rules:
- invariants: 3-8 items, each concrete and testable
- notABug: 0-5 items, only include if CONFIDENT — each must explain the design rationale
- auditorHeuristics: 3-6 items, phrased as "For every [entry point/function]: [specific check]"
- trustModel: name the actors, their powers, and what compromise of each means
- Return ONLY the JSON object, no markdown fences, no explanation`;
}

export function buildProtocolSynthesisPrompt(input: {
  readmeSnippet: string;
  dependencies: string[];
  topLevelDirs: string[];
  protocolHints: string[];
}): string {
  return `## README
${input.readmeSnippet || '(no README found)'}

## Dependencies
${input.dependencies.slice(0, 30).join(', ')}

## Directory Structure
${input.topLevelDirs.join(', ')}

## Detected Hints
${input.protocolHints.join(', ') || 'none'}

Produce the protocol entry JSON, matching the quality and specificity of the examples you were shown.`;
}
