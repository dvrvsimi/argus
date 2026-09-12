import { createHash } from 'node:crypto';

import {
  combineAbortSignals,
  isAuditCancellation,
  throwIfAuditCancelled,
} from '../runtime/cancellation.js';

const OFFICIAL_HOSTS = new Set(['immunefi.com', 'www.immunefi.com']);
const MAX_ASSETS_BYTES = 4 * 1024 * 1024;
const MAX_PROGRAM_PAGE_BYTES = 8 * 1024 * 1024;
const FETCH_TIMEOUT_MS = 20_000;

export interface ImmunefiProgramAsset {
  id?: string;
  type: string;
  url?: string;
  description: string;
  isPrimacyOfImpact?: boolean;
  contractNames: string[];
}

export interface ImmunefiKnownIssue {
  id?: number;
  link?: string;
  description: string;
  lastUpdatedAt?: string;
  relatedImpactInScope?: string;
}

export interface ImmunefiPublicExclusions {
  programId: string;
  knownIssues: ImmunefiKnownIssue[];
  customOutOfScopeInformation: string;
  defaultOutOfScopeSmartContract: string;
  customProhibitedActivities: string[];
}

export interface ImmunefiProgramImpact {
  id?: number;
  severity: string;
  assetType: string;
  description: string;
  isEligibleForRewardByImpact?: boolean;
}

export interface ImmunefiProgramReward {
  id?: number;
  severity: string;
  assetType: string;
  minReward?: number;
  maxReward?: number;
  rewardModel?: string;
  rewardCalculationPercentage?: number;
  primacy?: string;
}

export interface ImmunefiProgramPolicy {
  programId: string;
  programUrl: string;
  acquiredAt: string;
  updatedDate?: string;
  proofOfConceptType?: string;
  primacy?: string;
  maxBounty?: number;
  assets: ImmunefiProgramAsset[];
  impacts: ImmunefiProgramImpact[];
  rewards: ImmunefiProgramReward[];
  exclusions: ImmunefiPublicExclusions;
  prohibitedActivities: string;
  feasibilityLimitations: string;
  sources: {
    assetsUrl: string;
    assetsSha256: string;
    scopeUrl: string;
    scopeSha256: string;
  };
}

export function assertImmunefiPolicyMatchesUrl(
  policy: ImmunefiProgramPolicy,
  immunefiUrl: string,
): void {
  const parsed = parseImmunefiProgramUrl(immunefiUrl);
  const expectedAssetsUrl = `https://immunefi.com/api/programs/${encodeURIComponent(parsed.programId)}/assets`;
  const expectedScopeUrl = `${parsed.programUrl}scope/`;
  if (
    policy.programId !== parsed.programId || policy.programUrl !== parsed.programUrl ||
    policy.sources.assetsUrl !== expectedAssetsUrl || policy.sources.scopeUrl !== expectedScopeUrl ||
    !/^[a-f0-9]{64}$/u.test(policy.sources.assetsSha256) ||
    !/^[a-f0-9]{64}$/u.test(policy.sources.scopeSha256)
  ) {
    throw new Error('Pinned Immunefi policy identity does not match the requested program URL');
  }
}

const sha256 = (value: string): string =>
  createHash('sha256').update(value).digest('hex');

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function optionalString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function optionalNumber(value: unknown): number | undefined {
  return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

export function parseImmunefiProgramUrl(
  value: string,
): { programId: string; programUrl: string } {
  let parsed: URL;
  try {
    parsed = new URL(value.trim());
  } catch {
    throw new Error(`Invalid Immunefi URL: ${value}`);
  }
  if (parsed.protocol !== 'https:' || !OFFICIAL_HOSTS.has(parsed.hostname.toLowerCase())) {
    throw new Error('Immunefi URL must use HTTPS on immunefi.com');
  }
  const match = /^\/bug-bounty\/([^/?#]+)(?:\/|$)/u.exec(parsed.pathname);
  if (!match || !/^[a-z0-9][a-z0-9-]*$/iu.test(match[1])) {
    throw new Error(
      `Invalid Immunefi URL: ${value}. Expected https://immunefi.com/bug-bounty/{program}/`,
    );
  }
  const programId = match[1].toLowerCase();
  return {
    programId,
    programUrl: `https://immunefi.com/bug-bounty/${programId}/`,
  };
}

async function responseTextBounded(response: Response, maxBytes: number): Promise<string> {
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const reader = response.body?.getReader();
  if (reader) {
    const chunks: Buffer[] = [];
    let bytes = 0;
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      if (bytes > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new Error(`response exceeds ${maxBytes} bytes`);
      }
      chunks.push(Buffer.from(chunk.value));
    }
    return Buffer.concat(chunks).toString('utf8');
  }
  const fallback = typeof response.text === 'function'
    ? await response.text()
    : JSON.stringify(await response.json());
  if (Buffer.byteLength(fallback) > maxBytes) {
    throw new Error(`response exceeds ${maxBytes} bytes`);
  }
  return fallback;
}

async function fetchOfficialText(
  url: string,
  maxBytes: number,
  signal?: AbortSignal,
): Promise<string> {
  const timeout = new AbortController();
  const timer = setTimeout(
    () => timeout.abort(new Error(`fetch timed out after ${FETCH_TIMEOUT_MS}ms`)),
    FETCH_TIMEOUT_MS,
  );
  try {
    const response = await fetch(url, {
      signal: combineAbortSignals(signal, timeout.signal),
      redirect: 'error',
    });
    return await responseTextBounded(response, maxBytes);
  } catch (error) {
    if (isAuditCancellation(error, signal)) throwIfAuditCancelled(signal);
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

function parseAssets(value: unknown): ImmunefiProgramAsset[] {
  if (!Array.isArray(value)) {
    throw new Error('Official Immunefi assets payload is not an array');
  }
  return value.map((item, index) => {
    if (
      !isRecord(item) || typeof item.type !== 'string' ||
      typeof item.description !== 'string' ||
      (item.id !== undefined && typeof item.id !== 'string') ||
      (item.url !== undefined && item.url !== null && typeof item.url !== 'string') ||
      (item.isPrimacyOfImpact !== undefined && typeof item.isPrimacyOfImpact !== 'boolean')
    ) {
      throw new Error(`Official Immunefi asset ${index} has an invalid shape`);
    }
    return {
      ...(typeof item.id === 'string' ? { id: item.id } : {}),
      type: item.type,
      ...(optionalString(item.url) ? { url: optionalString(item.url) } : {}),
      description: item.description.trim(),
      ...(typeof item.isPrimacyOfImpact === 'boolean'
        ? { isPrimacyOfImpact: item.isPrimacyOfImpact }
        : {}),
      contractNames: [],
    };
  });
}

export async function fetchOfficialImmunefiAssets(
  immunefiUrl: string,
  signal?: AbortSignal,
): Promise<{ assets: ImmunefiProgramAsset[]; url: string; sha256: string }> {
  const { programId } = parseImmunefiProgramUrl(immunefiUrl);
  const url = `https://immunefi.com/api/programs/${encodeURIComponent(programId)}/assets`;
  const raw = await fetchOfficialText(url, MAX_ASSETS_BYTES, signal);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error(
      `Official Immunefi assets payload is malformed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const assets = parseAssets(parsed);
  if (assets.filter((asset) => asset.type === 'smart_contract').length === 0) {
    throw new Error(`Official Immunefi program '${programId}' declares no smart-contract assets`);
  }
  return { assets, url, sha256: sha256(raw) };
}

function extractNextFlightStream(html: string): string {
  let stream = '';
  for (const match of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/giu)) {
    const call = /^\s*self\.__next_f\.push\((.*)\)\s*;?\s*$/su.exec(match[1]);
    if (!call) continue;
    try {
      const tuple = JSON.parse(call[1]) as unknown;
      if (Array.isArray(tuple) && typeof tuple[1] === 'string') stream += tuple[1];
    } catch {
      // Ignore unrelated scripts and incomplete bootstrap records.
    }
  }
  if (!stream) throw new Error('Official Immunefi page contains no React Flight data');
  return stream;
}

function parseFlightRecords(stream: string): Map<string, string> {
  const input = Buffer.from(stream, 'utf8');
  const records = new Map<string, string>();
  let offset = 0;
  while (offset < input.length) {
    const newline = input.indexOf(0x0a, offset);
    const colon = input.indexOf(0x3a, offset);
    if (colon < 0) break;
    if (newline >= 0 && newline < colon) {
      offset = newline + 1;
      continue;
    }
    const id = input.subarray(offset, colon).toString('ascii');
    if (!/^[0-9a-f]+$/iu.test(id)) {
      offset = newline < 0 ? input.length : newline + 1;
      continue;
    }
    const payloadOffset = colon + 1;
    if (input[payloadOffset] === 0x54) {
      const comma = input.indexOf(0x2c, payloadOffset + 1);
      if (comma < 0) throw new Error('Malformed Immunefi Flight text record');
      const lengthText = input.subarray(payloadOffset + 1, comma).toString('ascii');
      if (!/^[0-9a-f]+$/iu.test(lengthText)) {
        throw new Error('Malformed Immunefi Flight text length');
      }
      const length = Number.parseInt(lengthText, 16);
      const start = comma + 1;
      const end = start + length;
      if (!Number.isSafeInteger(length) || end > input.length) {
        throw new Error('Truncated Immunefi Flight text record');
      }
      records.set(id.toLowerCase(), input.subarray(start, end).toString('utf8'));
      offset = end + (input[end] === 0x0a ? 1 : 0);
      continue;
    }
    const end = newline < 0 ? input.length : newline;
    records.set(id.toLowerCase(), input.subarray(payloadOffset, end).toString('utf8'));
    offset = end + 1;
  }
  return records;
}

function findProgramObject(
  records: ReadonlyMap<string, string>,
  programId: string,
): Record<string, unknown> {
  let found: Record<string, unknown> | undefined;
  const visit = (value: unknown): void => {
    if (found || !value || typeof value !== 'object') return;
    if (Array.isArray(value)) {
      for (const child of value) visit(child);
      return;
    }
    const record = value as Record<string, unknown>;
    if (
      String(record.slug ?? '').toLowerCase() === programId &&
      Array.isArray(record.assets) &&
      Array.isArray(record.programImpacts ?? record.impacts)
    ) {
      found = record;
      return;
    }
    for (const child of Object.values(record)) visit(child);
  };
  for (const payload of records.values()) {
    if (found) break;
    try {
      visit(JSON.parse(payload));
    } catch {
      // Module records are not JSON model data.
    }
  }
  if (!found) {
    throw new Error(`Official Immunefi page did not contain program data for '${programId}'`);
  }
  return found;
}

function resolveFlightText(value: unknown, records: ReadonlyMap<string, string>): string {
  if (typeof value !== 'string') return '';
  const reference = /^\$([0-9a-f]+)$/iu.exec(value);
  if (!reference) return value;
  const resolved = records.get(reference[1].toLowerCase());
  if (resolved === undefined) {
    throw new Error(`Official Immunefi page contains unresolved text reference ${value}`);
  }
  return resolved;
}

function parseImpacts(
  value: unknown,
  records: ReadonlyMap<string, string>,
): ImmunefiProgramImpact[] {
  if (!Array.isArray(value)) return [];
  return value.map((item, index) => {
    if (!isRecord(item)) throw new Error(`Official Immunefi impact ${index} has an invalid shape`);
    const assetType = optionalString(item.assetType ?? item.type);
    const severity = optionalString(item.severity);
    const description = resolveFlightText(item.description ?? item.title, records).trim();
    if (!assetType || !severity || !description) {
      throw new Error(`Official Immunefi impact ${index} is missing required fields`);
    }
    const id = optionalNumber(item.id);
    return {
      ...(id === undefined ? {} : { id }),
      assetType,
      severity,
      description,
      ...(typeof item.isEligibleForRewardByImpact === 'boolean'
        ? { isEligibleForRewardByImpact: item.isEligibleForRewardByImpact }
        : {}),
    };
  });
}

function parseRewards(value: unknown): ImmunefiProgramReward[] {
  if (!Array.isArray(value)) return [];
  return value.map((item, index) => {
    if (!isRecord(item)) throw new Error(`Official Immunefi reward ${index} has an invalid shape`);
    const assetType = optionalString(item.assetType);
    const severity = optionalString(item.severity);
    if (!assetType || !severity) {
      throw new Error(`Official Immunefi reward ${index} is missing required fields`);
    }
    const id = optionalNumber(item.id);
    const minReward = optionalNumber(item.minReward);
    const maxReward = optionalNumber(item.maxReward);
    const rewardCalculationPercentage = optionalNumber(item.rewardCalculationPercentage);
    const rewardModel = optionalString(item.rewardModel);
    const primacy = optionalString(item.primacy);
    return {
      ...(id === undefined ? {} : { id }),
      assetType,
      severity,
      ...(minReward === undefined ? {} : { minReward }),
      ...(maxReward === undefined ? {} : { maxReward }),
      ...(rewardModel ? { rewardModel } : {}),
      ...(rewardCalculationPercentage === undefined ? {} : { rewardCalculationPercentage }),
      ...(primacy ? { primacy } : {}),
    };
  });
}

function parseKnownIssues(
  value: unknown,
  records: ReadonlyMap<string, string>,
): ImmunefiKnownIssue[] {
  if (!Array.isArray(value)) return [];
  return value.map((item, index) => {
    if (!isRecord(item)) throw new Error(`Official Immunefi known issue ${index} has an invalid shape`);
    const description = resolveFlightText(item.description, records).trim();
    if (!description) throw new Error(`Official Immunefi known issue ${index} has no description`);
    const id = optionalNumber(item.id);
    const link = optionalString(item.link);
    const lastUpdatedAt = optionalString(item.lastUpdatedAt);
    const relatedImpactInScope = optionalString(item.relatedImpactInScope);
    return {
      ...(id === undefined ? {} : { id }),
      description,
      ...(link ? { link } : {}),
      ...(lastUpdatedAt ? { lastUpdatedAt } : {}),
      ...(relatedImpactInScope ? { relatedImpactInScope } : {}),
    };
  });
}

function comparableAsset(asset: ImmunefiProgramAsset): string {
  return JSON.stringify([
    asset.id ?? '',
    asset.type,
    asset.url ?? '',
    asset.description,
    asset.isPrimacyOfImpact ?? null,
  ]);
}

export function parseOfficialImmunefiProgramPage(
  html: string,
  programId: string,
): Omit<ImmunefiProgramPolicy, 'programUrl' | 'acquiredAt' | 'sources'> {
  const records = parseFlightRecords(extractNextFlightStream(html));
  const program = findProgramObject(records, programId);
  const assets = parseAssets(program.assets);
  const impacts = parseImpacts(program.programImpacts ?? program.impacts, records)
    .filter((impact) => impact.assetType === 'smart_contract');
  const rewards = parseRewards(program.programRewards ?? program.rewards)
    .filter((reward) => reward.assetType === 'smart_contract');
  if (assets.filter((asset) => asset.type === 'smart_contract').length === 0) {
    throw new Error(`Official Immunefi program '${programId}' declares no smart-contract assets`);
  }
  if (impacts.length === 0) {
    throw new Error(`Official Immunefi program '${programId}' declares no smart-contract impacts`);
  }
  const customProhibitedActivities = Array.isArray(program.customProhibitedActivities)
    ? program.customProhibitedActivities.flatMap((item) => {
        const activity = resolveFlightText(item, records).trim();
        return activity ? [activity] : [];
      })
    : [];
  const updatedDate = optionalString(program.updatedDate);
  const proofOfConceptType = optionalString(program.proofOfConceptType);
  const primacy = optionalString(program.primacy);
  const maxBounty = optionalNumber(program.maxBounty);
  return {
    programId,
    ...(updatedDate ? { updatedDate } : {}),
    ...(proofOfConceptType ? { proofOfConceptType } : {}),
    ...(primacy ? { primacy } : {}),
    ...(maxBounty === undefined ? {} : { maxBounty }),
    assets,
    impacts,
    rewards,
    exclusions: {
      programId,
      knownIssues: parseKnownIssues(program.knownIssues, records),
      customOutOfScopeInformation: resolveFlightText(
        program.customOutOfScopeInformation,
        records,
      ),
      defaultOutOfScopeSmartContract: resolveFlightText(
        program.defaultOutOfScopeSmartContract,
        records,
      ),
      customProhibitedActivities,
    },
    prohibitedActivities: resolveFlightText(
      program.prohibitedActivites ?? program.defaultProhibitedActivities,
      records,
    ),
    feasibilityLimitations: resolveFlightText(
      program.feasibilityLimitations ?? program.defaultFeasibilityLimitations,
      records,
    ),
  };
}

export async function fetchImmunefiProgramPolicy(
  immunefiUrl: string,
  signal?: AbortSignal,
): Promise<ImmunefiProgramPolicy> {
  const { programId, programUrl } = parseImmunefiProgramUrl(immunefiUrl);
  const assetsUrl = `https://immunefi.com/api/programs/${encodeURIComponent(programId)}/assets`;
  const scopeUrl = `${programUrl}scope/`;
  const [assetsRaw, scopeHtml] = await Promise.all([
    fetchOfficialText(assetsUrl, MAX_ASSETS_BYTES, signal),
    fetchOfficialText(scopeUrl, MAX_PROGRAM_PAGE_BYTES, signal),
  ]);
  let assetsPayload: unknown;
  try {
    assetsPayload = JSON.parse(assetsRaw);
  } catch (error) {
    throw new Error(
      `Official Immunefi assets payload is malformed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  const assets = parseAssets(assetsPayload);
  const page = parseOfficialImmunefiProgramPage(scopeHtml, programId);
  const apiAssetSet = assets.map(comparableAsset).sort();
  const pageAssetSet = page.assets.map(comparableAsset).sort();
  if (JSON.stringify(apiAssetSet) !== JSON.stringify(pageAssetSet)) {
    throw new Error('Official Immunefi asset API and scope page disagree; refusing a partial scope');
  }
  return {
    ...page,
    programUrl,
    acquiredAt: new Date().toISOString(),
    sources: {
      assetsUrl,
      assetsSha256: sha256(assetsRaw),
      scopeUrl,
      scopeSha256: sha256(scopeHtml),
    },
  };
}
