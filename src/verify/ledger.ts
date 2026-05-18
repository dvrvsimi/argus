import type { FileContent } from '../types/index.js';

export interface LedgerSignal {
  file: string;
  line: number;
  kind: 'asset' | 'liability' | 'settlement' | 'external-transfer';
  symbol: string;
  evidence: string;
}

export interface LedgerModel {
  assets: LedgerSignal[];
  liabilities: LedgerSignal[];
  settlements: LedgerSignal[];
  externalTransfers: LedgerSignal[];
  warnings: string[];
}

const ASSET_TERMS = /\b(balance|asset|reserve|pool|collateral|escrow|vault|principal|deposit)\w*/i;
const LIABILITY_TERMS = /\b(earning|reward|claim|share|supply|debt|liabilit|owed|pending|withdrawal|fee)\w*/i;
const SETTLEMENT_TERMS = /\b(sync|settle|accrue|update|liquidat|claim|withdraw|redeem|burn|mint)\w*/i;
const EXTERNAL_TRANSFER_TERMS = /\b(\.call\s*\{|\.transfer\s*\(|\.send\s*\(|safeTransfer\s*\(|transferFrom\s*\(|transfer\s*\()\b/i;

function symbolFromLine(line: string): string {
  const mappingMatch = line.match(/\b(?:mapping|uint\d*|int\d*|address|bytes\d*|Packed[A-Za-z0-9_]*)\s+(?:public\s+|private\s+|internal\s+|external\s+)?([A-Za-z_][A-Za-z0-9_]*)/);
  if (mappingMatch?.[1]) return mappingMatch[1];

  const assignmentMatch = line.match(/\b([A-Za-z_][A-Za-z0-9_.]*)\s*(?:\+=|-=|=)/);
  if (assignmentMatch?.[1]) return assignmentMatch[1];

  const callMatch = line.match(/\b([A-Za-z_][A-Za-z0-9_.]*)\s*\(/);
  if (callMatch?.[1]) return callMatch[1];

  return line.trim().slice(0, 80);
}

function pushSignal(
  signals: LedgerSignal[],
  file: string,
  line: number,
  kind: LedgerSignal['kind'],
  source: string,
): void {
  signals.push({
    file,
    line,
    kind,
    symbol: symbolFromLine(source),
    evidence: source.trim().slice(0, 240),
  });
}

export function extractLedgerModel(files: FileContent[]): LedgerModel {
  const assets: LedgerSignal[] = [];
  const liabilities: LedgerSignal[] = [];
  const settlements: LedgerSignal[] = [];
  const externalTransfers: LedgerSignal[] = [];

  for (const file of files) {
    if (!/\.(sol|rs|vy)$/i.test(file.path)) continue;
    const lines = file.content.split('\n');
    for (let index = 0; index < lines.length; index++) {
      const line = lines[index];
      const lineNo = index + 1;
      if (ASSET_TERMS.test(line)) pushSignal(assets, file.path, lineNo, 'asset', line);
      if (LIABILITY_TERMS.test(line)) pushSignal(liabilities, file.path, lineNo, 'liability', line);
      if (SETTLEMENT_TERMS.test(line)) pushSignal(settlements, file.path, lineNo, 'settlement', line);
      if (EXTERNAL_TRANSFER_TERMS.test(line)) pushSignal(externalTransfers, file.path, lineNo, 'external-transfer', line);
    }
  }

  const warnings: string[] = [];
  const hasLiabilities = liabilities.length > 0;
  const hasExternalTransfers = externalTransfers.length > 0;
  const hasSettlement = settlements.length > 0;

  if (hasLiabilities && hasExternalTransfers && !hasSettlement) {
    warnings.push('Liability-like state and external transfers exist, but no obvious settlement/accrual function was detected in the loaded scope.');
  }
  if (hasLiabilities && assets.length === 0) {
    warnings.push('Liability-like state exists without an obvious asset/reserve signal in loaded implementation files.');
  }
  if (hasSettlement && hasExternalTransfers) {
    warnings.push('Settlement/accrual paths and external transfers coexist; findings touching these paths should prove asset coverage after settlement.');
  }

  return {
    assets: assets.slice(0, 80),
    liabilities: liabilities.slice(0, 80),
    settlements: settlements.slice(0, 80),
    externalTransfers: externalTransfers.slice(0, 80),
    warnings,
  };
}

export function formatLedgerModel(model: LedgerModel): string {
  const sections = [
    ['assets', model.assets],
    ['liabilities', model.liabilities],
    ['settlements', model.settlements],
    ['external_transfers', model.externalTransfers],
  ] as const;

  const lines: string[] = [];
  for (const [name, signals] of sections) {
    lines.push(`${name}:`);
    for (const signal of signals.slice(0, 20)) {
      lines.push(`- ${signal.file}:${signal.line} ${signal.symbol} :: ${signal.evidence}`);
    }
    if (signals.length > 20) lines.push(`- ... ${signals.length - 20} more`);
  }
  if (model.warnings.length > 0) {
    lines.push('warnings:');
    for (const warning of model.warnings) lines.push(`- ${warning}`);
  }
  return lines.join('\n');
}
