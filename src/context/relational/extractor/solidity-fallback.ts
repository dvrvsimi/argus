import type { ControlSummary, RelationalGraph, RelationalNode } from '../../../types/index.js';
import { emptyGraph } from './graph-core.js';
import { parseBodyLineForCallsAndState } from './solidity-body-parser.js';
import {
  countBracesInLine,
  extractReceiverTypeKey,
  extractModifiers,
  extractReferenceTypeFromDeclaration,
  extractRolesFromModifiers,
  findOpenBraceAfter,
  inFunctionBody,
  parseDeclarationFromOpenParen,
  parseParamTypes,
  seedMemberType,
  splitParamsAtDepth0,
  stripBlockComments,
  stripLineComment,
  type ContractFrame,
  type FunctionFrame,
} from './solidity-parser-shared.js';

function entryControlForFunction(visibility: RelationalNode['visibility'], modifiers: string[]): ControlSummary {
  const modifierText = modifiers.join(' ').toLowerCase();
  if (/(onlyowner|owner|admin|govern|operator|guardian|manager|role|auth)/.test(modifierText)) {
    return { actor: 'owner-admin', strength: 'gated', reason: 'function has authority-shaped modifier' };
  }
  if (visibility === 'public' || visibility === 'external' || visibility === 'unknown') {
    return { actor: 'attacker', strength: 'direct', reason: `${visibility ?? 'unknown'} entrypoint parameter` };
  }
  return { actor: 'protocol', strength: 'bounded', reason: `${visibility ?? 'internal'} function parameter` };
}

export function fallbackExtract(filePath: string, source: string): RelationalGraph {
  const graph = emptyGraph('fallback');
  const lines = source.split('\n');
  const cleanedLines = stripBlockComments(source).split('\n');

  const contractStack: ContractFrame[] = [];
  let braceDepth = 0;

  const functionStack: FunctionFrame[] = [];
  const structStack: Array<{
    name: string;
    startBraceDepth: number;
    bodyOpened: boolean;
    fields: Map<string, string>;
  }> = [];
  const structTypes = new Map<string, Map<string, string>>();
  const stateVarsByContract = new Map<string, Set<string>>();
  const allStateVarsInFile = new Set<string>();

  function topContract(): ContractFrame | null {
    return contractStack.length > 0 ? contractStack[contractStack.length - 1] : null;
  }

  function ownerKey(owner: ContractFrame | null): string {
    return owner?.name ?? '(free)';
  }

  for (let i = 0; i < cleanedLines.length; i++) {
    const rawLine = lines[i] ?? '';
    const line = stripLineComment(cleanedLines[i]);
    const lineNum = i + 1;

    const contractMatch = line.match(
      /\b(contract|library|interface)\s+([A-Z][A-Za-z0-9_]*)\b(?:\s+is\s+([^\{]+))?/,
    );
    if (contractMatch && !inFunctionBody(functionStack)) {
      const [, kind, name, baseList] = contractMatch;
      const inherits = baseList
        ? baseList
            .split(',')
            .map((base) => base.trim().replace(/\(.*\)$/, '').trim())
            .filter(Boolean)
        : [];
      const frame: ContractFrame = {
        name,
        kind: kind as ContractFrame['kind'],
        inherits,
        startBraceDepth: braceDepth,
        bodyDepth: 0,
        bodyOpened: line.includes('{'),
      };
      contractStack.push(frame);
      const id = `${filePath}::${name}`;
      const node: RelationalNode = {
        id,
        file: filePath,
        contract: name,
        name,
        kind: 'contract',
        contractType: kind as RelationalNode['contractType'],
        line: lineNum,
        sourceRange: {
          startLine: lineNum,
          endLine: lineNum,
          extractor: 'fallback',
        },
        inherits,
        usingFor: {},
      };
      graph.nodes.set(id, node);
      if (!stateVarsByContract.has(name)) stateVarsByContract.set(name, new Set());
      for (const base of inherits) {
        graph.edges.push({ from: id, to: `${filePath}::${base}`, kind: 'inherits' });
      }
    }

    const funcStartMatch =
      line.match(/\bfunction\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(/) ??
      line.match(/\b(constructor|receive|fallback)\s*\(/);
    if (funcStartMatch && !inFunctionBody(functionStack)) {
      const owner = topContract();
      const fname = funcStartMatch[1];
      const openParenAbs = funcStartMatch.index! + funcStartMatch[0].length - 1;
      const parsed = parseDeclarationFromOpenParen(cleanedLines, i, openParenAbs);
      if (parsed) {
        const { paramList, headerEndIdx, fullHeader } = parsed;
        const sigParams = parseParamTypes(paramList);
        const signature = `${fname}(${sigParams.join(',')})`;
        const id = `${filePath}::${ownerKey(owner)}::${signature}`;
        const visibility: RelationalNode['visibility'] = /\bpublic\b/.test(fullHeader)
          ? 'public'
          : /\bexternal\b/.test(fullHeader)
            ? 'external'
            : /\bprivate\b/.test(fullHeader)
              ? 'private'
              : /\binternal\b/.test(fullHeader)
                ? 'internal'
                : owner
                  ? 'internal'
                  : 'unknown';
        const mutability = /\bview\b/.test(fullHeader)
          ? 'view'
          : /\bpure\b/.test(fullHeader)
            ? 'pure'
            : /\bpayable\b/.test(fullHeader)
              ? 'payable'
              : undefined;
        const modifiers = extractModifiers(fullHeader);
        const returnTypes = extractReturnTypes(fullHeader);
        const node: RelationalNode = {
          id,
          file: filePath,
          contract: owner?.name ?? null,
          name: fname,
          kind: 'function',
          line: lineNum,
          sourceRange: {
            startLine: lineNum,
            endLine: lineNum,
            extractor: 'fallback',
          },
          signature,
          returnTypes,
          visibility,
          mutability,
          modifiers,
          roles: extractRolesFromModifiers(modifiers),
          reads: [],
          writes: [],
          calls: [],
          arithmeticOps: 0,
          hasLowLevelCall: false,
          requires: [],
          temporalOrdering: [],
        };
        graph.nodes.set(id, node);
        for (const modifier of modifiers) {
          graph.edges.push({ from: id, to: modifier, kind: 'modifies' });
        }

        const seededMemoryLocals = new Set<string>();
        const seededLocals = new Set<string>();
        const seededStoragePointers = new Map<string, string>();
        const seededMemberTypes = new Map<string, string>();
        const seededParamControls = new Map<string, ControlSummary>();
        const seededLocalControls = new Map<string, ControlSummary>();
        const entryControl = entryControlForFunction(visibility, modifiers);
        for (const param of splitParamsAtDepth0(paramList)) {
          const storageMatch = param.match(/\bstorage\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/);
          if (storageMatch) {
            seededStoragePointers.set(storageMatch[1], storageMatch[1]);
            continue;
          }
          const memMatch = param.match(/\b(?:memory|calldata)\s+([A-Za-z_][A-Za-z0-9_]*)\s*$/);
          if (memMatch) seededMemoryLocals.add(memMatch[1]);
          const nameMatch = param.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*$/);
          if (nameMatch) {
            const paramName = nameMatch[1];
            seededLocals.add(paramName);
            seededParamControls.set(paramName, entryControl);
            seededLocalControls.set(paramName, entryControl);
            node.controlFacts ??= [];
            node.controlFacts.push({
              ...entryControl,
              subject: paramName,
              subjectKind: 'param',
              line: lineNum,
            });
            const memberType = extractReferenceTypeFromDeclaration(param) ?? extractReceiverTypeKey(param);
            if (memberType) seedMemberType(seededMemberTypes, paramName, memberType, structTypes);
          }
        }

        const openBraceLineIdx = findOpenBraceAfter(cleanedLines, headerEndIdx);
        if (openBraceLineIdx >= 0) {
          const frame: FunctionFrame = {
            node,
            startBraceDepth: braceDepth + 1,
            bodyLines: [],
            headerLine: lineNum,
            headerEndLineIdx: openBraceLineIdx,
            bodyOpened: openBraceLineIdx === i,
            storagePointers: seededStoragePointers,
            memoryLocals: seededMemoryLocals,
            memberTypes: seededMemberTypes,
            paramControls: seededParamControls,
            localControls: seededLocalControls,
            structTypes,
            locals: seededLocals,
            contractKind: owner?.kind ?? 'contract',
            passesMemoryCount: 0,
          };
          if (seededMemberTypes.size > 0) {
            node.memberTypes = Object.fromEntries(seededMemberTypes);
          }
          functionStack.push(frame);
        }
      }
    }

    const modMatch = line.match(/\bmodifier\s+([a-zA-Z_][a-zA-Z0-9_]*)\s*\(?([^)]*)\)?/);
    if (modMatch && contractStack.length > 0) {
      const [, mname] = modMatch;
      const owner = topContract()!;
      const id = `${filePath}::${owner.name}::modifier::${mname}`;
      graph.nodes.set(id, {
        id,
        file: filePath,
        contract: owner.name,
        name: mname,
        kind: 'modifier',
        line: lineNum,
        sourceRange: {
          startLine: lineNum,
          endLine: lineNum,
          extractor: 'fallback',
        },
      });
    }

    const evtMatch = line.match(/\bevent\s+([A-Z][A-Za-z0-9_]*)\s*\(/);
    if (evtMatch && contractStack.length > 0) {
      const [, ename] = evtMatch;
      const owner = topContract()!;
      const id = `${filePath}::${owner.name}::event::${ename}`;
      graph.nodes.set(id, {
        id,
        file: filePath,
        contract: owner.name,
        name: ename,
        kind: 'event',
        line: lineNum,
        sourceRange: {
          startLine: lineNum,
          endLine: lineNum,
          extractor: 'fallback',
        },
      });
    }

    const usingMatch = line.match(/\busing\s+([A-Z][A-Za-z0-9_.]*)\s+for\s+([^;]+);/);
    if (usingMatch && contractStack.length > 0 && functionStack.length === 0) {
      const [, libraryName, typeSpec] = usingMatch;
      const owner = topContract();
      if (owner) {
        const contractNode = graph.nodes.get(`${filePath}::${owner.name}`);
        if (contractNode) {
          const typeKey = extractReceiverTypeKey(typeSpec.trim());
          if (typeKey) {
            const usingFor = contractNode.usingFor ?? {};
            const libs = new Set(usingFor[typeKey] ?? []);
            libs.add(libraryName);
            contractNode.usingFor = {
              ...usingFor,
              [typeKey]: [...libs],
            };
          }
        }
      }
    }

    const structMatch = line.match(/\bstruct\s+([A-Z][A-Za-z0-9_]*)\s*\{/);
    if (structMatch && !inFunctionBody(functionStack)) {
      structStack.push({
        name: structMatch[1],
        startBraceDepth: braceDepth,
        bodyOpened: line.includes('{'),
        fields: new Map<string, string>(),
      });
    }

    const activeStruct = structStack.length > 0 ? structStack[structStack.length - 1] : null;
    if (activeStruct && functionStack.length === 0) {
      const fieldMatch = line.match(
        /^\s*((?:mapping\s*\([^\)]+\)|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?(?:\[\])?))(?:\s+(?:memory|calldata|storage|indexed))?\s+([A-Za-z_][A-Za-z0-9_]*)\s*;/,
      );
      if (fieldMatch) {
        const [, declType, fieldName] = fieldMatch;
        const memberType =
          extractReferenceTypeFromDeclaration(`${declType} ${fieldName}`) ??
          extractReceiverTypeKey(`${declType} ${fieldName}`);
        if (memberType) activeStruct.fields.set(fieldName, memberType);
      }
    }

    if (contractStack.length > 0 && functionStack.length === 0) {
      const varMatch = parseStateVariableDeclaration(line);
      if (varMatch) {
        const { declType, name: vname } = varMatch;
        const owner = topContract()!;
        const id = `${filePath}::${owner.name}::var::${vname}`;
        if (!graph.nodes.has(id)) {
          const variableNode: RelationalNode = {
            id,
            file: filePath,
            contract: owner.name,
            name: vname,
            kind: 'variable',
            declType,
            line: lineNum,
            sourceRange: {
              startLine: lineNum,
              endLine: lineNum,
              extractor: 'fallback',
            },
          };
          const memberType =
            extractReferenceTypeFromDeclaration(`${declType} ${vname}`) ??
            extractReceiverTypeKey(`${declType} ${vname}`);
          if (memberType) {
            const variableMemberTypes = new Map<string, string>();
            seedMemberType(variableMemberTypes, vname, memberType, structTypes);
            if (variableMemberTypes.size > 0) {
              variableNode.memberTypes = Object.fromEntries(variableMemberTypes);
            }
          }
          graph.nodes.set(id, variableNode);
        }
        stateVarsByContract.get(owner.name)?.add(vname);
        allStateVarsInFile.add(vname);
      }
    }

    const activeFrame = functionStack.length > 0 ? functionStack[functionStack.length - 1] : null;
    if (activeFrame) {
      let bodyContent: string | null = null;
      if (i > activeFrame.headerEndLineIdx) {
        bodyContent = line;
      } else if (i === activeFrame.headerEndLineIdx) {
        const braceIdx = line.indexOf('{');
        if (braceIdx >= 0) bodyContent = line.slice(braceIdx + 1);
      }
      if (bodyContent !== null && bodyContent.trim().length > 0) {
        activeFrame.bodyLines.push(rawLine);
        for (const statement of completeBodyStatements(activeFrame, bodyContent, lineNum)) {
          parseBodyLineForCallsAndState(statement.text, statement.line, activeFrame, graph, allStateVarsInFile);
        }
      }
    }

    const openCount = countBracesInLine(line, 'open');
    const closeCount = countBracesInLine(line, 'close');
    braceDepth += openCount - closeCount;

    if (openCount > 0 && contractStack.length > 0) {
      const top = contractStack[contractStack.length - 1];
      if (!top.bodyOpened) top.bodyOpened = true;
    }
    if (openCount > 0 && functionStack.length > 0) {
      const top = functionStack[functionStack.length - 1];
      if (!top.bodyOpened) top.bodyOpened = true;
    }
    if (openCount > 0 && structStack.length > 0) {
      const top = structStack[structStack.length - 1];
      if (!top.bodyOpened) top.bodyOpened = true;
    }

    while (
      functionStack.length > 0 &&
      functionStack[functionStack.length - 1].bodyOpened &&
      braceDepth < functionStack[functionStack.length - 1].startBraceDepth
    ) {
      const completed = functionStack.pop()!;
      completed.node.sourceRange = {
        ...(completed.node.sourceRange ?? {
          startLine: completed.headerLine,
          endLine: lineNum,
          extractor: 'fallback' as const,
        }),
        endLine: Math.max(lineNum, completed.headerLine),
      };
    }
    while (
      structStack.length > 0 &&
      structStack[structStack.length - 1].bodyOpened &&
      braceDepth <= structStack[structStack.length - 1].startBraceDepth
    ) {
      const completed = structStack.pop()!;
      structTypes.set(completed.name, completed.fields);
      graph.structTypes ??= {};
      graph.structTypes[completed.name] = Object.fromEntries(completed.fields);
    }
    while (
      contractStack.length > 0 &&
      contractStack[contractStack.length - 1].bodyOpened &&
      braceDepth <= contractStack[contractStack.length - 1].startBraceDepth
    ) {
      const completed = contractStack.pop()!;
      const contractNode = graph.nodes.get(`${filePath}::${completed.name}`);
      if (contractNode) {
        contractNode.sourceRange = {
          ...(contractNode.sourceRange ?? {
            startLine: contractNode.line ?? lineNum,
            endLine: lineNum,
            extractor: 'fallback' as const,
          }),
          endLine: Math.max(lineNum, contractNode.line ?? lineNum),
        };
      }
    }
  }

  for (const node of graph.nodes.values()) {
    if (!node.memberTypes || Object.keys(node.memberTypes).length === 0) continue;
    const expanded = new Map<string, string>(Object.entries(node.memberTypes));
    for (const [memberKey, memberType] of Object.entries(node.memberTypes)) {
      seedMemberType(expanded, memberKey, memberType, structTypes);
    }
    node.memberTypes = Object.fromEntries(expanded);
  }

  return graph;
}

function extractReturnTypes(header: string): string[] | undefined {
  const returnsIdx = header.search(/\breturns\b/);
  if (returnsIdx < 0) return undefined;
  const openIdx = header.indexOf('(', returnsIdx);
  if (openIdx < 0) return undefined;
  let depth = 0;
  let closeIdx = -1;
  for (let idx = openIdx; idx < header.length; idx++) {
    const ch = header[idx];
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) {
        closeIdx = idx;
        break;
      }
    }
  }
  if (closeIdx <= openIdx) return undefined;
  const returnList = header.slice(openIdx + 1, closeIdx);
  const returnTypes = splitParamsAtDepth0(returnList)
    .map((part) => extractReferenceTypeFromDeclaration(`${part} __ret`) ?? extractReceiverTypeKey(part))
    .filter((type): type is string => Boolean(type));
  return returnTypes.length > 0 ? [...new Set(returnTypes)] : undefined;
}

function parseStateVariableDeclaration(line: string): { declType: string; name: string } | null {
  const trimmed = line.trim();
  if (!trimmed || !/[;=]/.test(trimmed)) return null;
  if (/^(function|modifier|event|error|struct|enum|using)\b/.test(trimmed)) return null;
  const semicolonIdx = trimmed.indexOf(';');
  const assignmentIdx = trimmed.search(/(?<![<>=!])=(?![=>])/);
  const endIdx = [semicolonIdx, assignmentIdx].filter((idx) => idx >= 0).sort((a, b) => a - b)[0] ?? trimmed.length;
  const declaration = trimmed.slice(0, endIdx).trim();
  if (!declaration) return null;
  const tokens = declaration.match(/mapping\s*\((?:[^()]|\([^()]*\))*\)(?:\s*\[[^\]]*\])*|[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?(?:\s+payable)?(?:\s*\[[^\]]*\])*/g) ?? [];
  if (tokens.length < 2) return null;
  const name = tokens[tokens.length - 1];
  if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) return null;
  const modifierSet = new Set(['public', 'private', 'internal', 'external', 'immutable', 'constant', 'override', 'virtual', 'payable']);
  const typeTokens = tokens.slice(0, -1).filter((token) => !modifierSet.has(token));
  if (typeTokens.length === 0) return null;
  return { declType: typeTokens.join(' '), name };
}

function completeBodyStatements(
  frame: FunctionFrame,
  bodyContent: string,
  lineNum: number,
): Array<{ text: string; line: number }> {
  const parts: Array<{ text: string; line: number }> = [];
  const trimmed = bodyContent.trim();
  if (!trimmed) return parts;
  const pending = frame.pendingStatement;
  const startLine = pending?.line ?? lineNum;
  const text = [pending?.text, trimmed].filter(Boolean).join(' ');
  const parenDepth = (pending?.parenDepth ?? 0) + parenDelta(trimmed);
  const complete = parenDepth <= 0 && /[;{}]\s*$/.test(trimmed);
  if (complete) {
    frame.pendingStatement = undefined;
    parts.push({ text, line: startLine });
  } else {
    frame.pendingStatement = { text, line: startLine, parenDepth };
  }
  return parts;
}

function parenDelta(value: string): number {
  let depth = 0;
  for (const ch of value) {
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
  }
  return depth;
}
