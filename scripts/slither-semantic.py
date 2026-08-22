#!/usr/bin/env python3
"""
Slither semantic extractor for Argus relational discovery.

This emits a compact, advisory semantic artifact. It deliberately does not
claim exploitability; downstream detectors use these facts to widen source-
grounded discovery and to create proof obligations.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
from datetime import datetime, timezone
from importlib.metadata import version
from typing import Any

try:
    from slither.slither import Slither
    from slither.core.cfg.node import NodeType
    from slither.analyses.data_dependency.data_dependency import is_dependent
    from slither.slithir.operations import (
        HighLevelCall,
        InternalCall,
        LibraryCall,
        LowLevelCall,
        Send,
        Transfer,
    )
except Exception as import_error:  # noqa: BLE001
    print(
        json.dumps(
            {
                "error": "slither-not-installed",
                "detail": str(import_error),
                "hint": "Install with: pipx install slither-analyzer",
            }
        ),
        file=sys.stderr,
    )
    sys.exit(3)


SCHEMA_VERSION = "1.0"
VALUE_METHODS = {
    "transferfrom": "transferFrom",
    "safetransferfrom": "transferFrom",
    "transfer": "transfer",
    "safetransfer": "transfer",
    "mint": "mint",
    "burn": "burn",
    "wrap": "wrap",
    "unwrap": "unwrap",
    "deposit": "deposit",
    "withdraw": "withdraw",
    "redeem": "redeem",
}


def stringify(value: Any) -> str:
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:  # noqa: BLE001
        return repr(value)


def slither_version() -> str:
    try:
        return version("slither-analyzer")
    except Exception:  # noqa: BLE001
        return "unknown"


def posix_path(path: str) -> str:
    return path.replace("\\", "/")


def relative_to_repo(repo_path: str, path: str) -> str:
    normalized = posix_path(path)
    repo_normalized = posix_path(os.path.abspath(repo_path))
    if os.path.isabs(path):
        abs_normalized = posix_path(os.path.abspath(path))
        if abs_normalized.startswith(repo_normalized + "/"):
            return abs_normalized[len(repo_normalized) + 1 :]
    return normalized


def source_range(repo_path: str, obj: Any) -> dict[str, Any] | None:
    mapping = getattr(obj, "source_mapping", None)
    if mapping is None:
        return None
    filename_obj = getattr(mapping, "filename", None)
    filename = (
        getattr(filename_obj, "relative", None)
        or getattr(filename_obj, "absolute", None)
        or getattr(mapping, "filename_used", None)
        or ""
    )
    relative_file = relative_to_repo(repo_path, stringify(filename))
    lines = list(getattr(mapping, "lines", None) or [])
    start = getattr(mapping, "start", None)
    length = getattr(mapping, "length", None)
    start_column = (
        getattr(mapping, "start_column", None)
        or getattr(mapping, "starting_column", None)
        or getattr(mapping, "column", None)
    )
    end_column = (
        getattr(mapping, "end_column", None)
        or getattr(mapping, "ending_column", None)
    )
    columns = list(getattr(mapping, "columns", None) or [])
    if columns:
        start_column = start_column or columns[0]
        end_column = end_column or columns[-1]
    if not relative_file and not lines:
        return None
    start_line = int(lines[0]) if lines else 1
    end_line = int(lines[-1]) if lines else start_line
    result: dict[str, Any] = {
        "file": relative_file,
        "startLine": start_line,
        "endLine": max(start_line, end_line),
        "extractor": "slither",
    }
    if isinstance(start, int) and start >= 0:
        result["startOffset"] = start
    if isinstance(length, int) and length >= 0:
        result["length"] = length
    if isinstance(start_column, int) and start_column >= 0:
        result["startColumn"] = start_column
    if isinstance(end_column, int) and end_column >= 0:
        result["endColumn"] = end_column
    return result


def line_of(range_obj: dict[str, Any] | None) -> int | None:
    if not range_obj:
        return None
    line = range_obj.get("startLine")
    return int(line) if isinstance(line, int) else None


def matches_scope(path: str, scope_files: set[str], scope_globs: list[str]) -> bool:
    normalized = posix_path(path)
    if scope_files and normalized not in scope_files:
        return False
    if scope_globs and not any(fnmatch.fnmatch(normalized, pattern) for pattern in scope_globs):
        return False
    return True


def function_signature(function: Any) -> str:
    full_name = getattr(function, "full_name", None)
    if full_name:
        return stringify(full_name)
    parameters = []
    for parameter in getattr(function, "parameters", None) or []:
        parameters.append(stringify(getattr(parameter, "type", "")))
    return f"{getattr(function, 'name', '<unknown>')}({','.join(parameters)})"


def variable_names(values: Any) -> list[str]:
    output: list[str] = []
    for value in values or []:
        name = getattr(value, "name", None)
        output.append(stringify(name if name is not None else value))
    return sorted({item for item in output if item})


def operation_reads(operation: Any) -> list[str]:
    reads = getattr(operation, "read", None)
    if callable(reads):
        try:
            reads = reads()
        except Exception:  # noqa: BLE001
            reads = []
    return variable_names(reads or [])


def operation_lvalue(operation: Any) -> str:
    return stringify(getattr(operation, "lvalue", None))


def operation_lvalue_object(operation: Any) -> Any:
    return getattr(operation, "lvalue", None)


def call_type(operation: Any) -> str | None:
    if isinstance(operation, LibraryCall):
        return "library"
    if isinstance(operation, InternalCall):
        return "internal"
    if isinstance(operation, LowLevelCall):
        method = stringify(getattr(operation, "function_name", "")).lower()
        if method == "delegatecall":
            return "delegatecall"
        if method == "staticcall":
            return "staticcall"
        return "external"
    if isinstance(operation, (HighLevelCall, Send, Transfer)):
        return "external"
    return None


def call_receiver(operation: Any) -> str:
    destination = getattr(operation, "destination", None)
    if destination is not None:
        return stringify(destination)
    return ""


def call_method(operation: Any) -> str:
    function_name = getattr(operation, "function_name", None)
    if function_name is not None:
        return stringify(function_name)
    function_obj = getattr(operation, "function", None)
    name = getattr(function_obj, "name", None)
    if name is not None:
        return stringify(name)
    if isinstance(operation, Send):
        return "send"
    if isinstance(operation, Transfer):
        return "transfer"
    return ""


def call_args(operation: Any) -> list[str]:
    return [stringify(argument) for argument in (getattr(operation, "arguments", None) or [])]


def call_target(operation: Any) -> str:
    receiver = call_receiver(operation)
    method = call_method(operation)
    if receiver and method:
        return f"{receiver}.{method}"
    return method or receiver or stringify(operation)


def value_expression(operation: Any) -> str:
    for attr_name in ("call_value", "value"):
        value = getattr(operation, attr_name, None)
        if value is not None:
            text = stringify(value)
            if text and text != "0":
                return text
    return ""


def movement_kind(method: str, operation: Any, args: list[str] | None = None) -> str | None:
    normalized = method.lower()
    if isinstance(operation, (Send, Transfer)):
        return "native-send"
    for key, kind in VALUE_METHODS.items():
        if normalized == key:
            return kind
    if value_expression(operation):
        return "native-send"
    argument_count = len(args or [])
    if normalized in {"sendvalue", "sendeth", "transfereth"}:
        return "native-send"
    if re.match(r"^(?:safe)?transferfrom$", normalized) and argument_count >= 3:
        return "transferFrom"
    if re.match(r"^(?:safe)?transfer$", normalized) and argument_count >= 2:
        return "transfer"
    for prefix, kind in (
        ("mint", "mint"),
        ("burn", "burn"),
        ("wrap", "wrap"),
        ("unwrap", "unwrap"),
        ("deposit", "deposit"),
        ("withdraw", "withdraw"),
        ("redeem", "redeem"),
    ):
        if normalized.startswith(prefix):
            return kind
    if "fee" in normalized or "refund" in normalized:
        return "fee"
    return None


def movement_site(
    target: str,
    method: str,
    receiver: str,
    args: list[str],
    line: int | None,
    kind: str,
    arg_taint_sources: list[list[str]] | None = None,
) -> dict[str, Any]:
    site: dict[str, Any] = {
        "sink": target,
        "method": method or target,
        "kind": kind,
    }
    if receiver:
        site["receiver"] = receiver
    if args:
        site["args"] = args
    if line is not None:
        site["line"] = line

    lower = (method or target).lower()

    def argument(role: str, expression: str | None, index: int | None = None) -> dict[str, Any] | None:
        if not expression:
            return None
        evidence: dict[str, Any] = {"expression": expression, "role": role}
        taint_sources = (
            sorted(set(arg_taint_sources[index]))
            if arg_taint_sources is not None and index is not None and index < len(arg_taint_sources)
            else []
        )
        if taint_sources:
            evidence["control"] = {
                "actor": "attacker",
                "strength": "derived",
                "reason": f"SlithIR dependency from parameter(s): {', '.join(taint_sources)}",
            }
        return evidence

    if lower in {"transferfrom", "safetransferfrom"}:
        sender = argument("sender", args[0] if len(args) > 0 else None, 0)
        recipient = argument("receiver", args[1] if len(args) > 1 else None, 1)
        quantity = argument("quantity", args[2] if len(args) > 2 else None, 2)
    elif lower in {"transfer", "safetransfer"}:
        sender = None
        recipient = argument("receiver", args[0] if len(args) > 0 else None, 0)
        quantity = argument("quantity", args[1] if len(args) > 1 else None, 1)
    elif any(token in lower for token in ("mint", "deposit", "wrap", "refund", "fee", "payout", "claim")):
        sender = None
        recipient = argument("receiver", args[0] if len(args) > 0 else None, 0)
        quantity = argument("quantity", args[1] if len(args) > 1 else (args[0] if args else None), 1 if len(args) > 1 else 0)
    elif any(token in lower for token in ("burn", "withdraw", "redeem", "unwrap")):
        sender = argument("sender", args[0] if len(args) > 0 else None, 0)
        recipient = None
        quantity = argument("quantity", args[1] if len(args) > 1 else (args[0] if args else None), 1 if len(args) > 1 else 0)
    else:
        sender = None
        recipient = argument("receiver", receiver)
        quantity = None

    if sender:
        site["sender"] = sender
    if recipient:
        site["recipient"] = recipient
    if quantity:
        site["quantity"] = quantity
    return site


def guard_kind(node: Any) -> str | None:
    node_type = getattr(node, "type", None)
    expression = stringify(getattr(node, "expression", ""))
    lowered = expression.lower()
    if node_type in {getattr(NodeType, "IF", object()), getattr(NodeType, "IFLOOP", object())}:
        return "if"
    if "require" in lowered:
        return "require"
    if "assert" in lowered:
        return "assert"
    if "revert" in lowered:
        return "revert"
    return None


def taint_sources_for(value: Any, function: Any) -> list[str]:
    sources: list[str] = []
    for parameter in getattr(function, "parameters", None) or []:
        try:
            if is_dependent(value, parameter, function):
                parameter_name = stringify(getattr(parameter, "name", parameter))
                if parameter_name:
                    sources.append(parameter_name)
        except Exception:  # noqa: BLE001
            continue
    return sorted(set(sources))


def taint_sources_for_values(values: Any, function: Any) -> list[str]:
    sources: list[str] = []
    for value in values or []:
        sources.extend(taint_sources_for(value, function))
    return sorted(set(sources))


def operation_dependency_values(operation: Any, include_destination: bool = False) -> list[Any]:
    values: list[Any] = []
    reads = getattr(operation, "read", None)
    if callable(reads):
        try:
            reads = reads()
        except Exception:  # noqa: BLE001
            reads = []
    values.extend(reads or [])
    for attr_name in ("rvalue", "variable_right", "variable_left", "call_value"):
        value = getattr(operation, attr_name, None)
        if value is not None:
            values.append(value)
    values.extend(getattr(operation, "arguments", None) or [])
    if include_destination:
        destination = getattr(operation, "destination", None)
        if destination is not None:
            values.append(destination)
    return values


def operation_taint_sources(operation: Any, function: Any, include_destination: bool = False) -> list[str]:
    return taint_sources_for_values(operation_dependency_values(operation, include_destination), function)


def state_write_matches_lvalue(state_write: str, lvalue: str) -> bool:
    if state_write == lvalue:
        return True
    return (
        lvalue.startswith(state_write + "[")
        or lvalue.startswith(state_write + ".")
        or lvalue.endswith("." + state_write)
        or f".{state_write}[" in lvalue
    )


def assigned_expression(node: Any, operation: Any) -> str:
    for attr_name in ("rvalue", "variable_right"):
        value = getattr(operation, attr_name, None)
        if value is not None:
            text = stringify(value).strip()
            if text:
                return text[:160]
    expression = stringify(getattr(node, "expression", ""))
    if "=" in expression and "==" not in expression:
        return expression.split("=", 1)[1].strip().rstrip(";")[:160]
    operation_text = stringify(operation)
    if ":=" in operation_text:
        return operation_text.split(":=", 1)[1].strip()[:160]
    if "=" in operation_text and "==" not in operation_text:
        return operation_text.split("=", 1)[1].strip()[:160]
    return ""


def assignment_transition(node: Any, operation: Any, state_writes: list[str]) -> dict[str, Any] | None:
    if not state_writes:
        return None
    lvalue = operation_lvalue(operation)
    expression = stringify(getattr(node, "expression", ""))
    if not lvalue:
        return None
    for state_write in state_writes:
        if not state_write_matches_lvalue(state_write, lvalue):
            continue
        assigned_to = assigned_expression(node, operation)
        from_expression = None
        if any(operator in expression for operator in ("+=", "-=", "*=", "/=", "%=")):
            from_expression = state_write
        return {
            "variable": state_write,
            "from": from_expression,
            "to": assigned_to[:160] if assigned_to else None,
        }
    return None


def compute_dominators(
    node_ids: list[str],
    cfg_edges: list[dict[str, str]],
    entry_node_id: str | None = None,
) -> dict[str, set[str]]:
    if not node_ids:
        return {}
    predecessors: dict[str, set[str]] = {node_id: set() for node_id in node_ids}
    for edge in cfg_edges:
        edge_from = edge.get("from")
        edge_to = edge.get("to")
        if edge_from in predecessors and edge_to in predecessors:
            predecessors[edge_to].add(edge_from)

    entry = entry_node_id if entry_node_id in predecessors else node_ids[0]
    all_nodes = set(node_ids)
    dominators: dict[str, set[str]] = {
        node_id: ({node_id} if node_id == entry else set(all_nodes))
        for node_id in node_ids
    }

    changed = True
    while changed:
        changed = False
        for node_id in node_ids:
            if node_id == entry:
                continue
            pred_sets = [dominators[pred] for pred in predecessors[node_id] if pred in dominators]
            new_dominators = set.intersection(*pred_sets) if pred_sets else set()
            new_dominators.add(node_id)
            if new_dominators != dominators[node_id]:
                dominators[node_id] = new_dominators
                changed = True
    return dominators


def annotate_guard_dominance(
    node_ids: list[str],
    cfg_edges: list[dict[str, str]],
    guard_records: list[dict[str, Any]],
    operation_records: list[dict[str, Any]],
    transition_records: list[dict[str, Any]],
    entry_node_id: str | None = None,
) -> None:
    dominators = compute_dominators(node_ids, cfg_edges, entry_node_id)
    if not dominators:
        return

    operations_by_node: dict[str, list[str]] = {}
    for operation in operation_records:
        operation_id = stringify(operation.get("id"))
        node_id = operation_id.split(":ir:", 1)[0].split(":read:", 1)[0].split(":write:", 1)[0].split(":guard", 1)[0]
        if not node_id or operation.get("kind") == "guard":
            continue
        operations_by_node.setdefault(node_id, []).append(operation_id)

    guard_nodes = {
        stringify(guard.get("nodeId")): guard
        for guard in guard_records
        if guard.get("nodeId")
    }
    for guard_node_id, guard in guard_nodes.items():
        dominated_ops: list[str] = []
        for node_id, operation_ids in operations_by_node.items():
            if node_id == guard_node_id:
                continue
            if guard_node_id in dominators.get(node_id, set()):
                dominated_ops.extend(operation_ids)
        if dominated_ops:
            guard["dominatesOperationIds"] = dominated_ops[:64]

    for transition in transition_records:
        transition_guards: list[str] = []
        operation_id = stringify(transition.get("operationId"))
        for guard in guard_records:
            dominated_ops = [stringify(item) for item in (guard.get("dominatesOperationIds") or [])]
            if operation_id and operation_id in dominated_ops:
                transition_guards.append(stringify(guard.get("id")))
        if transition_guards:
            transition["guardOperationIds"] = transition_guards[:16]


def extract_function(repo_path: str, contract: Any, function: Any, scope_files: set[str], scope_globs: list[str]) -> dict[str, Any] | None:
    function_range = source_range(repo_path, function)
    file_path = (function_range or {}).get("file", "")
    if file_path and not matches_scope(file_path, scope_files, scope_globs):
        return None

    node_records: list[dict[str, Any]] = []
    operation_records: list[dict[str, Any]] = []
    guard_records: list[dict[str, Any]] = []
    transition_records: list[dict[str, Any]] = []
    cfg_edges: list[dict[str, str]] = []
    external_call_count = 0
    low_level_call_count = 0
    value_movement_count = 0
    node_ids: list[str] = []

    function_id = f"{file_path}::{contract.name}::{function_signature(function)}"
    state_reads = variable_names(getattr(function, "state_variables_read", None))
    state_writes = variable_names(getattr(function, "state_variables_written", None))
    function_nodes = list(getattr(function, "nodes", None) or [])
    node_id_by_object = {
        id(node): f"{function_id}::node:{node_index}"
        for node_index, node in enumerate(function_nodes)
    }

    for node_index, node in enumerate(function_nodes):
        node_range = source_range(repo_path, node) or function_range
        node_id = f"{function_id}::node:{node_index}"
        node_ids.append(node_id)
        node_reads = variable_names(getattr(node, "state_variables_read", None))
        node_writes = variable_names(getattr(node, "state_variables_written", None))
        node_expression = stringify(getattr(node, "expression", ""))
        guard = guard_kind(node)
        node_records.append(
            {
                "id": node_id,
                "type": stringify(getattr(node, "type", "")),
                "expression": node_expression,
                "sourceRange": node_range,
                "reads": node_reads,
                "writes": node_writes,
            }
        )
        for son in getattr(node, "sons", None) or []:
            son_id = node_id_by_object.get(id(son))
            if son_id is not None:
                cfg_edges.append({"from": node_id, "to": son_id})

        if guard:
            guard_record = {
                "id": f"{node_id}:guard",
                "nodeId": node_id,
                "kind": guard,
                "condition": node_expression[:500],
                "sourceRange": node_range,
                "line": line_of(node_range),
            }
            guard_records.append(guard_record)
            operation_records.append(
                {
                    "id": f"{node_id}:guard",
                    "kind": "guard",
                    "expression": node_expression[:500],
                    "guardCondition": node_expression[:500],
                    "sourceRange": node_range,
                    "line": line_of(node_range),
                }
            )

        for state_read in node_reads:
            operation_records.append(
                {
                    "id": f"{node_id}:read:{state_read}",
                    "kind": "read",
                    "target": state_read,
                    "sourceRange": node_range,
                    "line": line_of(node_range),
                    "reads": [state_read],
                }
            )
        for state_write in node_writes:
            write_value = None
            write_taint_sources: list[str] = []
            for operation in getattr(node, "irs", None) or []:
                lvalue = operation_lvalue(operation)
                if state_write_matches_lvalue(state_write, lvalue):
                    write_value = operation_lvalue_object(operation)
                    write_taint_sources = operation_taint_sources(operation, function)
                    break
            operation_records.append(
                {
                    "id": f"{node_id}:write:{state_write}",
                    "kind": "write",
                    "target": state_write,
                    "sourceRange": node_range,
                    "line": line_of(node_range),
                    "writes": [state_write],
                    "taintSources": write_taint_sources if write_value is not None else [],
                }
            )

        for operation_index, operation in enumerate(getattr(node, "irs", None) or []):
            ir_type = type(operation).__name__
            kind = "unknown"
            semantic_call_type = call_type(operation)
            operation_record: dict[str, Any] = {
                "id": f"{node_id}:ir:{operation_index}",
                "kind": kind,
                "irType": ir_type,
                "expression": stringify(operation)[:500],
                "sourceRange": node_range,
                "line": line_of(node_range),
                "reads": operation_reads(operation),
            }
            if semantic_call_type:
                receiver = call_receiver(operation)
                method = call_method(operation)
                args = call_args(operation)
                arg_taint_sources = [
                    taint_sources_for(argument, function)
                    for argument in (getattr(operation, "arguments", None) or [])
                ]
                target = call_target(operation)
                kind = "call"
                operation_record.update(
                    {
                        "kind": kind,
                        "target": target,
                        "receiver": receiver,
                        "method": method,
                        "args": args,
                        "callType": semantic_call_type,
                    }
                )
                call_value = value_expression(operation)
                if call_value:
                    operation_record["valueExpression"] = call_value
                if semantic_call_type in {"external", "delegatecall", "staticcall"}:
                    external_call_count += 1
                if isinstance(operation, (LowLevelCall, Send, Transfer)):
                    low_level_call_count += 1
                movement = movement_kind(method, operation, args)
                if movement:
                    site = movement_site(target, method, receiver, args, line_of(node_range), movement, arg_taint_sources)
                    operation_record["movement"] = site
                    value_movement_count += 1
                destination = getattr(operation, "destination", None)
                if destination is not None:
                    operation_record["taintSources"] = taint_sources_for(destination, function)
            else:
                lvalue = operation_lvalue(operation)
                if lvalue:
                    operation_record["target"] = lvalue
                    operation_record["writes"] = [lvalue]
                    operation_record["taintSources"] = operation_taint_sources(operation, function)

            transition = assignment_transition(node, operation, node_writes)
            if transition:
                transition.update({
                    "sourceRange": node_range,
                    "line": line_of(node_range),
                    "operationId": operation_record["id"],
                })
                transition_records.append(transition)
                operation_record["kind"] = "transition"
                operation_record["target"] = transition["variable"]
                operation_record["writes"] = [transition["variable"]]
                operation_record["taintSources"] = operation_taint_sources(operation, function)

            operation_records.append(operation_record)

    entry_node_id = node_id_by_object.get(id(getattr(function, "entry_point", None)))
    annotate_guard_dominance(node_ids, cfg_edges, guard_records, operation_records, transition_records, entry_node_id)

    modifiers = []
    for modifier in getattr(function, "modifiers", None) or []:
        modifier_name = getattr(modifier, "name", None)
        if modifier_name:
            modifiers.append(stringify(modifier_name))

    return {
        "id": function_id,
        "file": file_path,
        "contract": contract.name,
        "name": getattr(function, "name", ""),
        "signature": function_signature(function),
        "visibility": stringify(getattr(function, "visibility", "unknown")) or "unknown",
        "mutability": (
            "view" if bool(getattr(function, "view", False))
            else "pure" if bool(getattr(function, "pure", False))
            else "payable" if bool(getattr(function, "payable", False))
            else ""
        ),
        "modifiers": sorted(set(modifiers)),
        "sourceRange": function_range,
        "reads": state_reads,
        "writes": state_writes,
        "isProtected": bool(function.is_protected()) if hasattr(function, "is_protected") else False,
        "nodes": node_records,
        "cfgEdges": cfg_edges,
        "guards": guard_records,
        "operations": operation_records,
        "stateTransitions": transition_records,
        "summary": {
            "cfgNodeCount": len(node_records),
            "operationCount": len(operation_records),
            "externalCallCount": external_call_count,
            "lowLevelCallCount": low_level_call_count,
            "valueMovementCount": value_movement_count,
            "guardCount": len(guard_records),
            "transitionCount": len(transition_records),
        },
    }


def extract_contract(
    repo_path: str,
    contract: Any,
    scope_files: set[str],
    scope_globs: list[str],
    diagnostics: list[str],
) -> dict[str, Any]:
    contract_range = source_range(repo_path, contract)
    functions: list[dict[str, Any]] = []
    for function in getattr(contract, "functions_declared", None) or []:
        if getattr(function, "is_constructor_variables", False):
            continue
        try:
            extracted = extract_function(repo_path, contract, function, scope_files, scope_globs)
        except Exception as extract_error:  # noqa: BLE001
            diagnostics.append(
                f"function extraction skipped: {stringify(getattr(contract, 'name', '<unknown>'))}."
                f"{function_signature(function)}: {extract_error}"
            )
            continue
        if extracted is not None:
            functions.append(extracted)

    state_variables = []
    for variable in getattr(contract, "state_variables_declared", None) or []:
        try:
            variable_range = source_range(repo_path, variable)
            file_path = (variable_range or {}).get("file", "")
            if file_path and not matches_scope(file_path, scope_files, scope_globs):
                continue
            state_variables.append(
                {
                    "name": stringify(getattr(variable, "name", "")),
                    "type": stringify(getattr(variable, "type", "")),
                    "visibility": stringify(getattr(variable, "visibility", "")),
                    "sourceRange": variable_range,
                }
            )
        except Exception as extract_error:  # noqa: BLE001
            diagnostics.append(
                f"state variable extraction skipped: {stringify(getattr(contract, 'name', '<unknown>'))}."
                f"{stringify(getattr(variable, 'name', '<unknown>'))}: {extract_error}"
            )

    return {
        "name": contract.name,
        "kind": stringify(getattr(contract, "contract_kind", "")) or "contract",
        "sourceRange": contract_range,
        "inherits": [base.name for base in getattr(contract, "inheritance", None) or []],
        "stateVariables": state_variables,
        "functions": functions,
    }


def load_scope_file(path: str | None, repo_path: str) -> set[str]:
    if not path:
        return set()
    with open(path, "r", encoding="utf-8") as handle:
        parsed = json.load(handle)
    if not isinstance(parsed, list):
        raise ValueError(f"--scope-file must contain a JSON array, got {type(parsed).__name__}")

    repo_abs = os.path.realpath(repo_path)
    files: set[str] = set()
    for item in parsed:
        if not isinstance(item, str):
            raise ValueError(f"--scope-file entries must be strings, got {type(item).__name__}")
        normalized = posix_path(item)
        if not normalized or "\0" in normalized or os.path.isabs(normalized):
            raise ValueError(f"--scope-file entry must be repo-relative: {item!r}")
        # Lexical containment is intentional here: a sealed analyzer project
        # may contain manifest-verified symlinks into the immutable target.
        # The broker/sandbox validates those links before this script runs.
        candidate = os.path.abspath(os.path.join(repo_abs, normalized))
        try:
            inside = os.path.commonpath([repo_abs, candidate]) == repo_abs
        except ValueError:
            inside = False
        if not inside or candidate == repo_abs:
            raise ValueError(f"--scope-file entry escapes repository: {item!r}")
        files.add(posix_path(os.path.relpath(candidate, repo_abs)))
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description="Slither semantic extractor for Argus.")
    parser.add_argument("repo_path")
    parser.add_argument("--scope-file", default=None)
    parser.add_argument("--scope-glob", action="append", default=[])
    args = parser.parse_args()

    repo_path = os.path.abspath(args.repo_path)
    try:
        scope_files = load_scope_file(args.scope_file, repo_path)
    except Exception as scope_error:  # noqa: BLE001
        print(
            json.dumps({"error": "scope-file-invalid", "detail": str(scope_error)}),
            file=sys.stderr,
        )
        return 2
    scope_globs = [posix_path(pattern) for pattern in args.scope_glob or []]

    try:
        slither = Slither(repo_path, solc=os.environ.get("SOLC_PATH"))
    except Exception as compile_error:  # noqa: BLE001
        print(
            json.dumps(
                {
                    "error": "slither-compile-failed",
                    "detail": str(compile_error),
                }
            ),
            file=sys.stderr,
        )
        return 2

    diagnostics: list[str] = []
    contracts = []
    for contract in getattr(slither, "contracts", None) or []:
        try:
            contracts.append(extract_contract(repo_path, contract, scope_files, scope_globs, diagnostics))
        except Exception as extract_error:  # noqa: BLE001
            diagnostics.append(
                f"contract extraction skipped: {stringify(getattr(contract, 'name', '<unknown>'))}: {extract_error}"
            )
    contracts = [contract for contract in contracts if contract["functions"] or contract["stateVariables"]]
    functions = [function for contract in contracts for function in contract["functions"]]
    operations = [operation for function in functions for operation in function["operations"]]
    artifact = {
        "schemaVersion": SCHEMA_VERSION,
        "extractor": "slither-semantic",
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "repoPath": repo_path,
        "scopeGlobs": scope_globs,
        "slitherVersion": slither_version(),
        "contracts": contracts,
        "stats": {
            "contracts": len(contracts),
            "functions": len(functions),
            "operations": len(operations),
            "guards": sum(len(function["guards"]) for function in functions),
            "stateTransitions": sum(len(function["stateTransitions"]) for function in functions),
            "valueMovements": sum(
                1 for operation in operations if isinstance(operation, dict) and operation.get("movement")
            ),
        },
        "diagnostics": diagnostics[:100],
    }
    print(json.dumps(artifact, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
