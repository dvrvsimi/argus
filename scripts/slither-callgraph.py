#!/usr/bin/env python3
"""Emit a bounded, source-scoped Slither callgraph as JSON on stdout."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

try:
    from slither import Slither
except ImportError as error:
    print(json.dumps({"error": "slither-not-installed", "detail": str(error)}), file=sys.stderr)
    raise SystemExit(2)


MAX_EDGES = 200_000


def text(value: Any) -> str:
    return "" if value is None else str(value)


def function_name(function: Any) -> str:
    return text(getattr(function, "name", "")) or "<unknown>"


def function_signature(function: Any) -> str:
    for attribute in ("full_name", "signature_str"):
        value = getattr(function, attribute, None)
        if value:
            return text(value)
    signature = getattr(function, "signature", None)
    if isinstance(signature, tuple) and signature:
        params = signature[1] if len(signature) > 1 else []
        return f"{signature[0]}({','.join(text(param) for param in params or [])})"
    return f"{function_name(function)}()"


def contract_name(function: Any, fallback: Any = None) -> str:
    contract = getattr(function, "contract_declarer", None) or getattr(function, "contract", None) or fallback
    return text(getattr(contract, "name", contract)) or "<unknown>"


def source_file(repo_path: str, function: Any) -> str:
    mapping = getattr(function, "source_mapping", None)
    filename = getattr(mapping, "filename", None)
    candidate = getattr(filename, "relative", None) or getattr(filename, "absolute", None) or ""
    candidate = text(candidate)
    if not os.path.isabs(candidate):
        candidate = os.path.join(repo_path, candidate)
    return os.path.realpath(candidate)


def load_scope(path: str | None, repo_path: str) -> set[str]:
    if not path:
        return set()
    with open(path, "r", encoding="utf-8") as handle:
        parsed = json.load(handle)
    if not isinstance(parsed, list) or not all(isinstance(item, str) for item in parsed):
        raise ValueError("--scope-file must contain a JSON string array")
    root = os.path.abspath(repo_path)
    scope: set[str] = set()
    for item in parsed:
        normalized = item.replace("\\", "/")
        if not normalized or "\0" in normalized or os.path.isabs(normalized):
            raise ValueError(f"invalid scope entry: {item!r}")
        candidate = os.path.abspath(os.path.join(root, normalized))
        if os.path.commonpath([root, candidate]) != root or candidate == root:
            raise ValueError(f"scope entry escapes project: {item!r}")
        # The analyzer project contains manifest-verified symlinks to the
        # immutable target. Match Slither's source identity by canonical file,
        # while retaining lexical containment for the declared scope entry.
        scope.add(os.path.realpath(candidate))
    return scope


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("repo_path")
    parser.add_argument("--scope-file")
    args = parser.parse_args()
    repo_path = os.path.abspath(args.repo_path)
    try:
        scope = load_scope(args.scope_file, repo_path)
        slither = Slither(repo_path, solc=os.environ.get("SOLC_PATH"))
    except Exception as error:  # noqa: BLE001
        print(json.dumps({"error": "slither-callgraph-failed", "detail": str(error)}), file=sys.stderr)
        return 2

    edges: list[dict[str, str]] = []
    seen: set[tuple[str, str, str, str, str]] = set()
    stats = {"functions": 0, "scopedFunctions": 0, "internalCalls": 0, "highLevelCalls": 0, "libraryCalls": 0}

    def add(source: Any, target: Any, call_type: str, fallback_contract: Any = None) -> None:
        if scope and source_file(repo_path, source) not in scope:
            return
        record = (
            contract_name(source),
            function_signature(source),
            contract_name(target, fallback_contract),
            function_signature(target),
            call_type,
        )
        if record in seen or len(edges) >= MAX_EDGES:
            return
        seen.add(record)
        edges.append({
            "fromContract": record[0],
            "fromFunction": function_name(source),
            "fromSignature": record[1],
            "toContract": record[2],
            "toFunction": function_name(target),
            "toSignature": record[3],
            "callType": record[4],
        })

    for contract in getattr(slither, "contracts", None) or []:
        for function in getattr(contract, "functions_and_modifiers", None) or []:
            stats["functions"] += 1
            if not scope or source_file(repo_path, function) in scope:
                stats["scopedFunctions"] += 1
            for call in getattr(function, "internal_calls", None) or []:
                target = getattr(call, "function", None)
                if hasattr(target, "name"):
                    stats["internalCalls"] += 1
                    add(function, target, "internal")
            for destination, call in getattr(function, "high_level_calls", None) or []:
                target = getattr(call, "function", None)
                if hasattr(target, "name"):
                    stats["highLevelCalls"] += 1
                    add(function, target, "external", destination)
            for call in getattr(function, "library_calls", None) or []:
                target = getattr(call, "function", None)
                if hasattr(target, "name"):
                    stats["libraryCalls"] += 1
                    add(function, target, "external")

    print(json.dumps({"schemaVersion": "1.0", "edges": edges, "truncated": len(edges) >= MAX_EDGES, "stats": stats}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
