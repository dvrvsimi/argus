#!/usr/bin/env python3
"""
Slither-based slot-graph extractor for Argus Tier 2.

Phase 0: enumerates state variables (storage + transient helper slots).
Phase 1: walks every function body and records every (slot, write/read site).
Phase 2: generates cross-function (W, R) pairs that are call-graph reachable,
         tagging reentry/callback boundaries.

Output: a single JSON document on stdout matching SlotGraphArtifact in
src/static-analysis/slot-graph-types.ts (schemaVersion 2.0).

Tier 1 will extend this script with explicit gate extraction; the schema
already has optional `extractedGates` / `pathEdges` / `viaAssembly` /
`viaDelegatecall` fields reserved for that.

Usage:
    slither-slot-graph.py <repo-path> [--scope-glob src/**/*.sol] [--out artifact.json]

Exit codes:
    0  success — JSON written
    2  slither failed to compile the target
    3  invalid CLI args
    4  internal extractor failure
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import time
import traceback
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Iterable

try:
    from slither.slither import Slither
    from slither.core.cfg.node import NodeType
    from slither.core.declarations import Contract, Function, SolidityVariableComposed
    from slither.core.solidity_types import ElementaryType
    from slither.core.variables.state_variable import StateVariable
    from slither.analyses.data_dependency.data_dependency import is_dependent
    from slither.slithir.operations import (
        HighLevelCall,
        InternalCall,
        LibraryCall,
        LowLevelCall,
        Send,
        Transfer,
    )
except ImportError as e:  # noqa: BLE001
    print(json.dumps({
        "error": "slither-not-installed",
        "detail": str(e),
        "hint": "Install with: pipx install slither-analyzer (requires solc-select for matching pragma)",
    }), file=sys.stderr)
    sys.exit(2)


SCHEMA_VERSION = "2.0"

# Assembly mnemonics for EIP-1153 transient storage. Scanned in inline-
# assembly bodies — protocol-agnostic, no helper-name list needed.
TRANSIENT_OPCODE_RE = re.compile(r"\b(tstore|tload)\b", re.IGNORECASE)

# Inline-assembly delegatecall to `address(this)`. We pattern-match the
# Solidity-level `delegatecall(...)` member call in
# `compute_function_to_function_reach` via slither IR; this regex is a
# fallback for assembly-block dispatchers that hand-roll the call to
# save gas. Only matches the specific `delegatecall(gas, address(this), ...)`
# shape — the previous version's `\bdelegatecall\b.*\b0x0\b` alternative
# false-positived on any line mentioning delegatecall and `0x0` and was
# never load-bearing for any of the surveyed protocols.
ASM_SELF_DELEGATECALL_RE = re.compile(
    r"delegatecall\s*\(\s*[^,)]*,\s*address\(this\)",
    re.IGNORECASE,
)


@dataclass
class Slot:
    slotId: str
    declaringContract: str
    variableName: str
    typeExpression: str
    isTransient: bool
    usedByContracts: list[str] = field(default_factory=list)


@dataclass
class Site:
    slotId: str
    file: str
    line: int
    endLine: int
    contract: str
    function: str
    functionVisibility: str
    viaAssembly: bool = False
    viaDelegatecall: bool = False
    modifiers: list[str] | None = None
    isPrivileged: bool = False
    hasAttackerControlledDispatch: bool = False
    # Param-only arm of attacker-controlled dispatch: the call target
    # data-depends (SSA) on a function PARAMETER (not a state slot). The
    # precise approval-drain signal — `hasAttackerControlledDispatch`
    # over-fires on dispatch to trusted immutables set in initialize().
    dispatchTargetIsParam: bool = False
    # Value-flow (writes only): the stored value data-depends (SSA) on
    # these caller-supplied parameters in the containing function's
    # context, via slither `is_dependent`. Non-empty taintSources ⇔
    # tainted=True — attacker can influence what is written here on a
    # single call ("user input → storage write" signal).
    tainted: bool = False
    taintSources: list[str] | None = None


@dataclass
class Pair:
    slotId: str
    write: Site
    read: Site
    reentrant: bool
    viaCallback: bool
    # True when the underlying slot is transient (either Solidity
    # `transient` keyword or assembly-synthesized via TSTORE/TLOAD).
    # Stamped at pair-generation time so the ranker can apply the
    # transient bonus without re-looking up the slot registry. Defaults
    # to False; emitted only when True to keep the JSON compact.
    slotIsTransient: bool = False


@dataclass
class Diagnostic:
    level: str
    message: str
    file: str | None = None
    context: str | None = None


# Per-bucket emission cap. After this many distinct messages in a bucket,
# subsequent emissions increment the count silently and a single summary
# row is emitted in `flush_diagnostic_buckets()`. Prevents a thousand-
# function contract from flooding the diagnostics list.
_DIAG_BUCKET_CAP = 20


class DiagnosticBucket:
    """Buckets repeated structured warnings by (level, key).

    Used to replace silent `except Exception: continue` patterns that
    previously hid slither IR-walker failures. Each call increments a
    per-bucket counter; the first N produce real diagnostics; subsequent
    ones are summarized in a single "and X more" row at flush time.

    The bucket key is something stable like "is_dependent-raised" or
    "transient-arg-unresolved" — NOT the per-call detail. Detail goes
    in the message of the first emission.
    """
    __slots__ = ("_emitted", "_dropped")

    def __init__(self) -> None:
        # (level, key) -> count of emitted diagnostics
        self._emitted: dict[tuple[str, str], int] = {}
        # (level, key) -> count of additional emissions suppressed
        self._dropped: dict[tuple[str, str], int] = {}

    def warn(
        self,
        diagnostics: list[Diagnostic],
        bucket: str,
        message: str,
        context: str | None = None,
    ) -> None:
        key = ("warn", bucket)
        emitted = self._emitted.get(key, 0)
        if emitted < _DIAG_BUCKET_CAP:
            diagnostics.append(Diagnostic(
                level="warn",
                message=f"[{bucket}] {message}",
                context=context,
            ))
            self._emitted[key] = emitted + 1
        else:
            self._dropped[key] = self._dropped.get(key, 0) + 1

    def flush(self, diagnostics: list[Diagnostic]) -> None:
        """Emit a single summary row for each over-capped bucket so the
        artifact carries the total count even when emissions were
        truncated."""
        for (level, bucket), dropped in self._dropped.items():
            if dropped <= 0:
                continue
            emitted = self._emitted.get((level, bucket), _DIAG_BUCKET_CAP)
            diagnostics.append(Diagnostic(
                level=level,
                message=(
                    f"[{bucket}] {emitted + dropped} occurrences ({dropped} "
                    f"truncated past cap {_DIAG_BUCKET_CAP})"
                ),
            ))

    def total_emitted(self) -> int:
        return sum(self._emitted.values()) + sum(self._dropped.values())


# ─── Helpers ────────────────────────────────────────────────────────────────

def repo_relative(repo_path: str, abs_path: str) -> str:
    """Return `abs_path` relative to `repo_path`, normalized with `/`."""
    try:
        rel = os.path.relpath(abs_path, repo_path)
    except ValueError:
        return abs_path
    return rel.replace(os.sep, "/")


def visibility_of(func: Function) -> str:
    """Slither stores visibility as a lower-case string already."""
    v = (func.visibility or "internal").lower()
    if v in ("external", "public", "internal", "private"):
        return v
    return "internal"


def function_label(func: Function) -> str:
    """Human-readable name including special functions.

    `func` is normally a slither `Function`, but call IRs can resolve their
    callee to a `StateVariable` when a public state variable's
    auto-generated getter is invoked (e.g. `someContract.publicVar()` as a
    HighLevelCall, or an internal reference to a public getter). Those lack
    the `is_constructor`/`is_fallback`/`is_receive` flags, so we guard them
    with getattr and fall back to the variable name. Protocol-agnostic."""
    if getattr(func, "is_constructor", False):
        return "<constructor>"
    if getattr(func, "is_fallback", False):
        return "<fallback>"
    if getattr(func, "is_receive", False):
        return "<receive>"
    return getattr(func, "name", None) or "<unnamed>"


def file_and_lines(node) -> tuple[str, int, int]:
    """Best-effort (file, start_line, end_line) extraction from slither nodes."""
    src = getattr(node, "source_mapping", None)
    if src is None:
        return ("", 0, 0)
    filename = getattr(src, "filename", None)
    if filename is None:
        return ("", 0, 0)
    fn_abs = getattr(filename, "absolute", None) or getattr(filename, "relative", None) or ""
    lines = getattr(src, "lines", None) or []
    if not lines:
        return (fn_abs, 0, 0)
    return (fn_abs, lines[0], lines[-1])


def _double_star_match(pattern_parts: list[str], path_parts: list[str]) -> bool:
    """Recursive matcher that handles `**` as "zero or more directory
    segments". Each non-`**` segment is matched via fnmatch on a single
    segment.

    fnmatch.fnmatch alone treats `**` as a literal pair of `*`, which
    fails to match e.g. `src/Midnight.sol` against `src/**/*.sol`. This
    is the long-tail bug that hid Midnight.sol's slots in the first
    extraction pass."""
    if not pattern_parts:
        return not path_parts
    head, *rest = pattern_parts
    if head == "**":
        # Match zero segments: drop the `**` and continue.
        if _double_star_match(rest, path_parts):
            return True
        # Match one-or-more segments: consume a path segment and retry.
        for i in range(len(path_parts)):
            if _double_star_match(rest, path_parts[i + 1:]):
                return True
        return False
    if not path_parts:
        return False
    if not fnmatch.fnmatch(path_parts[0], head):
        return False
    return _double_star_match(rest, path_parts[1:])


def globs_match(rel_path: str, patterns: list[str]) -> bool:
    """Match `rel_path` against any glob in `patterns`, with proper
    `**` semantics (zero-or-more directories). Patterns without `**`
    fall through to plain fnmatch on the full path for speed."""
    if not patterns:
        return True
    rel_path = rel_path.replace(os.sep, "/")
    path_parts = rel_path.split("/")
    for p in patterns:
        p = p.replace(os.sep, "/")
        if "**" in p:
            if _double_star_match(p.split("/"), path_parts):
                return True
        elif fnmatch.fnmatch(rel_path, p):
            return True
    return False


# ─── Phase 0: slot inventory ────────────────────────────────────────────────

def collect_slots(contracts: list[Contract], diagnostics: list[Diagnostic]) -> dict[str, Slot]:
    """Enumerate every state variable across analyzed contracts.

    Transient slots are NOT separate declarations in Solidity — they're
    accessed via TSTORE/TLOAD assembly inside helper functions (UtilsLib's
    `tExchange` / `tGet` for Midnight). We detect helper-calls during
    Phase 1 and synthesize transient SlotDescriptors then.
    """
    slots: dict[str, Slot] = {}
    for contract in contracts:
        for var in contract.state_variables_declared:
            assert isinstance(var, StateVariable)
            slot_id = f"{contract.name}::{var.name}"
            if slot_id in slots:
                continue
            # Solidity 0.8.28+ supports `transient` storage keyword
            # (used by AggLayer's AgglayerGateway, OZ's
            # ReentrancyGuardTransient, etc.). Slither exposes this via
            # `StateVariable.is_transient` — protocol-agnostic detection,
            # no helper-name list needed.
            is_transient = bool(getattr(var, "is_transient", False))
            slots[slot_id] = Slot(
                slotId=slot_id,
                declaringContract=contract.name,
                variableName=var.name,
                typeExpression=str(var.type) if var.type else "unknown",
                isTransient=is_transient,
            )
    return slots


def synthesize_transient_slot(
    slots: dict[str, Slot],
    base_slot_name: str,
    caller_contract: str,
) -> str:
    """Register a transient slot keyed by base-slot constant name and
    return its slotId. Multiple call-sites with the same base_slot share
    the slot; usedByContracts tracks call-site contracts."""
    slot_id = f"transient::{base_slot_name}"
    if slot_id not in slots:
        slots[slot_id] = Slot(
            slotId=slot_id,
            declaringContract="<transient>",
            variableName=base_slot_name,
            typeExpression="transient(bool)",
            isTransient=True,
        )
    if caller_contract not in slots[slot_id].usedByContracts:
        slots[slot_id].usedByContracts.append(caller_contract)
    return slot_id


# ─── Phase 1: write/read site enumeration ───────────────────────────────────

def collect_sites(
    contracts: list[Contract],
    slots: dict[str, Slot],
    repo_path: str,
    scope_globs: list[str],
    scope_files: set[str],
    delegatecall_qns: set[str],
    callback_qns: set[str],
    param_dispatch_qns: set[str],
    transient_asm_qns: set[str],
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> tuple[list[Site], list[Site]]:
    # Pre-index `qn -> Function` once so the transient-callee lookup
    # below is O(1). Without this we walked contracts × functions per
    # IR call site — quadratic blow-up on protocols with many libraries.
    qn_to_function: dict[str, Function] = {}
    for c in contracts:
        for cf in c.functions_declared:
            qn_to_function[f"{c.name}::{function_label(cf)}"] = cf
    """Walk every function body PER NODE and record write/read sites
    against the slot registry.

    Per-node iteration (vs slither's function-level aggregate
    state_variables_read/written) gives us:
      - Line-accurate site location (the node's line, not the function's)
      - viaAssembly detection (set when node.inline_asm is non-empty)
      - viaDelegatecall propagation (set when containing function qn is
        in the pre-computed delegatecall_qns set)

    Also synthesizes transient slots when transient helpers are invoked.
    """
    writes: list[Site] = []
    reads: list[Site] = []
    # Memo for per-(function, state-var) value-flow taint so `is_dependent`
    # is called once per (function, slot), not once per node. Keyed by
    # (id(func), id(var)).
    taint_memo: dict[tuple[int, int], list[str]] = {}

    def in_scope(rel_path: str) -> bool:
        """A site is in scope when:
          - scope_files is non-empty and the path is in it (strict allow-list), OR
          - scope_files is empty AND scope_globs is empty (no filter), OR
          - scope_files is empty AND the path matches one of scope_globs.
        Empty rel_path is OUT-OF-SCOPE when any filter is set — slither
        couldn't resolve the file, so we can't safely include it."""
        if scope_files:
            return rel_path in scope_files
        if scope_globs:
            return bool(rel_path) and globs_match(rel_path, scope_globs)
        return True

    for contract in contracts:
        for func in contract.functions_declared:
            if not func.entry_point:
                continue
            f_file_abs, _, _ = file_and_lines(func)
            f_rel = repo_relative(repo_path, f_file_abs) if f_file_abs else ""
            if not in_scope(f_rel):
                continue
            visibility = visibility_of(func)
            f_label = function_label(func)
            modifiers = [m.name for m in func.modifiers] if func.modifiers else None
            f_qn = f"{contract.name}::{f_label}"
            func_via_delegatecall = f_qn in delegatecall_qns
            func_dispatches_to_attacker = f_qn in callback_qns
            func_dispatches_via_param = f_qn in param_dispatch_qns
            # Structural privilege detection — slither's is_protected()
            # heuristic catches msg.sender-comparing modifiers and inline
            # checks. Protocol-agnostic; replaces the Midnight-specific
            # modifier-name list at the ranker layer.
            try:
                func_is_privileged = bool(func.is_protected())
            except Exception as e:  # noqa: BLE001
                func_is_privileged = False
                bucket.warn(
                    diagnostics,
                    "is-protected-raised",
                    f"Function.is_protected() raised on "
                    f"{contract.name}.{f_label}: {e}",
                )

            # Walk nodes for per-node granularity. Each node knows what
            # state vars it reads/writes via its own SSA-derived sets.
            for node in func.nodes:
                n_file_abs, n_line, n_line_end = file_and_lines(node)
                n_rel = (
                    repo_relative(repo_path, n_file_abs)
                    if n_file_abs
                    else f_rel
                )
                # If a node's file resolves to something OUTSIDE the
                # scope (e.g. an inlined library node from an out-of-
                # scope file), skip its sites. Falls back to f_rel if
                # the node has no resolved file.
                if n_rel != f_rel and not in_scope(n_rel):
                    continue

                via_asm = _node_is_in_assembly(node)

                # Slither caches per-node SSA reads/writes on these
                # attributes. Both are lists of Variable objects.
                for var in getattr(node, "state_variables_written", []) or []:
                    if not isinstance(var, StateVariable):
                        continue
                    decl = var.contract
                    decl_name = getattr(decl, "name", "")
                    slot_id = f"{decl_name}::{var.name}"
                    if slot_id not in slots:
                        continue
                    memo_key = (id(func), id(var))
                    if memo_key not in taint_memo:
                        taint_memo[memo_key] = _slot_param_taint(
                            var, func, bucket, diagnostics,
                        )
                    w_taint = taint_memo[memo_key]
                    writes.append(Site(
                        slotId=slot_id,
                        file=n_rel,
                        line=n_line or 0,
                        endLine=n_line_end or n_line or 0,
                        contract=contract.name,
                        function=f_label,
                        functionVisibility=visibility,
                        viaAssembly=via_asm or None,
                        viaDelegatecall=func_via_delegatecall or None,
                        modifiers=modifiers,
                        isPrivileged=func_is_privileged,
                        hasAttackerControlledDispatch=func_dispatches_to_attacker,
                        dispatchTargetIsParam=func_dispatches_via_param,
                        tainted=bool(w_taint),
                        taintSources=w_taint or None,
                    ))

                for var in getattr(node, "state_variables_read", []) or []:
                    if not isinstance(var, StateVariable):
                        continue
                    decl = var.contract
                    decl_name = getattr(decl, "name", "")
                    slot_id = f"{decl_name}::{var.name}"
                    if slot_id not in slots:
                        continue
                    reads.append(Site(
                        slotId=slot_id,
                        file=n_rel,
                        line=n_line or 0,
                        endLine=n_line_end or n_line or 0,
                        contract=contract.name,
                        function=f_label,
                        functionVisibility=visibility,
                        viaAssembly=via_asm or None,
                        viaDelegatecall=func_via_delegatecall or None,
                        modifiers=modifiers,
                        isPrivileged=func_is_privileged,
                        hasAttackerControlledDispatch=func_dispatches_to_attacker,
                        dispatchTargetIsParam=func_dispatches_via_param,
                    ))

                # ── Transient storage detection (protocol-agnostic) ──
                # Three paths, all opcode-level / structural rather than
                # helper-name-matching:
                #   (a) Inline assembly here at this node using tstore /
                #       tload (Hyperbridge's IntentsBase pattern).
                #   (b) Solidity `transient` keyword on storage vars —
                #       handled at slot-inventory time via `is_transient`
                #       on StateVariable; regular read/write loops above
                #       produce the sites.
                #   (c) IR call into a function whose body contains
                #       transient assembly (Midnight's UtilsLib.tExchange
                #       / tGet pattern, or any library wrapping
                #       TSTORE/TLOAD in a helper). We detect this via
                #       the pre-computed `transient_asm_qns` set.
                # Per-mnemonic operand parsing is punted to Tier 1; for
                # now we synthesize a single transient slot per
                # (contract, callee) pair, keyed so the LLM can locate
                # the assembly source.
                here_has_asm = via_asm and TRANSIENT_OPCODE_RE.search(
                    _node_asm_text(node),
                )

                # `transient_callees` accumulates (contract, function,
                # first_arg_text) tuples. The third element is the
                # CALLER-SUPPLIED first argument to the transient helper
                # — for Midnight's `tExchange(LIQUIDATION_LOCK_SLOT, ...)`
                # this is `LIQUIDATION_LOCK_SLOT` (the protocol's named
                # slot constant). When multiple helpers (tExchange,
                # tGet) operate on the same slot constant, keying by it
                # collapses them into ONE transient slot — so the W→R
                # pair across functions can be generated correctly.
                transient_callees: list[tuple[str, str, str]] = []
                if transient_asm_qns:
                    for ir in node.irs:
                        if not isinstance(ir, (InternalCall, LibraryCall)):
                            continue
                        callee = getattr(ir, "function", None)
                        if callee is None:
                            continue
                        c_contract = (
                            getattr(callee, "contract_declarer", None)
                            or getattr(callee, "contract", None)
                        )
                        c_name = getattr(c_contract, "name", "") if c_contract else ""
                        callee_qn = f"{c_name}::{function_label(callee)}"
                        if callee_qn not in transient_asm_qns:
                            continue
                        args = getattr(ir, "arguments", []) or []
                        if args:
                            slot_key = str(args[0])
                        else:
                            slot_key = f"unknown@{contract.name}"
                            bucket.warn(
                                diagnostics,
                                "transient-helper-arg-unresolved",
                                f"transient helper {callee_qn} called with "
                                f"no resolvable IR arguments at "
                                f"{contract.name}.{f_label} (slot key falls "
                                f"back to contract scope)",
                            )
                        transient_callees.append(
                            (c_name, function_label(callee), slot_key),
                        )

                if here_has_asm or transient_callees:
                    # Decide read vs write semantics. For (a), use the
                    # asm source. For (c), inspect the called function's
                    # assembly. For mixed, default to BOTH.
                    asm_text = _node_asm_text(node).lower()
                    for c_name, c_fn, _slot_key in transient_callees:
                        callee_fn = qn_to_function.get(f"{c_name}::{c_fn}")
                        if callee_fn is None:
                            continue
                        for cn in callee_fn.nodes:
                            text = _node_asm_text(cn)
                            if text:
                                asm_text += " " + text.lower()

                    # Slot key prefers the FIRST-argument slot constant
                    # (e.g. `LIQUIDATION_LOCK_SLOT`) so multiple helpers
                    # (tExchange + tGet) on the same slot collapse to a
                    # single slot id — without this, the W and R sides
                    # land on different keys and no cross-function pair
                    # is generated. Falls back to the call-site function
                    # name when no IR args were resolvable.
                    if transient_callees:
                        _c_name, _c_fn, slot_key = transient_callees[0]
                        base_slot_name = f"slot::{slot_key}"
                    else:
                        base_slot_name = f"asm-tstore::{contract.name}::{f_label}"
                    slot_id = synthesize_transient_slot(
                        slots, base_slot_name, contract.name,
                    )
                    common = dict(
                        slotId=slot_id,
                        file=n_rel,
                        line=n_line or 0,
                        endLine=n_line_end or n_line or 0,
                        contract=contract.name,
                        function=f_label,
                        functionVisibility=visibility,
                        viaAssembly=True,
                        viaDelegatecall=func_via_delegatecall or None,
                        modifiers=modifiers,
                        isPrivileged=func_is_privileged,
                        hasAttackerControlledDispatch=func_dispatches_to_attacker,
                        dispatchTargetIsParam=func_dispatches_via_param,
                    )
                    if "tstore" in asm_text:
                        writes.append(Site(**common))
                    if "tload" in asm_text:
                        reads.append(Site(**common))

    return writes, reads


# ─── Phase 2: pair generation + reachability ────────────────────────────────

def _build_unprotected_setter_index(
    contracts: list[Contract],
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> dict[int, set[int]]:
    """Pre-compute, per contract, the set of state-variable ids that have
    at least one external/public AND unprotected setter. Indexed by
    `id(contract) → {id(state_var), ...}`. Computed ONCE per extraction
    run instead of re-walked per call site (the previous O(states × writers)
    inner loop dominated runtime on Hyperbridge — 3× slower than Midnight
    for ~6× more contracts).
    """
    out: dict[int, set[int]] = {}
    for contract in contracts:
        ids: set[int] = set()
        for state_var in contract.state_variables:
            for writer in contract.functions:
                if state_var not in writer.state_variables_written:
                    continue
                if writer.visibility not in ("external", "public"):
                    continue
                try:
                    if writer.is_protected():
                        continue
                except Exception as e:  # noqa: BLE001
                    bucket.warn(
                        diagnostics,
                        "is-protected-raised",
                        f"Function.is_protected() raised on "
                        f"{contract.name}.{function_label(writer)}: {e}",
                    )
                ids.add(id(state_var))
                break
        out[id(contract)] = ids
    return out


def _destination_is_attacker_controlled(
    destination,
    function: Function,
    unprotected_setters: dict[int, set[int]],
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> bool:
    """Decide whether a HighLevelCall/LowLevelCall destination address can
    be controlled by an attacker on a single call. Universal cross-protocol
    signal (verified across ENS / Hyperbridge / AggLayer / Lombard / SSV):

      - Destination depends on a FUNCTION PARAMETER (caller-supplied), OR
      - Destination depends on a STATE SLOT that has at least one
        external/public and unprotected setter (address was stored by
        someone the attacker can be).

    Uses slither's `is_dependent` to walk the SSA dependency chain
    plus the pre-computed `unprotected_setters` index for the
    state-slot path. Protocol-agnostic; no method-name list.
    """
    if destination is None:
        return False
    fn_label = (
        f"{function.contract.name}.{function_label(function)}"
        if getattr(function, "contract", None) else function_label(function)
    )
    for param in function.parameters:
        try:
            if is_dependent(destination, param, function):
                return True
        except Exception as e:  # noqa: BLE001
            bucket.warn(
                diagnostics,
                "is-dependent-param-raised",
                f"is_dependent(destination, param={param.name}, {fn_label}) "
                f"raised: {e}",
            )
            continue
    contract = getattr(function, "contract", None)
    if contract is None:
        return False
    unprotected_ids = unprotected_setters.get(id(contract), set())
    if not unprotected_ids:
        return False
    for state_var in contract.state_variables:
        if id(state_var) not in unprotected_ids:
            continue
        try:
            if is_dependent(destination, state_var, function):
                return True
        except Exception as e:  # noqa: BLE001
            bucket.warn(
                diagnostics,
                "is-dependent-statevar-raised",
                f"is_dependent(destination, state_var={state_var.name}, "
                f"{fn_label}) raised: {e}",
            )
            continue
    return False


def _destination_depends_on_param(
    destination,
    function: Function,
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> bool:
    """Decide whether a call destination is_dependent on ANY function
    PARAMETER — exactly the parameter arm of
    `_destination_is_attacker_controlled`, WITHOUT the state-slot arm.

    The state-slot arm of `_destination_is_attacker_controlled` falsely
    fires on trusted immutables (COLLATERAL_TOKEN / POSITION_MANAGER, set
    once in an `initialize()` that `is_protected()` deems unprotected),
    which produced 12 false approval-drain leads on audited polymarket-v2.
    This is the PRECISE attacker-controlled-dispatch signal: the call
    target is supplied by the caller on this single call. Protocol-agnostic;
    no method-name list.

    A1 refinement: a RAW caller-supplied target depends ONLY on a parameter;
    `registry[param]` (e.g. `moduleById[id]`) ALSO depends on the `registry`
    state variable. So require dependence on a param AND the ABSENCE of any
    state-variable dependence — otherwise the destination was read from
    storage (an admin-curated mapping / trusted immutable), not a raw
    attacker address. This drops the registry-lookup false positives that
    bare param-dependence flagged on audited polymarket-v2 (Router.split etc.)."""
    if destination is None:
        return False
    fn_label = (
        f"{function.contract.name}.{function_label(function)}"
        if getattr(function, "contract", None) else function_label(function)
    )
    depends_on_param = False
    for param in function.parameters:
        try:
            if is_dependent(destination, param, function):
                depends_on_param = True
                break
        except Exception as e:  # noqa: BLE001
            bucket.warn(
                diagnostics,
                "is-dependent-param-raised",
                f"is_dependent(destination, param={param.name}, {fn_label}) "
                f"raised: {e}",
            )
            continue
    if not depends_on_param:
        return False
    # A1: exclude storage-derived destinations (registry[param] / trusted immutables).
    contract = getattr(function, "contract", None)
    if contract is not None:
        for state_var in contract.state_variables:
            try:
                if is_dependent(destination, state_var, function):
                    return False
            except Exception as e:  # noqa: BLE001
                bucket.warn(
                    diagnostics,
                    "is-dependent-statevar-raised",
                    f"is_dependent(destination, state_var={state_var.name}, "
                    f"{fn_label}) raised: {e}",
                )
                continue
    return True


def _slot_param_taint(
    var: StateVariable,
    function: Function,
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> list[str]:
    """Value-flow: which caller-supplied parameters of `function` does the
    value of state variable `var` data-depend on, in this function's
    context? Reuses slither's `is_dependent` SSA value-flow walk — the
    SAME engine `_destination_is_attacker_controlled` uses for dispatch
    detection (this is not a new analysis, it's the same primitive applied
    to the slot instead of a call destination). A non-empty result is the
    load-bearing "user input reaches this storage write" signal: the stored
    value is attacker-controllable on a single call.
    """
    sources: list[str] = []
    for param in getattr(function, "parameters", None) or []:
        try:
            if is_dependent(var, param, function):
                sources.append(param.name)
        except Exception as e:  # noqa: BLE001
            bucket.warn(
                diagnostics,
                "slot-taint-is-dependent-raised",
                f"is_dependent(slot={getattr(var, 'name', '?')}, "
                f"param={getattr(param, 'name', '?')}, "
                f"{getattr(function, 'name', '?')}) raised: {e}",
            )
            continue
    return sources


def _function_is_self_delegatecall_dispatcher(function: Function) -> bool:
    """Recognize the multicall / module-router pattern: a function whose
    body contains `address(this).delegatecall(...)` (or assembly TSTORE/
    TLOAD equivalents). When detected, the function's call graph edge is
    expanded to every external/public sibling in the same contract —
    otherwise (W, R) pairs that compose through the dispatcher are
    silently dropped.

    Two detection paths:
      - IR-level: LowLevelCall with function_name == 'delegatecall' whose
        destination is `this` (data-dependency on `this`).
      - Assembly source: a fallback regex on inline assembly source for
        protocols that hand-roll delegatecall in assembly to save gas
        (SSV's SSVProxy fallback is the canonical example).
    """
    for node in function.nodes:
        for ir in node.irs:
            if isinstance(ir, LowLevelCall):
                op = str(getattr(ir, "function_name", "") or "").lower()
                if op != "delegatecall":
                    continue
                dest = getattr(ir, "destination", None)
                if dest is None:
                    continue
                # The Solidity literal `address(this)` and its IR
                # representations all stringify with "this" somewhere.
                if "this" in str(dest).lower():
                    return True
        # Assembly fallback: scan the (modern-slither) expression text
        # of any assembly node.
        if ASM_SELF_DELEGATECALL_RE.search(_node_asm_text(node)):
            return True
    return False


def _node_asm_text(node) -> str:
    """Return the assembly-relevant source text for a node.

    Modern slither lowers inline-assembly bodies into individual
    `EXPRESSION` nodes wrapped between `NodeType.ASSEMBLY` and
    `NodeType.ENDASSEMBLY` markers — `node.inline_asm` is None. The
    assembly content lives in the node's `expression` string (e.g.
    `tstore(uint256,uint256)(slot,value)`).

    For backward compatibility we also fall back to `node.inline_asm`
    in case slither emits it for some node shapes.
    """
    parts: list[str] = []
    asm = getattr(node, "inline_asm", None)
    if asm:
        parts.append(str(asm))
    expr = getattr(node, "expression", None)
    if expr is not None:
        parts.append(str(expr))
    return " ".join(parts)


def _node_is_in_assembly(node) -> bool:
    """True when this node is a `NodeType.ASSEMBLY`/`ENDASSEMBLY` marker
    or a body expression inside an assembly block. Modern slither tags
    the markers; the bodied EXPRESSION nodes between them carry the
    actual opcodes. We treat any EXPRESSION whose text matches an
    assembly mnemonic as assembly-bodied."""
    if getattr(node, "type", None) in (NodeType.ASSEMBLY, NodeType.ENDASSEMBLY):
        return True
    # Heuristic: if the expression text uses tstore/tload/sstore/sload
    # then this is an assembly body. Used by the viaAssembly site flag.
    text = _node_asm_text(node).lower()
    if not text:
        return False
    return any(
        kw in text
        for kw in ("tstore", "tload", "sstore", "sload", "delegatecall", "mload", "mstore")
    )


def _function_has_transient_assembly(function: Function) -> bool:
    """True if any node in the function contains an inline-assembly block
    that uses TSTORE/TLOAD. Protocol-agnostic — replaces the Midnight-
    specific {tExchange, tGet} helper list. Uses the modern slither
    API (assembly content in node expressions, not `inline_asm`)."""
    for node in function.nodes:
        if TRANSIENT_OPCODE_RE.search(_node_asm_text(node)):
            return True
    return False


def compute_function_to_function_reach(
    contracts: list[Contract],
    bucket: DiagnosticBucket,
    diagnostics: list[Diagnostic],
) -> tuple[dict[str, set[str]], set[str], set[str], set[str], set[str], set[str], set[str]]:
    """Build an adjacency map (caller-qualified-name → set of callee qns)
    and identify five function classes:

      - `reentry_qns`: function reaches any external-call boundary
        (HighLevelCall / LowLevelCall / Send / Transfer).
      - `callback_qns`: function reaches a call whose destination is
        ATTACKER-CONTROLLED (dataflow: destination depends on a function
        parameter, or on a state slot with an unprotected setter).
        Protocol-agnostic — no hardcoded method-name list.
      - `delegatecall_qns`: function reaches a delegatecall sink (with
        non-self destination, or with self-destination after the
        dispatcher edges are expanded).
      - `dispatcher_qns`: function IS a multicall / module-router
        dispatcher (`delegatecall(address(this), ...)`). Used by the
        reachability expansion below.
      - `transient_qns`: function body contains inline assembly using
        TSTORE/TLOAD. Used to mark transient-storage write/read sites
        on slots that aren't declared with the Solidity `transient`
        keyword.

    Each function key is `${contractName}::${functionLabel}`."""
    adjacency: dict[str, set[str]] = {}
    direct_external: set[str] = set()
    direct_callback: set[str] = set()
    # Param-only arm of attacker-controlled dispatch: the call destination
    # data-depends on a function PARAMETER (not a state slot). This is the
    # precise approval-drain signal (the state-slot arm of direct_callback
    # over-fires on trusted immutables). DIRECT set only — the param is
    # local to the dispatching function, so we do NOT take transitive
    # reachers of it (a caller doesn't control the callee's local param).
    direct_param_dispatch: set[str] = set()
    direct_delegatecall: set[str] = set()
    dispatcher_qns: set[str] = set()
    transient_qns: set[str] = set()

    # Per-contract: every external/public function (used by the multicall
    # reachability expansion). Indexed by contract name → list of qns.
    contract_external_fns: dict[str, list[str]] = {}

    # Build the unprotected-setter index ONCE, share across all call-site
    # dataflow lookups. This is the hot-path optimization for the
    # destination-is-attacker-controlled check.
    unprotected_setters = _build_unprotected_setter_index(
        contracts, bucket, diagnostics,
    )

    for contract in contracts:
        external_fns: list[str] = []
        for func in contract.functions_declared:
            qn = f"{contract.name}::{function_label(func)}"
            adjacency.setdefault(qn, set())
            if func.visibility in ("external", "public"):
                external_fns.append(qn)

            # Per-function structural classifications (uses dataflow +
            # CFG analysis, no hardcoded name lists).
            if _function_is_self_delegatecall_dispatcher(func):
                dispatcher_qns.add(qn)
            if _function_has_transient_assembly(func):
                transient_qns.add(qn)

            for node in func.nodes:
                for ir in node.irs:
                    if isinstance(ir, (InternalCall, LibraryCall)):
                        callee = getattr(ir, "function", None)
                        if callee is None:
                            continue
                        c_contract = (
                            getattr(callee, "contract_declarer", None)
                            or getattr(callee, "contract", None)
                        )
                        c_name = getattr(c_contract, "name", "") if c_contract else ""
                        callee_qn = f"{c_name}::{function_label(callee)}"
                        adjacency[qn].add(callee_qn)
                    elif isinstance(ir, HighLevelCall):
                        # External call → reentry. Then judge whether the
                        # destination is attacker-controlled via dataflow.
                        direct_external.add(qn)
                        dest = getattr(ir, "destination", None)
                        if _destination_is_attacker_controlled(dest, func, unprotected_setters, bucket, diagnostics):
                            direct_callback.add(qn)
                        if _destination_depends_on_param(dest, func, bucket, diagnostics):
                            direct_param_dispatch.add(qn)
                        # Continue tracking the resolved callee for the
                        # standard call-graph edge.
                        callee = getattr(ir, "function", None)
                        if callee is not None:
                            c_contract = (
                                getattr(callee, "contract_declarer", None)
                                or getattr(callee, "contract", None)
                            )
                            c_name = getattr(c_contract, "name", "") if c_contract else ""
                            callee_qn = f"{c_name}::{function_label(callee)}"
                            adjacency[qn].add(callee_qn)
                    elif isinstance(ir, LowLevelCall):
                        op = str(getattr(ir, "function_name", "") or "").lower()
                        dest = getattr(ir, "destination", None)
                        attacker_dest = _destination_is_attacker_controlled(dest, func, unprotected_setters, bucket, diagnostics)
                        param_dest = _destination_depends_on_param(dest, func, bucket, diagnostics)
                        if op == "delegatecall":
                            # Self-delegatecall = dispatcher (handled by
                            # `_function_is_self_delegatecall_dispatcher`).
                            # External-target delegatecall = both reentry
                            # AND a layout-mismatch concern.
                            direct_delegatecall.add(qn)
                            direct_external.add(qn)
                            if attacker_dest:
                                direct_callback.add(qn)
                            if param_dest:
                                direct_param_dispatch.add(qn)
                        elif op in ("call", "callcode"):
                            direct_external.add(qn)
                            if attacker_dest:
                                direct_callback.add(qn)
                            if param_dest:
                                direct_param_dispatch.add(qn)
                        # staticcall doesn't mutate; skipped.
                    elif isinstance(ir, (Send, Transfer)):
                        direct_external.add(qn)
                        dest = getattr(ir, "destination", None)
                        if _destination_is_attacker_controlled(dest, func, unprotected_setters, bucket, diagnostics):
                            direct_callback.add(qn)
                        if _destination_depends_on_param(dest, func, bucket, diagnostics):
                            direct_param_dispatch.add(qn)
        contract_external_fns[contract.name] = external_fns

    # ── Multicall / module-router reachability expansion ──────────────
    # When a function `M` is a self-delegatecall dispatcher, an attacker
    # supplying calldata can route execution to ANY external/public
    # function on the same contract. Add adjacency edges so (W, R) pairs
    # that compose through `M` are discoverable.
    for dispatcher_qn in dispatcher_qns:
        contract_name = dispatcher_qn.split("::", 1)[0]
        for fn_qn in contract_external_fns.get(contract_name, []):
            if fn_qn != dispatcher_qn:
                adjacency[dispatcher_qn].add(fn_qn)

    def transitive_reachers(seeds: set[str]) -> set[str]:
        reverse: dict[str, set[str]] = {qn: set() for qn in adjacency}
        for src, dsts in adjacency.items():
            for dst in dsts:
                reverse.setdefault(dst, set()).add(src)
        result: set[str] = set(seeds)
        frontier = list(seeds)
        while frontier:
            n = frontier.pop()
            for pred in reverse.get(n, ()):
                if pred not in result:
                    result.add(pred)
                    frontier.append(pred)
        return result

    reentry_qns = transitive_reachers(direct_external)
    callback_qns = transitive_reachers(direct_callback)
    delegatecall_qns = transitive_reachers(direct_delegatecall)
    # Param-dispatch uses the DIRECT set, NOT transitive_reachers: the
    # attacker-controlled parameter is local to the dispatching function,
    # so a caller of that function does not control the dispatch target.
    param_dispatch_qns = direct_param_dispatch
    return (
        adjacency,
        reentry_qns,
        callback_qns,
        delegatecall_qns,
        dispatcher_qns,
        transient_qns,
        param_dispatch_qns,
    )


def build_reachable_from(
    adjacency: dict[str, set[str]],
) -> dict[str, set[str]]:
    """Compute `{src: {fns reachable from src}}` once via reverse-topo
    fixpoint. Pair generation then uses O(1) membership checks instead
    of an O(V+E) BFS per pair. For a Midnight-sized graph (~500 fns,
    ~2000 edges, ~5000 pairs) this turns a worst-case 10M-op pair
    generator into a few hundred-K-op closure step."""
    reachable: dict[str, set[str]] = {qn: {qn} for qn in adjacency}
    # Iterate to fixed point. Each pass propagates one hop further.
    # Worst-case O(V) passes (chain graph); in practice converges fast.
    changed = True
    while changed:
        changed = False
        for src, dsts in adjacency.items():
            cur = reachable[src]
            for dst in dsts:
                ext = reachable.get(dst)
                if ext is None:
                    continue
                if not ext.issubset(cur):
                    cur |= ext
                    changed = True
    return reachable


def is_reachable_via(
    reachable: dict[str, set[str]], src: str, dst: str,
) -> bool:
    """O(1) lookup using the pre-computed closure."""
    s = reachable.get(src)
    return bool(s and dst in s)


def generate_pairs(
    writes: list[Site],
    reads: list[Site],
    reachable: dict[str, set[str]],
    reentry_qns: set[str],
    callback_qns: set[str],
    slots: dict[str, Slot],
    diagnostics: list[Diagnostic],
) -> list[Pair]:
    """For each slot, enumerate (W, R) where W and R are in different
    functions and R's function is callable from W's function via the call
    graph (OR vice versa, since multicall and reentry can sequence calls
    in either order within a transaction)."""
    pairs: list[Pair] = []
    by_slot_writes: dict[str, list[Site]] = {}
    by_slot_reads: dict[str, list[Site]] = {}
    for w in writes:
        by_slot_writes.setdefault(w.slotId, []).append(w)
    for r in reads:
        by_slot_reads.setdefault(r.slotId, []).append(r)

    # Dedup at FUNCTION granularity, not line granularity. A function
    # that reads the same slot at lines L964, L965, L967, L970 should
    # produce ONE hypothesis (per writer-function), not four near-
    # identical ones. The LLM judge can't tell them apart from a single
    # context-window read; spawning four calls burns budget on the same
    # work.
    #
    # Key: (slot, writeContract.writeFn, readContract.readFn). For each
    # unique key we keep the FIRST encountered write site and the
    # EARLIEST line read site within the read function so the prompt
    # cites the start of the read region.
    seen: dict[tuple[str, str, str], Pair] = {}

    for slot_id, ws in by_slot_writes.items():
        rs = by_slot_reads.get(slot_id, [])
        for w in ws:
            w_qn = f"{w.contract}::{w.function}"
            for r in rs:
                if w.contract == r.contract and w.function == r.function:
                    continue
                r_qn = f"{r.contract}::{r.function}"
                if not (
                    is_reachable_via(reachable, w_qn, r_qn)
                    or is_reachable_via(reachable, r_qn, w_qn)
                ):
                    continue
                key = (slot_id, w_qn, r_qn)
                reentrant = w_qn in reentry_qns or r_qn in reentry_qns
                via_callback = w_qn in callback_qns or r_qn in callback_qns
                existing = seen.get(key)
                if existing is None:
                    slot_obj = slots.get(slot_id)
                    seen[key] = Pair(
                        slotId=slot_id,
                        write=w,
                        read=r,
                        reentrant=reentrant,
                        viaCallback=via_callback,
                        slotIsTransient=bool(slot_obj and slot_obj.isTransient),
                    )
                else:
                    # Keep the earlier read-line; if equal, keep the
                    # earlier write-line. Preserves citation stability
                    # across runs (same artifact → same canonical lines).
                    if r.line and (not existing.read.line or r.line < existing.read.line):
                        existing.read = r
                    elif r.line == existing.read.line and w.line and (
                        not existing.write.line or w.line < existing.write.line
                    ):
                        existing.write = w
    return list(seen.values())


# ─── Main entrypoint ────────────────────────────────────────────────────────

def _single_file_compile_target(repo_path: str, scope_files: set[str]) -> tuple[str, str | None]:
    """When the caller scoped EXACTLY ONE file, target that file directly so
    a mixed-version repo doesn't drag incompatible out-of-scope pragmas into
    the compile.

    We deliberately do NOT narrow to a subdirectory: crytic-compile's
    standalone-solc platform rejects a directory target ("Expected a
    Solidity file when not using a compilation framework"), and for a
    framework repo (foundry/hardhat) the framework already compiles each
    file with its own pragma-matched solc, so the whole-repo target is
    correct there. Single-file targeting is the only narrowing that's safe
    across both modes. Returns (target, diagnostic_or_None); falls back to
    repo_path otherwise.
    """
    if len(scope_files) != 1:
        return repo_path, None
    only = next(iter(scope_files))
    ap = os.path.normpath(os.path.join(repo_path, only))
    if not os.path.isfile(ap):
        return repo_path, None
    return ap, (
        f"Single in-scope file ({only}) — targeting it directly so "
        f"out-of-scope / mixed-pragma files elsewhere in the repo don't "
        f"break compilation"
    )


def extract(
    repo_path: str,
    scope_globs: list[str],
    scope_files: set[str],
) -> dict:
    diagnostics: list[Diagnostic] = []
    t0 = time.time()

    # Prefer a single-file compile target when the scope is one file (see
    # helper). Otherwise compile the whole repo and let the build framework
    # (or single-file solc mode) resolve pragmas. A narrowed target that
    # fails falls back to the full repo before we give up.
    compile_target, target_diag = _single_file_compile_target(repo_path, scope_files)
    slither = None
    if compile_target != repo_path:
        if target_diag:
            diagnostics.append(Diagnostic(level="info", message=target_diag))
        try:
            slither = Slither(compile_target, solc=os.environ.get("SOLC_PATH"))
        except Exception as e:  # noqa: BLE001
            diagnostics.append(Diagnostic(
                level="warning",
                message=(
                    f"Scoped compile target failed ({e}); "
                    f"falling back to full-repo compilation"
                ),
            ))
            slither = None
    if slither is None:
        try:
            slither = Slither(repo_path, solc=os.environ.get("SOLC_PATH"))
        except Exception as e:  # noqa: BLE001
            detail = str(e)
            # Actionable hint for the bare-parent case: crytic-compile's
            # standalone-solc platform rejects a directory that isn't a
            # framework project ("Expected a Solidity file when not using a
            # compilation framework"). When the target holds framework
            # SUBTREES (each with its own foundry.toml/hardhat.config) the
            # caller (loadSlotGraphMultiTree) should target each subtree
            # individually rather than the parent dir.
            if "Expected a Solidity file" in detail or "compilation framework" in detail:
                has_framework_config = any(
                    os.path.isfile(os.path.join(repo_path, f))
                    for f in ("foundry.toml", "hardhat.config.ts", "hardhat.config.js")
                )
                if not has_framework_config:
                    subtrees = []
                    try:
                        for name in sorted(os.listdir(repo_path)):
                            sub = os.path.join(repo_path, name)
                            if not os.path.isdir(sub):
                                continue
                            if any(
                                os.path.isfile(os.path.join(sub, f))
                                for f in ("foundry.toml", "hardhat.config.ts", "hardhat.config.js")
                            ):
                                subtrees.append(name)
                    except OSError:
                        pass
                    detail += (
                        f" | target is not a framework project; "
                        f"{len(subtrees)} framework subtree(s) detected"
                        + (f" ({', '.join(subtrees[:8])})" if subtrees else "")
                        + " — analyze each subtree individually."
                    )
            return {
                "error": "slither-compile-failed",
                "detail": detail,
                "trace": traceback.format_exc(),
            }
    slither_version = getattr(slither, "version", "unknown") or "unknown"

    def in_scope(rel_path: str) -> bool:
        if scope_files:
            return rel_path in scope_files
        if scope_globs:
            return bool(rel_path) and globs_match(rel_path, scope_globs)
        return True

    # Restrict to contracts whose source file falls under scope (if
    # provided). Slither analyzes everything it can compile; we keep its
    # results pruned to the in-scope subset, but ALWAYS include
    # libraries — they get inlined into in-scope contracts and the site
    # collector filters per-node by file.
    contracts: list[Contract] = []
    for contract in slither.contracts:
        if contract.is_interface:
            continue
        if contract.is_library:
            contracts.append(contract)
            continue
        f_abs, _, _ = file_and_lines(contract)
        f_rel = repo_relative(repo_path, f_abs) if f_abs else ""
        if not in_scope(f_rel):
            continue
        contracts.append(contract)

    bucket = DiagnosticBucket()
    slots = collect_slots(contracts, diagnostics)
    (
        adjacency,
        reentry_qns,
        callback_qns,
        delegatecall_qns,
        dispatcher_qns,
        transient_asm_qns,
        param_dispatch_qns,
    ) = compute_function_to_function_reach(contracts, bucket, diagnostics)
    reachable = build_reachable_from(adjacency)
    writes, reads = collect_sites(
        contracts, slots, repo_path, scope_globs, scope_files,
        delegatecall_qns, callback_qns, param_dispatch_qns, transient_asm_qns,
        bucket, diagnostics,
    )
    pairs = generate_pairs(
        writes, reads, reachable, reentry_qns, callback_qns, slots, diagnostics,
    )
    # Flush per-bucket truncation summaries so the artifact carries the
    # TRUE failure count even when individual messages were capped.
    bucket.flush(diagnostics)

    extraction_ms = int((time.time() - t0) * 1000)
    diagnostics.append(Diagnostic(
        level="info",
        message=(
            f"Extraction completed in {extraction_ms}ms — "
            f"slots={len(slots)} writes={len(writes)} reads={len(reads)} "
            f"pairs={len(pairs)} reentry_fns={len(reentry_qns)} "
            f"callback_fns={len(callback_qns)} "
            f"delegatecall_fns={len(delegatecall_qns)} "
            f"silent_walker_failures={bucket.total_emitted()}"
        ),
    ))

    def site_to_dict(s: Site) -> dict:
        d = asdict(s)
        # Drop optional fields that are None / False so the JSON stays
        # compact and matches the TS schema (where these are absent,
        # not null). Boolean fields default to False; only emit when
        # True so consumers can distinguish "unset" from "explicitly
        # false."
        for k in ("viaAssembly", "viaDelegatecall", "modifiers", "taintSources"):
            if d.get(k) is None:
                d.pop(k, None)
        for k in ("isPrivileged", "hasAttackerControlledDispatch", "dispatchTargetIsParam", "tainted"):
            if not d.get(k):
                d.pop(k, None)
        return d

    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": datetime.now(timezone.utc).isoformat(),
        "repoPath": os.path.abspath(repo_path),
        "scopeGlobs": scope_globs,
        "slitherVersion": slither_version,
        "slots": [asdict(s) for s in slots.values()],
        "writes": [site_to_dict(s) for s in writes],
        "reads": [site_to_dict(s) for s in reads],
        "pairs": [
            {
                "slotId": p.slotId,
                "write": site_to_dict(p.write),
                "read": site_to_dict(p.read),
                "reentrant": p.reentrant,
                "viaCallback": p.viaCallback,
                # Only emit when True so the JSON stays compact and
                # legacy artifacts (without this field) still parse via
                # `slotIsTransient ?? false` on the TS side.
                **({"slotIsTransient": True} if p.slotIsTransient else {}),
            }
            for p in pairs
        ],
        "diagnostics": [asdict(d) for d in diagnostics],
    }


def load_scope_file(path: str, repo_path: str) -> set[str]:
    """Read a JSON file containing a list of repo-relative paths. Used by
    the orchestrator to pass the exact loaded-file set without bloating
    the CLI argument vector."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, list):
        raise ValueError(f"--scope-file must contain a JSON array, got {type(data).__name__}")
    out: set[str] = set()
    repo_abs = os.path.realpath(repo_path)
    for entry in data:
        if not isinstance(entry, str):
            raise ValueError(f"--scope-file entries must be strings, got {type(entry).__name__}")
        normalized = entry.replace("\\", "/")
        if not normalized or os.path.isabs(normalized):
            raise ValueError(f"--scope-file entry must be repo-relative: {entry!r}")
        # Lexical containment is intentional here: a sealed analyzer project
        # may contain manifest-verified symlinks into the immutable target.
        # The broker/sandbox validates those links before this script runs.
        candidate = os.path.abspath(os.path.join(repo_abs, normalized))
        try:
            contained = os.path.commonpath([repo_abs, candidate]) == repo_abs
        except ValueError:
            contained = False
        if not contained:
            raise ValueError(f"--scope-file entry escapes repository: {entry!r}")
        out.add(os.path.relpath(candidate, repo_abs).replace(os.sep, "/"))
    return out


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Slither slot-graph extractor for Argus.")
    parser.add_argument("repo", help="Path to the repo root to analyze.")
    parser.add_argument(
        "--scope-glob",
        action="append",
        default=[],
        help="Glob pattern (repo-relative) limiting which files contribute "
             "sites. Repeatable. Ignored when --scope-file is also set.",
    )
    parser.add_argument(
        "--scope-file",
        default=None,
        help="Path to a JSON file containing a list of repo-relative paths "
             "to include. Strict allow-list — beats --scope-glob.",
    )
    parser.add_argument("--out", default=None, help="Write JSON to file instead of stdout.")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.repo):
        print(json.dumps({"error": "repo-not-a-directory", "path": args.repo}), file=sys.stderr)
        return 3

    scope_files: set[str] = set()
    if args.scope_file:
        try:
            scope_files = load_scope_file(args.scope_file, args.repo)
        except (OSError, json.JSONDecodeError, ValueError) as e:
            print(json.dumps({"error": "scope-file-invalid", "detail": str(e)}), file=sys.stderr)
            return 3

    try:
        artifact = extract(args.repo, args.scope_glob, scope_files)
    except Exception as e:  # noqa: BLE001
        print(json.dumps({
            "error": "internal-extractor-failure",
            "detail": str(e),
            "trace": traceback.format_exc(),
        }), file=sys.stderr)
        return 4

    if "error" in artifact:
        print(json.dumps(artifact), file=sys.stderr)
        return 2

    out_json = json.dumps(artifact, indent=2)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(out_json)
    else:
        sys.stdout.write(out_json)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
