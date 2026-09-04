#!/usr/bin/env python3
"""
Slither API surface probe.

Compiles a small fixture against the installed slither and asserts that
every attribute / method / type the extractor depends on actually exists
and behaves as expected. The fixture is engineered to exercise:

  - declared state variables (regular + Solidity `transient` keyword)
  - inline-assembly `tstore`/`tload` (modern lowered shape)
  - inline-assembly `delegatecall`
  - Solidity `unchecked { ... }` block
  - modifier with msg.sender comparison (Function.is_protected = True)
  - HighLevelCall destination derived from a function parameter
    (dataflow target for is_dependent)
  - LowLevelCall with function_name == "delegatecall" / "call"
  - InternalCall and LibraryCall IR shapes
  - Storage pointer aliasing (`Foo storage f = items[i]; f.field = v;`)

Run standalone:
    slither-api-probe.py            # exit 0 if API surface matches; 2 if not
    slither-api-probe.py --json     # machine-readable report on stdout

The slot-graph loader runs this in a once-per-run preflight on cache miss.
A failed probe SHORT-CIRCUITS the extractor — better a clean "API
incompatible, please report" message than the silent assembly-detection
regression I shipped last session.

Exit codes:
    0  success — every assertion passed
    2  slither not importable
    3  fixture failed to compile (solc-select / pragma mismatch)
    4  one or more API assertions failed (details on stderr / --json)
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import traceback
from dataclasses import asdict, dataclass, field

try:
    from slither.slither import Slither
    from slither.core.cfg.node import NodeType
    from slither.core.declarations import Function
    from slither.core.variables.state_variable import StateVariable
    from slither.analyses.data_dependency.data_dependency import is_dependent
    from slither.slithir.operations import (
        HighLevelCall,
        InternalCall,
        LibraryCall,
        LowLevelCall,
    )
except ImportError as e:  # noqa: BLE001
    print(json.dumps({
        "ok": False,
        "error": "slither-not-installed",
        "detail": str(e),
    }), file=sys.stderr)
    sys.exit(2)


# Fixture engineered so EVERY shape the extractor consumes appears.
# Pragma is ^0.8.26 so the assembly TSTORE/TLOAD surface remains compatible
# with pinned 0.8.26 projects. Typed transient state variables require 0.8.28+
# and are inserted conditionally below.
FIXTURE = r"""
// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.26;

interface IUserCallback {
    function handle(uint256 v) external returns (bytes4);
}

library Lib {
    function tExchange(uint256 baseSlot, uint256 value) internal returns (uint256 prev) {
        assembly ("memory-safe") {
            prev := tload(baseSlot)
            tstore(baseSlot, value)
        }
    }
}

contract Probe {
    struct Pos {
        uint256 debt;
        uint256 credit;
    }

    address public owner;
    address public admin;
    __ARGUS_TRANSIENT_DECLARATION__
    mapping(uint256 => Pos) private positions;

    uint256 internal constant LOCK_SLOT = 0xabc;

    modifier onlyOwner() {
        require(msg.sender == owner, "only owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    /// Privileged write (msg.sender check via modifier).
    function setAdmin(address a) external onlyOwner {
        admin = a;
    }

    /// Attacker-controlled dispatch: callback parameter is called.
    function dispatch(IUserCallback cb, uint256 v) external returns (bytes4) {
        return cb.handle(v);
    }

    /// Storage pointer aliasing into a struct field.
    function mutateField(uint256 id, uint256 newDebt) external {
        Pos storage p = positions[id];
        p.debt = newDebt;
    }

    /// Solidity-syntax delegatecall to self. LowLevelCall IR's
    /// `function_name` resolves to "delegatecall" here.
    function selfDelegateSolidity(bytes calldata data) external returns (bytes memory) {
        (bool ok, bytes memory ret) = address(this).delegatecall(data);
        require(ok, "fail");
        return ret;
    }

    /// Raw inline-assembly delegatecall. NO LowLevelCall IR is emitted by
    /// slither — detection must scan `node.expression` source text for the
    /// `delegatecall(...)` mnemonic.
    function selfDelegateAsm(bytes calldata data) external returns (bytes memory) {
        bytes memory ret;
        assembly {
            let ptr := mload(0x40)
            calldatacopy(ptr, data.offset, data.length)
            let ok := delegatecall(gas(), address(), ptr, data.length, 0, 0)
            ret := mload(0x40)
            if iszero(ok) { revert(0, 0) }
        }
        return ret;
    }

    /// Transient lock via library helper (cross-function transient pair).
    function takeLock() external {
        Lib.tExchange(LOCK_SLOT, 1);
    }

    function checkLock() external returns (uint256) {
        return Lib.tExchange(LOCK_SLOT, 0);
    }

    /// Unchecked block exercising NodeType.UNCHECKED_START/END.
    function unsafeAdd(uint256 a, uint256 b) external pure returns (uint256 c) {
        unchecked {
            c = a + b;
        }
    }
}
"""


def _solc_version_tuple(version: str) -> tuple[int, int, int]:
    """Parse the numeric Solidity release prefix, ignoring build metadata."""
    try:
        parts = version.split("+", 1)[0].split(".")
        numbers = [int(part) for part in parts[:3]]
        numbers.extend([0] * (3 - len(numbers)))
        return numbers[0], numbers[1], numbers[2]
    except (TypeError, ValueError):
        return (0, 0, 0)


def _supports_typed_transient(version: str) -> bool:
    return _solc_version_tuple(version) >= (0, 8, 28)


def _fixture_for_solc(version: str) -> str:
    declaration = "uint256 private transient _lock;" if _supports_typed_transient(version) else ""
    return FIXTURE.replace("__ARGUS_TRANSIENT_DECLARATION__", declaration)


@dataclass
class Assertion:
    """One probe assertion result."""
    id: str
    description: str
    passed: bool
    detail: str = ""


@dataclass
class ProbeReport:
    ok: bool
    slither_version: str
    solc_version: str
    assertions: list[Assertion] = field(default_factory=list)
    fatal: str = ""


def _solc_version() -> str:
    """Best-effort active solc version via `solc --version`."""
    try:
        import subprocess
        out = subprocess.run(
            ["solc", "--version"],
            capture_output=True, text=True, timeout=10,
        )
        for line in out.stdout.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except Exception:  # noqa: BLE001
        pass
    return "unknown"


def _slither_version() -> str:
    try:
        from importlib.metadata import version
        return version("slither-analyzer")
    except Exception:  # noqa: BLE001
        return "unknown"


def _run_probe(fixture_path: str) -> ProbeReport:
    report = ProbeReport(
        ok=False,
        slither_version=_slither_version(),
        solc_version=_solc_version(),
    )
    try:
        slither = Slither(fixture_path, solc=os.environ.get("SOLC_PATH"))
    except Exception as e:  # noqa: BLE001
        report.fatal = f"slither compilation failed: {e}\n{traceback.format_exc(limit=8)}"
        return report

    probe = next(
        (c for c in slither.contracts if c.name == "Probe"),
        None,
    )
    lib = next(
        (c for c in slither.contracts if c.name == "Lib"),
        None,
    )
    if probe is None or lib is None:
        report.fatal = "fixture contracts not found after compilation"
        return report

    def fn(contract, name: str) -> Function | None:
        return next(
            (f for f in contract.functions_declared if f.name == name),
            None,
        )

    def _record(id_: str, desc: str, ok: bool, detail: str = "") -> None:
        report.assertions.append(
            Assertion(id=id_, description=desc, passed=ok, detail=detail),
        )

    # ── 1. State-variable inventory ─────────────────────────────────────
    supports_typed_transient = _supports_typed_transient(report.solc_version)
    expected_state_vars = {"owner", "admin", "positions"}
    if supports_typed_transient:
        expected_state_vars.add("_lock")
    state_var_names = {sv.name for sv in probe.state_variables_declared}
    _record(
        "state_variables_declared",
        "Probe.state_variables_declared lists declared slots",
        expected_state_vars.issubset(state_var_names),
        f"got {sorted(state_var_names)}",
    )

    lock = next(
        (sv for sv in probe.state_variables_declared if sv.name == "_lock"),
        None,
    )
    _record(
        "state_variable_is_transient",
        "StateVariable.is_transient flags Solidity `transient` keyword",
        not supports_typed_transient or (
            lock is not None and bool(getattr(lock, "is_transient", False))
        ),
        (
            f"_lock.is_transient = {getattr(lock, 'is_transient', None)!r}"
            if supports_typed_transient
            else f"not applicable for solc {report.solc_version}; typed transient requires 0.8.28+"
        ),
    )

    # ── 2. Function.is_protected modeling msg.sender check ──────────────
    set_admin = fn(probe, "setAdmin")
    _record(
        "function_is_protected_true",
        "Function.is_protected() returns True for msg.sender-gated function",
        set_admin is not None and set_admin.is_protected(),
        f"setAdmin.is_protected() = {set_admin.is_protected() if set_admin else 'N/A'}",
    )
    dispatch = fn(probe, "dispatch")
    _record(
        "function_is_protected_false",
        "Function.is_protected() returns False for unprotected function",
        dispatch is not None and not dispatch.is_protected(),
        f"dispatch.is_protected() = {dispatch.is_protected() if dispatch else 'N/A'}",
    )

    # ── 3. NodeType.ASSEMBLY / ENDASSEMBLY markers ──────────────────────
    take_lock = fn(probe, "takeLock")
    check_lock = fn(probe, "checkLock")
    lib_t_exchange = fn(lib, "tExchange")
    asm_seen = False
    if lib_t_exchange is not None:
        for n in lib_t_exchange.nodes:
            if getattr(n, "type", None) == NodeType.ASSEMBLY:
                asm_seen = True
                break
    _record(
        "nodetype_assembly_marker",
        "NodeType.ASSEMBLY marker appears inside `assembly { ... }` block",
        asm_seen,
        "no ASSEMBLY node found inside Lib.tExchange body" if not asm_seen else "",
    )

    # ── 4. Assembly content reachable via node.expression text ─────────
    tstore_or_tload_seen = False
    if lib_t_exchange is not None:
        for n in lib_t_exchange.nodes:
            expr = getattr(n, "expression", None)
            text = str(expr) if expr is not None else ""
            if "tstore" in text.lower() or "tload" in text.lower():
                tstore_or_tload_seen = True
                break
    _record(
        "asm_content_in_expression",
        "Modern slither lowers tstore/tload into EXPRESSION nodes whose "
        "expression() contains the mnemonic",
        tstore_or_tload_seen,
        "no node.expression contained tstore/tload — extractor's "
        "transient detection will silently miss every Tier 2 protocol",
    )

    # ── 5. `unchecked { ... }` block detection via Scope.is_checked ────
    # Slither 0.11.5 does NOT have UNCHECKED_START / UNCHECKED_END
    # NodeTypes. Instead nodes inside `unchecked { ... }` carry a
    # `Scope` object as `node.scope` whose `is_checked` attribute is
    # False. Nodes at function root (ENTRYPOINT, RETURN, ...) have the
    # FunctionContract as their scope, which we treat as "checked."
    unsafe_add = fn(probe, "unsafeAdd")
    unchecked_seen = False
    if unsafe_add is not None:
        for n in unsafe_add.nodes:
            scope = getattr(n, "scope", None)
            is_checked = getattr(scope, "is_checked", True)
            if not is_checked:
                unchecked_seen = True
                break
    _record(
        "scope_is_checked_false_inside_unchecked",
        "Nodes inside `unchecked { ... }` have node.scope.is_checked == False",
        unchecked_seen,
        "B3 unchecked detection: walk node.scope.is_checked",
    )

    # ── 6. HighLevelCall + LowLevelCall IR shapes ───────────────────────
    have_hlc = False
    if dispatch is not None:
        for n in dispatch.nodes:
            for ir in n.irs:
                if isinstance(ir, HighLevelCall):
                    have_hlc = True
    _record(
        "highlevel_call_ir",
        "HighLevelCall IR appears for external interface calls",
        have_hlc,
    )

    # Solidity-syntax delegatecall: LowLevelCall.function_name resolves.
    self_delegate_sol = fn(probe, "selfDelegateSolidity")
    have_llc_sol = False
    sol_function_name = None
    if self_delegate_sol is not None:
        for n in self_delegate_sol.nodes:
            for ir in n.irs:
                if isinstance(ir, LowLevelCall):
                    have_llc_sol = True
                    sol_function_name = str(getattr(ir, "function_name", "") or "")
                    break
            if have_llc_sol:
                break
    _record(
        "lowlevel_call_solidity_function_name",
        "Solidity-syntax `.delegatecall(...)` produces LowLevelCall with "
        "function_name == 'delegatecall'",
        have_llc_sol and "delegatecall" in (sol_function_name or "").lower(),
        f"function_name = {sol_function_name!r}",
    )

    # Raw assembly delegatecall: no LowLevelCall IR — must scan node
    # expression text for the mnemonic.
    self_delegate_asm = fn(probe, "selfDelegateAsm")
    asm_dc_in_expr = False
    if self_delegate_asm is not None:
        for n in self_delegate_asm.nodes:
            expr = str(getattr(n, "expression", None) or "").lower()
            if "delegatecall" in expr:
                asm_dc_in_expr = True
                break
    _record(
        "asm_delegatecall_in_expression",
        "Raw-assembly delegatecall mnemonic appears in node.expression text "
        "(fallback detection path for dispatcher recognition)",
        asm_dc_in_expr,
        "extractor's ASM_SELF_DELEGATECALL_RE will silently miss every "
        "asm-level dispatcher if this assertion stays false",
    )

    # ── 7. is_dependent dataflow walks parameter → call destination ────
    dep_works = False
    dep_detail = ""
    if dispatch is not None:
        # cb param dependency should reach the HighLevelCall destination.
        cb_param = next(
            (p for p in dispatch.parameters if p.name == "cb"),
            None,
        )
        if cb_param is not None:
            for n in dispatch.nodes:
                for ir in n.irs:
                    if isinstance(ir, HighLevelCall):
                        dest = getattr(ir, "destination", None)
                        if dest is None:
                            continue
                        try:
                            if is_dependent(dest, cb_param, dispatch):
                                dep_works = True
                        except Exception as e:  # noqa: BLE001
                            dep_detail = f"is_dependent raised: {e}"
                            break
    _record(
        "is_dependent_param_to_destination",
        "is_dependent(call.destination, param, function) returns True when "
        "destination flows from a parameter",
        dep_works,
        dep_detail,
    )

    # ── 8. Storage pointer detection (LocalIRVariable.is_storage) ──────
    mutate_field = fn(probe, "mutateField")
    saw_storage_pointer = False
    if mutate_field is not None:
        for n in mutate_field.nodes:
            for ir in n.irs:
                for v in getattr(ir, "read", []) or []:
                    lv = getattr(v, "local_variable", None) or v
                    if getattr(lv, "is_storage", False):
                        saw_storage_pointer = True
                        break
                if saw_storage_pointer:
                    break
            if saw_storage_pointer:
                break
    _record(
        "local_var_is_storage",
        "Local variables of `storage` reference type expose is_storage = True "
        "(required for C1 storage-pointer aliasing)",
        saw_storage_pointer,
        "C1 will need a different approach if this assertion stays false",
    )

    # ── 9. InternalCall / LibraryCall present and resolvable ───────────
    saw_lib_call = False
    if take_lock is not None:
        for n in take_lock.nodes:
            for ir in n.irs:
                if isinstance(ir, (LibraryCall, InternalCall)):
                    saw_lib_call = True
                    break
    _record(
        "library_call_ir",
        "LibraryCall (or InternalCall) IR represents `Lib.tExchange(...)`",
        saw_lib_call,
    )

    # ── 10. Modifier list reachable via Function.modifiers ─────────────
    has_modifiers = (
        set_admin is not None
        and any(m.name == "onlyOwner" for m in (set_admin.modifiers or []))
    )
    _record(
        "function_modifiers",
        "Function.modifiers exposes named modifiers applied to the function",
        has_modifiers,
    )

    report.ok = all(a.passed for a in report.assertions)
    return report


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--json", action="store_true",
        help="Emit machine-readable report on stdout instead of human prose",
    )
    args = parser.parse_args(argv)

    # Write fixture to a temp file slither can compile standalone.
    with tempfile.TemporaryDirectory(prefix="argus-probe-") as tmpdir:
        fixture_path = os.path.join(tmpdir, "Probe.sol")
        compiler_version = _solc_version()
        with open(fixture_path, "w", encoding="utf-8") as f:
            f.write(_fixture_for_solc(compiler_version))
        # Give crytic-compile an explicit offline project root. Without this,
        # its Foundry platform probe asserts on a standalone temp file before
        # it can honor the pinned compiler path.
        with open(os.path.join(tmpdir, "foundry.toml"), "w", encoding="utf-8") as f:
            compiler = os.environ.get("SOLC_PATH", "solc").replace('"', '')
            f.write(f'[profile.default]\nsrc = "."\noffline = true\nauto_detect_solc = false\nsolc = "{compiler}"\n')
        try:
            report = _run_probe(fixture_path)
        except Exception:  # noqa: BLE001
            print(json.dumps({
                "ok": False,
                "error": "probe-crashed",
                "trace": traceback.format_exc(),
            }), file=sys.stderr)
            return 4

    if args.json:
        print(json.dumps({
            "ok": report.ok,
            "slither_version": report.slither_version,
            "solc_version": report.solc_version,
            "fatal": report.fatal,
            "assertions": [asdict(a) for a in report.assertions],
        }, indent=2))
    else:
        print(f"slither {report.slither_version} | solc {report.solc_version}")
        if report.fatal:
            print(f"FATAL: {report.fatal}", file=sys.stderr)
        for a in report.assertions:
            mark = "✓" if a.passed else "✗"
            line = f"  {mark} {a.id}: {a.description}"
            if a.detail and not a.passed:
                line += f"\n      {a.detail}"
            print(line, file=sys.stderr if not a.passed else sys.stdout)
        print(f"\n{'PASS' if report.ok else 'FAIL'}: "
              f"{sum(1 for a in report.assertions if a.passed)}/"
              f"{len(report.assertions)}",
              file=sys.stdout if report.ok else sys.stderr)

    if report.fatal:
        return 3
    return 0 if report.ok else 4


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
