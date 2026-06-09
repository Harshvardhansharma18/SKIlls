#!/usr/bin/env python3
"""RwasKILL — deterministic blacklist/compliance detectors (Slither-backed).

Detection is authoritative and never drops a finding. These detectors analyze
Slither's IR/CFG (not regex) to flag structural compliance flaws BL-01..BL-05.
Every match is surfaced with a stated confidence; a separate, optional PoC layer
may later *raise or lower* that confidence, but nothing here is gated on a PoC.

This is the correct tool for the structural members of the family: an inescapable
blacklist or an approve/transfer asymmetry is a property of the code's shape, so
it should be found deterministically, instantly, and for free — not by asking an
LLM to compile a test.

Usage:
    blacklist_detectors.py TARGET [--json OUT.json]

TARGET may be a .sol file, a directory, or a Foundry/Hardhat project root.
Exit code is always 0 (a clean run with zero findings is a valid result);
non-zero only on a hard analysis failure.
"""
from __future__ import annotations
import argparse
import json
import re
import sys

try:
    from slither import Slither
    from slither.core.cfg.node import NodeType
except ImportError:
    sys.stderr.write("error: slither is not installed (pip install slither-analyzer)\n")
    sys.exit(3)

BLACKLIST_RE = re.compile(r"blacklist|blocklist|denylist|banned", re.I)
FREEZE_RE = re.compile(r"frozen|freeze|frozenaccounts?", re.I)
ACTIVE_RE = re.compile(r"active|position|loan|pawn|collateral|borrow|debt", re.I)


def _loc(x):
    """(file, line) for a Slither object, best-effort."""
    try:
        sm = x.source_mapping
        line = sm.lines[0] if sm.lines else 0
        return sm.filename.short, line
    except Exception:
        return "?", 0


def _reads_name(fn, pattern) -> bool:
    """True if the function (or any of its modifiers) reads a state var whose
    name matches `pattern`."""
    try:
        if any(pattern.search(v.name or "") for v in fn.state_variables_read):
            return True
        for m in getattr(fn, "modifiers", []):
            if any(pattern.search(v.name or "") for v in m.state_variables_read):
                return True
    except Exception:
        pass
    return False


def _branches_on_bool(fn) -> bool:
    """True if some IF node's condition reads a bool parameter of the function —
    i.e. the function distinguishes the two values of (e.g.) `approved`."""
    bool_params = [p for p in fn.parameters if str(p.type) == "bool"]
    if not bool_params:
        return False
    for n in fn.nodes:
        if n.type == NodeType.IF and any(v in bool_params for v in n.variables_read):
            return True
    return False


def _finding(bl, title, sev, conf, klass, contract, fn, evidence, note):
    f, line = _loc(fn) if fn is not None else _loc(contract)
    return {
        "id": bl,
        "title": title,
        "severity": sev,
        "confidence": conf,
        "class": klass,            # CODE | TRUST | REVIEW
        "status": "DETECTED",      # never DROPPED; PoC layer may set CONFIRMED/UNCONFIRMED
        "contract": contract.name,
        "function": fn.name if fn is not None else None,
        "location": f"{f}:{line}",
        "evidence": evidence,
        "note": note,
    }


# --- detectors -------------------------------------------------------------

def detect_bl01(c, findings):
    """BL-01 inescapable blacklist: setApprovalForAll guards on a blacklist state
    var but the guard is not control-dependent on the `approved` bool, so revoke
    reverts too."""
    for fn in c.functions:
        if fn.name != "setApprovalForAll" or fn.contract_declarer != c:
            continue
        if _reads_name(fn, BLACKLIST_RE) and not _branches_on_bool(fn):
            findings.append(_finding(
                "BL-01", "Inescapable blacklist (revocation blocked)",
                "HIGH", "HIGH", "CODE", c, fn,
                "setApprovalForAll reads a blacklist state variable in its guard "
                "but no branch on the `approved` parameter gates it",
                "Guard fires on both grant and revoke; a holder cannot revoke a "
                "blacklisted operator. Fix: nest the check under `if (approved)`.",
            ))


def detect_bl02(c, findings):
    """BL-02 approval-delegation bypass: setApprovalForAll checks the blacklist
    but approve() does not, so the blacklist is cosmetic."""
    has_setall_check = any(
        fn.name == "setApprovalForAll" and _reads_name(fn, BLACKLIST_RE)
        for fn in c.functions
    )
    if not has_setall_check:
        return
    for fn in c.functions:
        if fn.name == "approve" and fn.contract_declarer == c and fn.visibility in ("public", "external"):
            if not _reads_name(fn, BLACKLIST_RE):
                findings.append(_finding(
                    "BL-02", "Approval delegation bypasses operator blacklist",
                    "HIGH", "MEDIUM", "CODE", c, fn,
                    "setApprovalForAll enforces the blacklist but approve() reads "
                    "no blacklist state",
                    "A blacklisted account can still delegate via approve(); the "
                    "blacklist is cosmetic. Check msg.sender in approve() too.",
                ))


def detect_bl04(c, findings):
    """BL-04 emergency withdrawal on active collateral (TRUST-class): an
    admin-gated emergency mover that does not consult any active-position state."""
    for fn in c.functions:
        if fn.contract_declarer != c or not re.search(r"emergency", fn.name or "", re.I):
            continue
        if not re.search(r"withdraw|transfer|rescue|seize|recover", fn.name or "", re.I):
            continue
        checks_active = _reads_name(fn, ACTIVE_RE) or any(
            ACTIVE_RE.search(v.name or "") for v in fn.variables_read
        )
        if not checks_active:
            findings.append(_finding(
                "BL-04", "Emergency withdrawal without active-position check",
                "MEDIUM", "MEDIUM", "TRUST", c, fn,
                "emergency mover reads no active/position/loan state before moving assets",
                "Admin can move escrowed assets backing active positions. This is a "
                "centralization/trust assumption — document it; add an active-position "
                "guard or timelock.",
            ))


def detect_bl05(c, findings):
    """BL-05 ERC20 freeze asymmetry: a freeze check gates _approve (on the
    spender) while _transfer's gating may not cover the caller path."""
    approve_def = next(
        (f for f in c.functions if f.name == "_approve" and f.contract_declarer == c), None
    )
    transfer_frozen = any(
        fn.name == "_transfer" and _reads_name(fn, FREEZE_RE) for fn in c.functions
    )
    if approve_def is not None and _reads_name(approve_def, FREEZE_RE) and transfer_frozen:
        fn = approve_def
        findings.append(_finding(
            "BL-05", "ERC20 freeze asymmetry (approve-gated, caller path unguarded)",
            "MEDIUM", "MEDIUM", "CODE", c, fn,
            "_approve and _transfer both gate on freeze state; verify the "
            "transferFrom caller (msg.sender) is also blocked",
            "If freeze gates _approve(spender) but _transfer checks only from/to, a "
            "frozen spender with an infinite allowance can still spend and the holder "
            "cannot revoke. Confirm with a PoC (see BL-05 pattern).",
        ))


def detect_bl03(c, findings):
    """BL-03 cross-contract liquidation dependency (REVIEW): a liquidation path
    that makes external calls which a paused/blacklisting collateral contract
    could revert."""
    for fn in c.functions:
        if fn.contract_declarer != c or not re.search(r"liquidat", fn.name or "", re.I):
            continue
        try:
            ext = list(fn.high_level_calls)
        except Exception:
            ext = []
        if ext:
            findings.append(_finding(
                "BL-03", "Liquidation depends on external contract calls",
                "MEDIUM", "LOW", "REVIEW", c, fn,
                f"liquidation function makes {len(ext)} external call(s)",
                "If the external collateral/token contract can be paused or can "
                "blacklist this contract, liquidation may revert permanently, "
                "trapping funds. Verify the external contract's failure modes.",
            ))


DETECTORS = [detect_bl01, detect_bl02, detect_bl03, detect_bl04, detect_bl05]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target")
    ap.add_argument("--json", dest="json_out")
    args = ap.parse_args()

    try:
        sl = Slither(args.target)
    except Exception as e:  # compile/parse failure is a hard error, reported as such
        sys.stderr.write(f"error: slither could not analyze target: {e}\n")
        return 2

    findings = []
    for c in sl.contracts:
        if c.is_interface:
            continue
        cf, _ = _loc(c)
        if re.search(r"/(test|tests|mocks?|lib|node_modules)/|\.t\.sol$|Test$|Mock$", cf or ""):
            continue  # don't audit test harnesses, mocks, or dependencies
        for det in DETECTORS:
            try:
                det(c, findings)
            except Exception as e:
                sys.stderr.write(f"warn: {det.__name__} failed on {c.name}: {e}\n")

    # De-dup identical (id, contract, function) across inheritance copies.
    seen, deduped = set(), []
    for f in findings:
        key = (f["id"], f["contract"], f["function"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)

    out = {"target": args.target, "findings": deduped, "count": len(deduped)}
    payload = json.dumps(out, indent=2)
    if args.json_out:
        with open(args.json_out, "w") as fh:
            fh.write(payload)
    print(payload)
    return 0


if __name__ == "__main__":
    sys.exit(main())
