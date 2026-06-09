#!/usr/bin/env python3
"""RwasKILL — blacklist & compliance slicer.

Deterministic, version-independent scope reduction for the blacklist/compliance
node. Rather than feed a whole repo to the model (which causes cross-contract
state contamination and hallucination), this picks only the contracts that carry
compliance logic and bundles them with a signal index the agent can anchor to.

It is intentionally a *signal* slicer, not a full program slicer: it selects at
the contract level using a curated set of SK-01 signals, and emits line-located
hits so the agent looks at real code, not an inferred summary.

Usage:
    slice.py [TARGET_DIR] [--out FILE] [--intake DIR]

    TARGET_DIR   root to scan for .sol files            (default: .)
    --out FILE   slice bundle to write   (default: ./.rwaskill/slice-blacklist.md)
    --intake DIR intake dir with function-summary.txt   (default: ./.rwaskill)

Exit code 0 if a slice was produced, 2 if no compliance signals were found
(nothing for the blacklist node to audit).
"""
from __future__ import annotations
import argparse
import os
import re
import sys
from pathlib import Path

# SK-01 signals. Each maps a regex to the pattern it hints at. Kept conservative
# to limit noise — presence selects a contract into scope; the agent confirms.
SIGNALS: list[tuple[str, str]] = [
    (r"\bisBlacklist(ed)?\b",            "blacklist state"),
    (r"\b_?blacklist\w*\b",              "blacklist logic"),
    (r"\bfrozen\b",                      "freeze state (compliance)"),
    (r"\b(is)?[Ff]roze?n?\b|\bnotFrozen\b", "freeze gate"),
    (r"\b(un)?freeze\w*\b",              "freeze/unfreeze control"),
    (r"\bsetApprovalForAll\b",           "operator approval (revoke-trap surface)"),
    (r"\bisApprovedForAll\b",            "operator approval query"),
    (r"\bapprove\s*\(",                  "single-token approval"),
    (r"\b_beforeTokenTransfer\b",        "transfer hook (compliance gate)"),
    (r"\b_update\b",                     "ERC transfer hook override"),
    (r"\bwhenNotPaused\b",               "pause gate"),
    (r"\bonlyWhitelisted\b",             "whitelist gate"),
    (r"\bemergencyWithdraw\w*\b",        "emergency withdrawal (admin/trust)"),
    (r"\bisWhitelisted\b",               "whitelist state"),
]

EXCLUDE_PARTS = ("/interfaces/", "/lib/", "/mocks/", "/test/", "/out/", "/.rwaskill/")
EXCLUDE_NAME = re.compile(r".*(\.t\.sol|Test.*\.sol|Mock.*\.sol)$")

CONTRACT_RE = re.compile(r"^\s*(abstract\s+)?(contract|library)\s+(\w+)")


def in_scope(p: Path) -> bool:
    s = str(p).replace(os.sep, "/")
    if any(part in s for part in EXCLUDE_PARTS):
        return False
    if EXCLUDE_NAME.match(p.name):
        return False
    return True


def strip_comment(line: str, in_block: bool):
    """Return (code_only, still_in_block). Removes // and /* */ comments so
    signal words inside documentation are not mistaken for code."""
    out = []
    i = 0
    n = len(line)
    while i < n:
        two = line[i:i + 2]
        if in_block:
            if two == "*/":
                in_block = False
                i += 2
            else:
                i += 1
            continue
        if two == "//":
            break  # rest of line is a comment
        if two == "/*":
            in_block = True
            i += 2
            continue
        out.append(line[i])
        i += 1
    return "".join(out), in_block


def scan_file(path: Path):
    """Return (hits, contract_names). hits = list of (line_no, signal_desc, text).
    Only real code is scanned — comments are stripped first."""
    hits = []
    contracts = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return hits, contracts
    compiled = [(re.compile(rx), desc) for rx, desc in SIGNALS]
    in_block = False
    for i, raw in enumerate(lines, 1):
        code, in_block = strip_comment(raw, in_block)
        if not code.strip():
            continue
        m = CONTRACT_RE.match(code)
        if m:
            contracts.append(m.group(3))
        for rx, desc in compiled:
            if rx.search(code):
                hits.append((i, desc, code.strip()))
    return hits, contracts


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default=".")
    ap.add_argument("--out", default="./.rwaskill/slice-blacklist.md")
    ap.add_argument("--intake", default="./.rwaskill")
    args = ap.parse_args()

    root = Path(args.target).resolve()
    sol_files = [p for p in root.rglob("*.sol") if in_scope(p)]

    selected = []  # (path, hits, contracts)
    for p in sorted(sol_files):
        hits, contracts = scan_file(p)
        if hits:
            selected.append((p, hits, contracts))

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    if not selected:
        out.write_text(
            "# RwasKILL slice — blacklist & compliance\n\n"
            "No compliance/blacklist signals found in scope. Nothing for this "
            "node to audit.\n",
            encoding="utf-8",
        )
        print(f"[slice] no compliance signals found across {len(sol_files)} file(s)")
        return 2

    fsummary = Path(args.intake) / "function-summary.txt"
    fsummary_txt = fsummary.read_text(encoding="utf-8", errors="replace") if fsummary.exists() else ""

    parts = []
    parts.append("# RwasKILL slice — blacklist & compliance\n")
    parts.append(
        f"Scanned {len(sol_files)} in-scope `.sol` file(s); "
        f"{len(selected)} carry compliance signals and are included below.\n"
    )

    # Signal index first — the agent's anchor.
    parts.append("## Signal index\n")
    for p, hits, contracts in selected:
        rel = p.relative_to(root)
        parts.append(f"\n### {rel}  (contracts: {', '.join(contracts) or 'n/a'})")
        for line_no, desc, text in hits:
            parts.append(f"- L{line_no}: **{desc}** — `{text}`")
    parts.append("")

    # Deterministic map, if intake produced one.
    if fsummary_txt.strip():
        parts.append("## Deterministic map (slither function-summary)\n")
        parts.append("```\n" + fsummary_txt.strip() + "\n```\n")

    # Full source of selected contracts.
    parts.append("## Source (selected contracts only)\n")
    for p, _hits, _contracts in selected:
        rel = p.relative_to(root)
        body = p.read_text(encoding="utf-8", errors="replace")
        parts.append(f"### {rel}\n```solidity\n{body}\n```\n")

    out.write_text("\n".join(parts), encoding="utf-8")
    print(f"[slice] {len(selected)} contract file(s) selected -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
