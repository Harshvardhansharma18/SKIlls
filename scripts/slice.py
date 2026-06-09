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

# Captures: kind, name, and the raw inheritance list after `is` (up to the `{`).
CONTRACT_DECL = re.compile(
    r"^\s*(?:abstract\s+)?(contract|interface|library)\s+(\w+)(?:\s+is\s+([^{]+))?"
)


def parse_bases(raw: str) -> list[str]:
    """Parse a Solidity inheritance list (`A, B(args), C`) into base names,
    splitting on top-level commas and dropping constructor-arg parentheses."""
    bases = []
    depth = 0
    cur = ""
    for ch in raw or "":
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            bases.append(cur)
            cur = ""
        elif depth == 0:
            cur += ch
    bases.append(cur)
    out = []
    for b in bases:
        b = b.strip()
        if b:
            out.append(b.split()[-1])  # base name is the last token
    return out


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
    """Return a list of per-contract records:
        {name, kind, bases, file, hits: [(line, desc, text), ...]}
    Hits are attributed to the contract whose body contains them, so signals are
    tied to a contract (and therefore to the inheritance graph). Comments are
    stripped before scanning."""
    records = []
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return records
    compiled = [(re.compile(rx), desc) for rx, desc in SIGNALS]
    in_block = False
    depth = 0
    cur = None
    opened = False  # has the current contract's opening brace been seen yet
    for i, raw in enumerate(lines, 1):
        code, in_block = strip_comment(raw, in_block)
        if not code.strip():
            continue
        if cur is None:
            m = CONTRACT_DECL.match(code)
            if m:
                cur = {
                    "name": m.group(2),
                    "kind": m.group(1),
                    "bases": parse_bases(m.group(3)),
                    "file": path,
                    "hits": [],
                }
                opened = False
        if cur is not None:
            for rx, desc in compiled:
                if rx.search(code):
                    cur["hits"].append((i, desc, code.strip()))
        opens = code.count("{")
        closes = code.count("}")
        if cur is not None and not opened and opens > 0:
            opened = True
        depth += opens - closes
        if cur is not None and opened and depth <= 0:
            records.append(cur)
            cur = None
            depth = 0
            opened = False
    if cur is not None:  # unterminated (best effort)
        records.append(cur)
    return records


def transitive_bases(name: str, name_map: dict) -> set:
    """All ancestor contract names reachable from `name` via inheritance,
    resolved only among in-scope contracts (lib/OZ bases stop the walk)."""
    seen = set()
    stack = list(name_map.get(name, {}).get("bases", []))
    while stack:
        b = stack.pop()
        if b in seen:
            continue
        seen.add(b)
        stack.extend(name_map.get(b, {}).get("bases", []))
    return seen


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("target", nargs="?", default=".")
    ap.add_argument("--out", default="./.rwaskill/slice-blacklist.md")
    ap.add_argument("--intake", default="./.rwaskill")
    args = ap.parse_args()

    root = Path(args.target).resolve()
    sol_files = [p for p in root.rglob("*.sol") if in_scope(p)]

    # Parse every in-scope contract once, then resolve the inheritance graph.
    records = []
    for p in sorted(sol_files):
        records.extend(scan_file(p))
    name_map = {r["name"]: r for r in records}
    seeds = {r["name"] for r in records if r["hits"]}

    # A contract is relevant if it carries compliance signals directly OR
    # inherits (transitively) from a contract that does. The latter is what
    # catches a thin child like StablecoinV2 whose freeze logic lives in its
    # parent — selecting the child without it would hide the real surface.
    selected = []  # (record, reason)
    for r in records:
        inherited = transitive_bases(r["name"], name_map) & seeds
        if r["hits"]:
            selected.append((r, "direct compliance signals"))
        elif inherited:
            selected.append((r, "inherits compliance logic from " + ", ".join(sorted(inherited))))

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

    # Unique source files to include, in stable order.
    selected_files = []
    for r, _reason in selected:
        if r["file"] not in selected_files:
            selected_files.append(r["file"])

    parts = []
    parts.append("# RwasKILL slice — blacklist & compliance\n")
    parts.append(
        f"Scanned {len(sol_files)} in-scope `.sol` file(s); "
        f"{len(selected)} contract(s) across {len(selected_files)} file(s) are "
        f"in scope for this node (direct signals or inherited compliance logic).\n"
    )

    # Selection rationale — so the inheritance edges are explicit.
    parts.append("## Selected contracts\n")
    for r, reason in selected:
        rel = r["file"].relative_to(root)
        bases = ", ".join(r["bases"]) if r["bases"] else "—"
        parts.append(f"- **{r['name']}** (`{rel}`, is: {bases}) — {reason}")
    parts.append("")

    # Signal index — the agent's anchor, grouped per contract that has hits.
    parts.append("## Signal index\n")
    for r, _reason in selected:
        if not r["hits"]:
            continue
        rel = r["file"].relative_to(root)
        parts.append(f"\n### {r['name']}  (`{rel}`)")
        for line_no, desc, text in r["hits"]:
            parts.append(f"- L{line_no}: **{desc}** — `{text}`")
    parts.append("")

    # Deterministic map, if intake produced one.
    if fsummary_txt.strip():
        parts.append("## Deterministic map (slither function-summary)\n")
        parts.append("```\n" + fsummary_txt.strip() + "\n```\n")

    # Full source of every selected file (each once).
    parts.append("## Source (selected files)\n")
    for f in selected_files:
        rel = f.relative_to(root)
        body = f.read_text(encoding="utf-8", errors="replace")
        parts.append(f"### {rel}\n```solidity\n{body}\n```\n")

    out.write_text("\n".join(parts), encoding="utf-8")
    print(
        f"[slice] {len(selected)} contract(s) / {len(selected_files)} file(s) "
        f"selected -> {out}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
