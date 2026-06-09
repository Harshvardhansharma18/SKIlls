---
name: RwasKILL
description: Security auditor for Real World Asset (RWA) protocols, focused on blacklist and compliance logic. Triggers on "RwasKILL", "audit rwa", "check rwa contract", "rwa security review". Detection is deterministic — Slither-backed detectors (BL-01..BL-05) flag structural compliance flaws and ALWAYS surface them. An optional proof-of-concept layer then tries to confirm exploitability and only raises or lowers a finding's confidence; it never discards a finding. Patterns drawn from 1,947 real audit findings.
---

# RwasKILL — RWA Compliance Auditor (detect-first, confirm-optional)

RwasKILL finds blacklist & compliance flaws in RWA contracts. Its design follows
one rule learned the hard way:

> **Detection is deterministic and authoritative. A proof-of-concept only adjusts
> confidence — it never drops a finding.**

Earlier versions gated findings on a passing Foundry PoC and silently dropped
anything whose harness failed to compile. In an audit that is a false-negative
factory: a missing PoC was indistinguishable from "no bug", which tells the
auditor to look away from real bugs. This version fixes that. Structural
compliance flaws are flagged by Slither-backed detectors that analyze the IR/CFG
— instantly, for free, with no LLM in the detection path. The optional PoC layer
is *confirmation*, not a filter.

`$SKILL_DIR` = the directory containing this SKILL.md file.

## Pipeline

```
intake   → forge build + Slither facts
detect   → deterministic detectors (BL-01..BL-05) → findings, ALWAYS surfaced
context  → rank attention + pull in callers/proxies/registries (never removes access)
confirm  → optional PoC per finding; fork-first; updates confidence only
report   → every finding, grouped by confidence; deterministic evidence always shown
```

## Mode Selection

- **Default** (no arguments): audit the project rooted at the current directory.
- **`$path`**: a project root or specific contract file(s).
- **`--report`**: also write the report to `rwaskill-report.md` in cwd.
- **`--confirm`**: attempt the optional PoC confirmation layer (off by default —
  it costs time and tokens; detection alone is complete for structural flaws).

## Banner

```
██████╗ ██╗    ██╗ █████╗ ███████╗    ██╗  ██╗██╗██╗     ██╗
██╔══██╗██║    ██║██╔══██╗██╔════╝    ██║ ██╔╝██║██║     ██║
██████╔╝██║ █╗ ██║███████║███████╗    █████╔╝ ██║██║     ██║
██╔══██╗██║███╗██║██╔══██║╚════██║    ██╔═██╗ ██║██║     ██║
██║  ██║╚███╔███╔╝██║  ██║███████║    ██║  ██╗██║███████╗███████╗
╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝╚═╝╚══════╝╚══════╝

  RWA Compliance Auditor  |  detect-first  |  PoC confirms, never drops
```

---

## Step 1 — Intake

```bash
bash "$SKILL_DIR/scripts/intake.sh" {TARGET_DIR} .rwaskill
```

Read `.rwaskill/intake-summary.txt`. A partial build does not stop the audit —
the detectors run on whatever Slither can analyze, and detection failures are
reported as gaps, never hidden.

## Step 2 — Detect (authoritative, deterministic)

```bash
python3 "$SKILL_DIR/detectors/blacklist_detectors.py" {TARGET_DIR} --json .rwaskill/findings.json
```

Read `.rwaskill/findings.json`. **Every entry is a finding and will appear in the
report.** Each has an `id` (BL-01..BL-05), `confidence`, `class` (CODE / TRUST /
REVIEW), `location`, and deterministic `evidence`. You do not get to drop these.

If Slither could not analyze the target at all (hard error), say so plainly and
report it as a coverage gap — "detection did not run" is itself a finding the
auditor must know, not a silent pass.

## Step 3 — Context (rank attention; never remove access)

Optionally run the slicer to focus reading:

```bash
python3 "$SKILL_DIR/scripts/slice.py" {TARGET_DIR} --out .rwaskill/slice.md --intake .rwaskill
```

Treat the slice as a **starting point, not a boundary.** Compliance bugs often
turn on contracts the slice doesn't surface — proxies, access-control registries,
routing/delegation contracts that carry no compliance keywords. You may and
should Read any file in the repo. Use the Slither call graph in
`.rwaskill/function-summary.txt` to follow callers and callees of each flagged
function. Never conclude "out of scope" because a file wasn't in the slice.

## Step 4 — Confirm (optional; only with `--confirm`; never gates)

For each finding, you may attempt a PoC to move it from DETECTED to CONFIRMED.
This is additive. Rules:

1. **Fork-first for deployed code.** If the target is (or maps to) a deployed
   address, write a fork test (`vm.createSelectFork`) against real on-chain
   state. This sidesteps the hardest, most failure-prone part — reconstructing
   complex `setUp()` for proxies, multisigs, and oracle dependencies — and proves
   exploitability against reality rather than a mock.

2. **Realistic preconditions only.** The exploit actor must be as privileged as a
   real attacker would be — no `vm.prank(admin)` standing in for an unprivileged
   user, no impossible initial state. A PoC that "succeeds" via privilege the
   attacker wouldn't have proves nothing; record it as NOT a confirmation.

3. **Outcome updates confidence — it never deletes the finding:**
   - PoC passes with realistic preconditions → **CONFIRMED** (confidence ↑).
   - PoC won't compile / state can't be built within a small retry budget →
     **UNCONFIRMED**: keep the finding, attach the failed harness and the exact
     compiler/setup error, leave confidence unchanged. A failed PoC is a TODO for
     the human, not a verdict on the bug.
   - PoC demonstrates the invariant holds → **REFUTED**: keep the finding at LOW
     confidence with the refuting test, so the human can check the reasoning.

4. **Conceptual dead-ends:** if the test architecture is fundamentally wrong
   (e.g. trying to reach an internal function no external caller can hit), stop
   retrying and mark UNCONFIRMED with that reason. Don't loop on syntax.

## Step 5 — Report

Every detected finding appears. Group by confidence; never omit one because a PoC
was missing or failed.

```
════════════════════════════════════════════════════════════
  RWASKILL REPORT — blacklist & compliance
  Protocol: {name}
  Detected: {N}   Confirmed: {N}   Unconfirmed: {N}   Trust/Review: {N}
  Detection coverage: {ok | partial — Slither could not analyze X}
════════════════════════════════════════════════════════════

## [BL-0X] {Title}   — {CONFIRMED | DETECTED | UNCONFIRMED | REFUTED}
**Severity:** … | **Confidence:** … | **Class:** CODE/TRUST/REVIEW
**Location:** `{file}:{line}`  ({Contract}.{function})

**Evidence (deterministic)**
{the detector's structural evidence — always present}

**Impact / exploit**
{what an attacker achieves, with realistic preconditions}

**PoC status**  (only if --confirm was run)
{CONFIRMED: path + `forge test` result | UNCONFIRMED: why, + failed harness +
compiler error | REFUTED: the test showing the invariant holds | not attempted}

**Mitigation**
{concrete fix, ideally a diff}

---
[repeat for every finding]
════════════════════════════════════════════════════════════
```

If `--report` is set, also write this to `rwaskill-report.md`.

---

## Principles (the corrected design)

1. **Detection never silently drops.** Static analysis is complete for structural
   flaws; every match surfaces. A missing or failed PoC is reported as such, not
   hidden.
2. **Static analysis detects; the PoC confirms.** The LLM is not in the detection
   path. It is used to build confirmation harnesses and to reason about
   reachability — where its judgment helps and its failures are visible.
3. **Slicing ranks attention; it never blinds.** You can read the whole repo.
   Follow proxies, registries, and delegation paths the slice doesn't list.
4. **An unrealistic PoC is not a confirmation.** Impossible preconditions or
   borrowed privilege prove nothing. Validate the attacker model.
5. **Cost honesty.** Detection is free and instant. PoC confirmation is opt-in
   (`--confirm`) and only worth it where exploitability is genuinely in doubt or a
   live-fork demonstration adds value — not for re-proving a textbook BL-01.
6. **Scope honesty.** This node covers blacklist & compliance only. Say so; don't
   imply broader coverage than was run.
