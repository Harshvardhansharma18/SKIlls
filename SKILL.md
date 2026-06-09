---
name: RwasKILL
description: Security auditor for Real World Asset (RWA) protocols, focused on blacklist and compliance logic. Triggers on "RwasKILL", "audit rwa", "check rwa contract", "rwa security review". Instead of asserting vulnerabilities from reading code, it maps the contract with Slither, then writes a Foundry proof-of-concept test for each suspected bug and runs it — a finding is only reported if its PoC compiles and breaks the invariant. Detection patterns are drawn from 1,947 real audit findings.
---

# RwasKILL — RWA Compliance Auditor (verify-by-PoC)

RwasKILL audits RWA smart contracts for **blacklist and compliance** flaws — the
class of bug most specific to RWA systems and most poorly served by generic
tools. It does not report a vulnerability because the model "sees" one. It writes
a Foundry test that tries to exploit the suspected bug and **runs it**. Only
findings whose PoC compiles and breaks an invariant are reported. Everything else
is dropped. That is what removes false positives.

> Scope note: this is the blacklist/compliance node. Other RWA failure modes
> (oracle/valuation, veToken accounting, withdrawal flows…) are documented in
> `references/knowledge-base.md` but are **not** audited here yet. Say so if the
> user asks about them — don't pretend to cover them.

`$SKILL_DIR` = the directory containing this SKILL.md file.

## Pipeline

```
intake   → forge build + Slither (deterministic facts, not guesses)
slice    → keep only contracts with compliance signals; drop the rest
triage   → match slice against SK-01 bug classes (BL-01..BL-04)
generate → write a Foundry PoC for each CODE-class candidate
verify   → forge test; PASS = CONFIRMED, FAIL/no-compile = retry then DROP
route    → TRUST-class findings get an assumption note, not a PoC verdict
report   → only PoC-backed findings + documented trust assumptions
```

## Mode Selection

- **Default** (no arguments): audit the project rooted at the current directory.
- **`$path`**: a project dir or specific contract file(s) to audit.
- **`--report`**: also write the final report to `rwaskill-report.md` in cwd.

## Banner

Print this exactly before doing anything else:

```
██████╗ ██╗    ██╗ █████╗ ███████╗    ██╗  ██╗██╗██╗     ██╗
██╔══██╗██║    ██║██╔══██╗██╔════╝    ██║ ██╔╝██║██║     ██║
██████╔╝██║ █╗ ██║███████║███████╗    █████╔╝ ██║██║     ██║
██╔══██╗██║███╗██║██╔══██║╚════██║    ██╔═██╗ ██║██║     ██║
██║  ██║╚███╔███╔╝██║  ██║███████║    ██║  ██╗██║███████╗███████╗
╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝╚═╝╚══════╝╚══════╝

  RWA Compliance Auditor  |  verify-by-PoC  |  node: blacklist & compliance
```

---

## Step 1 — Intake (deterministic facts)

Run the intake script against the target. Default OUT dir is `.rwaskill/` in cwd.

```bash
bash "$SKILL_DIR/scripts/intake.sh" {TARGET_DIR} .rwaskill
```

Read `.rwaskill/intake-summary.txt`. Note whether `forge build` succeeded — if it
failed, the audit can still proceed on the slice, but PoCs may need a scratch
harness (see Step 4). Do not stop on a partial intake.

## Step 2 — Slice (scope reduction)

```bash
python3 "$SKILL_DIR/scripts/slice.py" {TARGET_DIR} --out .rwaskill/slice-blacklist.md --intake .rwaskill
```

- Exit 2 = no compliance signals found. Tell the user there is nothing for the
  blacklist node to audit, and stop. Do not invent findings.
- Otherwise Read `.rwaskill/slice-blacklist.md`. This is your working set: the
  signal index, the Slither function-summary map, and the selected contract
  source. **Reason only over this slice** — do not pull in unrelated contracts.

## Step 3 — Triage (match bug classes)

Read `$SKILL_DIR/references/knowledge-base.md` (section SK-01) and
`$SKILL_DIR/references/poc-patterns-blacklist.md`.

For each contract in the slice, check the BL-01..BL-04 preconditions against the
real code. Produce a short candidate list — for each: bug class, the exact
file:line that triggers it, CODE vs TRUST, and the invariant a PoC must break.
Do not report anything yet. A candidate is a hypothesis, not a finding.

## Step 4 — Generate & Verify (the loop)

For every **CODE-class** candidate, write and run a PoC. This is the core of the
skill — be rigorous, not optimistic.

**Harness location:**
- If the target is a Foundry project that builds, write the test into its
  `test/` dir as `RwasKILL_<Bug>.t.sol` and run `forge test --match-path`.
- If it is not a Foundry project, or it does not build, create a scratch project:
  ```bash
  D=$(mktemp -d /tmp/rwaskill-poc-XXXXXX); cd "$D"; forge init --no-git --no-commit . >/dev/null
  ```
  Copy in (or flatten) the contract(s) under `src/`, fix the pragma/imports
  minimally, and write the PoC under `test/`.

**Write the PoC** following `poc-patterns-blacklist.md`: name it `test_<Bug>`, use
the inline `Vm` cheatcode interface (or forge-std if the target already uses it),
and make the test **pass only when the exploit succeeds**.

**Run it:**
```bash
forge test --match-test {test_name} -vv
```

**Verdict:**
- Compiles AND test passes → **CONFIRMED**. Keep the PoC; cite the result.
- Compiles AND test fails → the bug is absent. **DROP** it (note why).
- Does not compile → fix harness/import/setup issues and retry.

**Retry budget: 3 attempts per candidate.** Retries are for *harness* problems
(imports, mocks, setUp, cheatcode signatures) — not for bending the test until it
passes. If after 3 attempts it still won't compile, DROP it as "unverifiable in
budget" and say so honestly. Never report a CODE-class finding without a passing
PoC.

For every **TRUST-class** candidate (e.g. BL-04 emergency withdraw): do not force
a CONFIRMED/DROP verdict. Optionally write a mechanism PoC, but report it as a
centralization/trust assumption with the assumption stated explicitly.

## Step 5 — Report

Only include CONFIRMED (PoC-backed) findings and documented TRUST assumptions.

```
════════════════════════════════════════════════════════════
  RWASKILL REPORT — blacklist & compliance
  Protocol: {name}
  Contracts in slice: {N}
  Confirmed (PoC-backed): {N}   Trust assumptions: {N}   Dropped: {N}
════════════════════════════════════════════════════════════

## [BL-0X] {Title}   — CONFIRMED
**Severity:** HIGH|MEDIUM|LOW   **Class:** CODE   **Skill:** SK-01

**Root cause**
{1 sentence — the exact code mistake} — `{file}:{line}`

**Invariant broken**
{the property the PoC violates}

**Proof of concept**
`{path to the .t.sol}` — `forge test --match-test {name}` → PASS
```solidity
{the test body, or the key lines}
```

**Exploit**
1. {step} … N. Impact: {stolen/locked/…}

**Mitigation**
{concrete fix, ideally a diff}

---

## Trust assumptions (not invariant bugs)
## [BL-04] {Title} — TRUST
{mechanism + the assumption users must accept + recommended control}

## Dropped candidates (verification failed)
{bug class — why the PoC did not confirm: invariant held / unverifiable in budget}
════════════════════════════════════════════════════════════
```

If `--report` is set, also write this to `rwaskill-report.md` in cwd.

---

## Principles (keep these honest)

1. **No PoC, no CODE finding.** If you cannot make a test compile and break the
   invariant, you do not have a confirmed bug. Report it as dropped.
2. **A passing PoC proves the harness, not the deployment.** If you mocked away
   the contract under test, or assumed an unrealistic setup, say so — the proof
   is only as good as the harness.
3. **Trust ≠ bug.** An admin doing what the code lets the admin do is a
   centralization assumption, not an invariant break. Route it accordingly.
4. **Stay in the slice.** Cross-contract reasoning is fine when both contracts
   are in the slice; pulling in unrelated state is how hallucinations start.
5. **Scope honesty.** This node covers blacklist & compliance only. Don't imply
   broader coverage than was run.
