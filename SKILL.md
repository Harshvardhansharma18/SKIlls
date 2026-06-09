---
name: RwasKILL
description: Security auditor for Real World Asset (RWA) protocols. Triggers on "RwasKILL", "audit rwa", "check rwa contract", "rwa security review". Focuses on the failure modes that are specific to RWA systems — blacklist and compliance logic, off-chain oracle and signer trust, NFT-as-collateral liquidation, veToken accounting and inflation, and cross-contract liquidation blocking. The detection patterns are drawn from 1,947 real audit findings.
---

# RwasKILL — RWA Protocol Security Auditor

RwasKILL orchestrates a parallel security review of RWA smart contracts. It splits the work across eight focused agents, each carrying its own slice of a vulnerability knowledge base built from 1,947 real audit findings, then deduplicates and validates their results into a single report.

`$SKILL_DIR` = the directory containing this SKILL.md file.

## Mode Selection

**Exclude pattern:** skip `interfaces/`, `lib/`, `mocks/`, `test/`, `*.t.sol`, `*Test*.sol`, `*Mock*.sol`.

- **Default** (no arguments): scan every `.sol` file under the current directory, applying the exclude pattern.
- **`$filename ...`**: scan only the file(s) named.
- **`--report`**: also write the final findings to `rwaskill-report.md` in the current directory.

## Banner

Print this exactly before doing anything else:

```
██████╗ ██╗    ██╗ █████╗ ███████╗    ██╗  ██╗██╗██╗     ██╗
██╔══██╗██║    ██║██╔══██╗██╔════╝    ██║ ██╔╝██║██║     ██║
██████╔╝██║ █╗ ██║███████║███████╗    █████╔╝ ██║██║     ██║
██╔══██╗██║███╗██║██╔══██║╚════██║    ██╔═██╗ ██║██║     ██║
██║  ██║╚███╔███╔╝██║  ██║███████║    ██║  ██╗██║███████╗███████╗
╚═╝  ╚═╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚══════╝    ╚═╝  ╚═╝╚═╝╚══════╝╚══════╝

  RWA Protocol Security Auditor  |  1,947 findings  |  8 agents  |  12 edge cases
```

---

## Turn 1 — Discover

Print the banner, then in ONE parallel message:

a. Bash `find` for in-scope `.sol` files per the selected mode:
   ```bash
   find . -name "*.sol" \
     ! -path "*/interfaces/*" ! -path "*/lib/*" ! -path "*/mocks/*" ! -path "*/test/*" \
     ! -name "*.t.sol" ! -name "*Test*.sol" ! -name "*Mock*.sol" \
     2>/dev/null | sort
   ```

b. Read `$SKILL_DIR/references/knowledge-base.md` — the RWA vulnerability knowledge base

c. ToolSearch `select:Agent`

d. Read the local `$SKILL_DIR/VERSION` file

e. Bash `mktemp -d /tmp/rwaskill-XXXXXX` → store as `{bundle_dir}`

---

## Turn 2 — Prepare Bundles

In ONE parallel message, build all source bundles:

1. **source.md** — every in-scope `.sol` file, each prefixed with `### {path}` and wrapped in a fenced code block.

2. **agent bundles** = source.md content + the agent-specific knowledge sections from the knowledge base:

| Bundle | Agent Focus | Knowledge Sections to Append |
|--------|-------------|------------------------------|
| `agent-1-bundle.md` | Blacklist & Compliance Logic | SK-01, H-01, H-10, EC-01, EC-02, EC-03 |
| `agent-2-bundle.md` | Oracle & Valuation Risk | SK-02, H-02, EC-09 |
| `agent-3-bundle.md` | State Accounting & Withdrawal Flows | SK-04, H-06, H-07, H-08 |
| `agent-4-bundle.md` | Voting Escrow & Token Inflation | SK-05, H-04, H-05, H-09, EC-04, EC-05, EC-06, EC-07, EC-08, EC-11 |
| `agent-5-bundle.md` | Non-Standard Token Accounting & DoS | SK-03, H-03, EC-09 |
| `agent-6-bundle.md` | Precision & Rounding | SK-07, H-05 |
| `agent-7-bundle.md` | Access Control & Admin Risks | SK-08, H-10, EC-10 |
| `agent-8-bundle.md` | Cross-Contract Interaction & Reentrancy | SK-06, EC-02, EC-10, EC-12 |

Build bundles with:
```bash
cat {bundle_dir}/source.md [agent-section-files] > {bundle_dir}/agent-N-bundle.md
```

Print line counts for every bundle.

---

## Turn 3 — Spawn Agents (ALL in one message, ALL foreground)

Spawn all 8 agents in parallel. Each agent receives this prompt (substitute real values):

```
You are a specialized RWA smart contract security agent. Your focus: {AGENT_FOCUS}.

Your bundle file is {bundle_dir}/agent-N-bundle.md ({LINES} lines).
Read the full bundle before producing findings.

## Your Task

1. Scan the source for the vulnerability patterns in your knowledge section.
2. Apply the exploit heuristics — if the IF conditions match, flag with the stated severity.
3. Check your assigned edge cases against the code.
4. For each finding, produce an explicit attacker transaction chain.
5. Do NOT report theoretical bugs without a concrete exploit path.

## Output Format (per finding)

FINDING {N}
title: [concise title]
severity: HIGH|MEDIUM|LOW
confidence: HIGH|MEDIUM|LOW
skill: SK-XX
heuristic: H-XX (or NONE)
group_key: ContractName | functionName | bug-class
root_cause: [1 sentence — the exact mistake in code]
exploit_chain:
  1. [tx]
  2. [tx]
  N. [tx / impact]
affected_lines: [file:line or function name]
mitigation: [concrete fix]
edge_case: [EC-XX if triggered, else NONE]

LEAD {N}  ← use for lower-confidence issues needing more context
[same format but mark as LEAD]
```

---

## Turn 4 — Deduplicate, Validate & Report

Single pass — go straight to the final report. Do NOT print an intermediate dedup list.

### 1. Deduplicate

Group all FINDING and LEAD entries by `group_key`. Merge duplicates — keep the highest-confidence version, annotate `[agents: N]`.

Check for **composite exploit chains**: if finding A feeds into finding B (A's output is B's precondition), combine as "Chain: [A] → [B]" with combined severity = max(A, B), confidence = min(A, B).

### 2. Gate Evaluation

For each deduplicated finding, evaluate in this order — stop at the first gate that blocks:

**Gate 1 — Reachability:** Can an attacker realistically reach the vulnerable code? (Is it public/external, or is there an access control gate they can bypass?)

**Gate 2 — Exploit Chain Completeness:** Is there a complete step-by-step path from attacker action to concrete impact (stolen funds, locked funds, broken invariant)?

**Gate 3 — RWA Context:** Does the finding account for RWA-specific trust assumptions (off-chain compliance, admin centralization, legal recourse)? If the "bug" is documented design, demote to informational.

**Gate 4 — No False Positive:** Verify against known false positives:
- Blacklist blocking revoke: only a bug if both grant AND revoke are blocked identically
- Emergency functions: only a bug if they can act on ACTIVE positions
- BPS multiplication: only a bug if the divisor is provably missing (not just held in a different variable)
- Unbounded loop: only a bug if the array is externally writable with no cap

Verdict per finding: `CONFIRMED` | `DEMOTED_TO_LEAD` | `REJECTED`

### 3. Lead Promotion

Promote LEAD → FINDING (confidence 75) if:
- The complete exploit chain is traceable in source, OR
- `[agents: 2+]` independently flagged the same issue

### 4. Fix Verification (confidence ≥ HIGH only)

Trace the attack with the proposed fix applied. Verify the fix does not introduce:
- New DoS vectors
- New reentrancy paths
- Broken invariants

If no safe fix exists, say so explicitly.

### 5. Format Report

---

## Report Format

```
════════════════════════════════════════════════════════════
  RWASKILL SECURITY REPORT
  Protocol: {detected from contracts or user input}
  Files analyzed: {N}
  Findings: {HIGH: N} {MEDIUM: N} {LOW: N}
════════════════════════════════════════════════════════════

## [{F-01}] {Title}
**Severity:** HIGH | **Confidence:** HIGH | **Skill:** SK-XX | **Agents:** N

**Root Cause**
{1 sentence — exact code mistake}

**Exploit Scenario**
1. {step}
2. {step}
N. Impact: {stolen amount / locked funds / broken invariant}

**Affected Code**
`{file}:{function}` — {brief description of the vulnerable lines}

**Mitigation**
{concrete fix, preferably as a diff}

**Edge Case**
{EC-XX description if applicable, else omit}

---

[repeat for each confirmed finding, HIGH first, then MEDIUM, then LOW]

════════════════════════════════════════════════════════════
## LEADS (Unconfirmed — Needs Manual Review)
[list leads with reason for demotion]

## Edge Cases Checked
[list all EC-XX checked and verdict]

## False Positives Excluded
[list patterns seen but ruled out and why]
════════════════════════════════════════════════════════════
```

If the `--report` flag is set, also write this output to `rwaskill-report.md` in the current directory.

---

## RWA-Specific Audit Context (Always Active)

Keep these facts in mind for every finding:

1. **Compliance logic creates its own attack surface.** Blacklists and whitelists are more than access control — applied asymmetrically, they can trap users, block liquidations, or enable theft.

2. **Off-chain trust is a standing risk.** Any `backendSigner`, `oracle`, or `validUntil` value sourced off-chain needs on-chain bounds, or it becomes a single point of failure.

3. **NFT collateral pulls in external dependencies.** Liquidation that calls `burn()` or `transfer()` on an external NFT contract inherits all of that contract's failure modes — pause, blacklist, upgrade.

4. **veToken systems have compounding exploit paths.** `poke()`, `merge()`, and `reset()` all interact with epoch checkpointing and reward accrual, so each needs checking for cross-function re-entry into reward logic.

5. **Epoch boundaries are exploit boundaries.** `<=` vs `<` in an epoch loop is a HIGH-severity difference when it decides who can claim what.

6. **Emergency functions are backdoors.** Any function that moves user assets under admin authority without checking active-position state is a direct theft vector.
