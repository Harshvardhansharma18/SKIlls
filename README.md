# RwasKILL

A security-audit skill for Real World Asset (RWA) protocols. It runs as a
[Claude Code](https://claude.com/claude-code) skill and finds blacklist &
compliance flaws using **deterministic detection** with an **optional**
proof-of-concept confirmation layer.

The design follows one rule: **detection is deterministic and authoritative; a
PoC only adjusts confidence — it never drops a finding.** Structural compliance
flaws (BL-01..BL-05) are flagged by [Slither](https://github.com/crytic/slither)-backed
detectors that analyze the IR and control-flow graph — instantly, for free, with
no LLM in the detection path. An optional [Foundry](https://book.getfoundry.sh/)
PoC layer then *confirms exploitability* on findings where it's in doubt, raising
or lowering confidence without ever discarding the finding.

> **Why not gate findings on a passing PoC?** An earlier version did, and silently
> dropped anything whose harness failed to compile. In an audit that's a
> false-negative factory — a missing PoC reads identically to "no bug found",
> which tells the auditor to look away from real bugs. Structural flaws are a
> property of the code's *shape*, so they're detected deterministically; the LLM
> is used only where its judgment helps (building confirmation harnesses,
> reasoning about reachability) and where its failures are visible, not silent.

## Current scope

RwasKILL focuses on a single failure mode: **blacklist & compliance logic** — the
class of bug most specific to RWA systems (inescapable blacklists, approval-
delegation theft, compliance-coupled liquidation blocking) and the one generic
tools handle worst. The detection patterns come from a knowledge base built out
of 1,947 real audit findings.

Other RWA failure modes (oracle/valuation, veToken accounting, withdrawal flows,
precision) are documented in [`references/knowledge-base.md`](references/knowledge-base.md)
and are the roadmap for additional nodes — they are **not** audited yet. The
skill says so rather than implying broader coverage.

## How it works

```
intake   → forge build + Slither facts
detect   → deterministic detectors (BL-01..BL-05) → findings, ALWAYS surfaced
context  → rank attention + follow callers/proxies/registries (never removes access)
confirm  → optional PoC per finding; fork-first; updates confidence only
report   → every finding, grouped by confidence; deterministic evidence always shown
```

Three design choices do the work:

- **Detect deterministically.** `detectors/blacklist_detectors.py` analyzes
  Slither's IR/CFG — e.g. BL-01 is found by checking that a `setApprovalForAll`
  blacklist guard is *not* control-dependent on the `approved` bool, so it fires
  on revoke too. No LLM, no compile loop, no API cost, and a structurally-present
  flaw is never missed because a harness failed.
- **Confirm, don't gate.** A PoC can move a finding to CONFIRMED, but a PoC that
  won't compile leaves it UNCONFIRMED with the error attached — the finding still
  appears. Confirmation prefers **fork tests** against live state, which sidestep
  the brittle `setUp()` reconstruction that breaks naive PoC generators.
- **Rank attention, don't blind.** The slicer focuses reading, but it's a starting
  point, not a boundary — the audit follows proxies, registries, and delegation
  paths that carry no compliance keywords.

Trust-class findings (an admin emergency-withdraw on active collateral) are
labeled as centralization assumptions rather than exploitable bugs; review-class
findings (cross-contract liquidation dependencies) are flagged for manual
follow-up. Both still surface.

## What this node detects

- **BL-01** Inescapable blacklist — `setApprovalForAll` blocks revoke as well as
  grant, trapping the victim's approval
- **BL-02** Approval-delegation bypass — `approve()` doesn't check a blacklisted
  `msg.sender`, so the blacklist is cosmetic
- **BL-03** Compliance-coupled liquidation blocking — a paused/blacklisting
  collateral contract makes `liquidate` revert permanently
- **BL-04** Emergency withdrawal on active collateral *(trust-class)*
- **BL-05** ERC20 freeze asymmetry — freeze gates `_approve` but not the
  `transferFrom` caller path (revoke trap + infinite-allowance bypass)

See [`references/poc-patterns-blacklist.md`](references/poc-patterns-blacklist.md)
for the exploit precondition, broken invariant, and PoC skeleton for each.

## Requirements

- [Foundry](https://book.getfoundry.sh/) (`forge`, `cast`)
- [Slither](https://github.com/crytic/slither) (`pip install slither-analyzer`)
- A Solidity compiler reachable by Foundry/Slither (e.g. via `solc-select`)
- Python 3.10+

## Installation

```bash
cp -r RwasKILL ~/.claude/skills/RwasKILL
```

The skill is available the next time you start Claude Code.

## Usage

```
/RwasKILL                       # audit the project in the current directory
/RwasKILL contracts/RWA.sol     # audit specific contract(s)
/RwasKILL --report              # also write rwaskill-report.md
/RwasKILL --confirm             # also attempt the optional PoC confirmation layer
```

The deterministic detector is a standalone script — no LLM, no API cost — and can
run on its own or in CI:

```bash
# authoritative detection (always surfaces every structural finding)
python3 detectors/blacklist_detectors.py ./my-protocol --json findings.json

# supporting context
bash scripts/intake.sh ./my-protocol .rwaskill
python3 scripts/slice.py ./my-protocol --out .rwaskill/slice.md --intake .rwaskill
```

## Worked examples

**[`examples/blacklist-trap/`](examples/blacklist-trap/)** — a self-contained,
dependency-free Foundry project that demonstrates the verify-and-discriminate
core:

```bash
cd examples/blacklist-trap && forge test -vv
```

- `VulnerableRWANFT` has the BL-01 trap → the exploit PoC **passes** (confirmed).
- `FixedRWANFT` is the patched version → the same exploit **does not reproduce**,
  so against it the finding would be dropped.

The PoCs use an inline cheatcode interface, so this runs with a bare `forge test`
and no `forge install`.

**[`examples/fdusd/`](examples/fdusd/)** — the **real, deployed** FDUSD stablecoin
implementation from BNB Smart Chain (verified source from Sourcify). RwasKILL
finds and proves a compliance-logic flaw (BL-05: freeze gates `_approve` but not
the `_transfer` caller) on live code:

```bash
cd examples/fdusd && forge test --match-contract RwasKILL_FreezeBypass -vv
```

See its [README](examples/fdusd/README.md) for provenance and an honest severity
discussion. This example also exercises inheritance-aware slicing.

## A note on scope and trust

RwasKILL is an assistant for security review, not a replacement for one. A
passing PoC proves the bug under the harness that was written — a bad mock or an
unrealistic setup can prove something that can't happen on the real deployment,
or miss something that can. The skill is built to be honest about this: it
reports what it could prove, documents trust assumptions separately, and lists
what it dropped and why. Confirm anything material yourself.

## License

MIT — see [LICENSE](LICENSE).
