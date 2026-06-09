# RwasKILL

A security-audit skill for Real World Asset (RWA) protocols that **proves its
findings instead of asserting them**. It runs as a [Claude Code](https://claude.com/claude-code)
skill: rather than reading Solidity and reporting what looks wrong, it maps the
contract with [Slither](https://github.com/crytic/slither), writes a
[Foundry](https://book.getfoundry.sh/) proof-of-concept test for each suspected
bug, and runs it. A finding is reported only if its PoC compiles and breaks an
invariant. Everything else is dropped.

That design is deliberate. An LLM saying "this is reentrant" is an opinion; a
test that drains the contract is evidence you can run yourself. Moving the model
from *reviewer* to *PoC generator* is what removes the false positives that make
most LLM auditors unusable.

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
intake   → forge build + Slither            deterministic facts, not guesses
slice    → keep only compliance-bearing contracts; drop the rest
triage   → match the slice against bug classes BL-01..BL-04
generate → write a Foundry PoC for each code-class candidate
verify   → forge test  →  PASS = confirmed,  FAIL/no-compile = retry, then drop
route    → trust/centralization findings get an assumption note, not a PoC verdict
report   → only PoC-backed findings + documented trust assumptions
```

Two design choices do most of the work:

- **Verify, don't assert.** Each suspected code bug must produce a Foundry test
  named `test_<Bug>` that *passes only when the exploit succeeds*. No passing
  test, no reported finding. There's a fixed retry budget for fixing harness
  problems — not for bending a test until it's green.
- **Slice, don't dump.** Feeding a whole repo to the model contaminates its
  context with unrelated state and invites hallucination. `slice.py` selects only
  the contracts that carry compliance signals and bundles them with a Slither
  function map, so the agent reasons over real, relevant code.

Code-class bugs (a missing `approved == true` check, a delegation bypass) must be
proven by PoC. Trust-class findings (an admin emergency-withdraw on active
collateral) aren't invariant breaks — the admin is *allowed* to do that — so they
are routed to a documented trust assumption instead of a pass/fail verdict.

## What this node detects

- **BL-01** Inescapable blacklist — `setApprovalForAll` blocks revoke as well as
  grant, trapping the victim's approval
- **BL-02** Approval-delegation bypass — `approve()` doesn't check a blacklisted
  `msg.sender`, so the blacklist is cosmetic
- **BL-03** Compliance-coupled liquidation blocking — a paused/blacklisting
  collateral contract makes `liquidate` revert permanently
- **BL-04** Emergency withdrawal on active collateral *(trust-class)*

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
```

The scripts can also be run directly, outside the skill:

```bash
bash scripts/intake.sh ./my-protocol .rwaskill
python3 scripts/slice.py ./my-protocol --out .rwaskill/slice-blacklist.md --intake .rwaskill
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
