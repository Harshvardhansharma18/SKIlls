# RwasKILL

A security-audit skill for Real World Asset (RWA) protocols. It runs as a [Claude Code](https://claude.com/claude-code) skill and reviews Solidity contracts for the kinds of bugs that are specific to RWA systems rather than the generic checklist you get from a linter.

The detection patterns come from a knowledge base built out of 1,947 real audit findings across RWA, RWA lending, NFT lending, liquid staking, CDP, yield, cross-chain, and bridge protocols — the recurring mistakes that compliance logic, off-chain valuation, and NFT collateral tend to introduce.

## Why a dedicated RWA auditor

RWA protocols fail in ways general-purpose tools miss. Compliance blacklists can trap users instead of just gating them. Loan valuations often come from an off-chain signer with no on-chain sanity check. NFT collateral drags in every failure mode of the contract it points at. veToken accounting quietly inflates supply across epoch boundaries. RwasKILL is built around those patterns specifically.

## How it works

Rather than one pass over the code, RwasKILL splits the review across eight focused agents that run in parallel, each carrying the slice of the knowledge base relevant to its area:

| Agent | Focus |
|-------|-------|
| 1 | Blacklist & compliance logic |
| 2 | Oracle & valuation risk |
| 3 | State accounting & withdrawal flows |
| 4 | Voting escrow & token inflation |
| 5 | Non-standard token accounting & DoS |
| 6 | Precision & rounding |
| 7 | Access control & admin risk |
| 8 | Cross-contract interaction & reentrancy |

Their findings are then deduplicated, run through reachability and false-positive gates, and merged into a single report. Anything that can't be backed by a concrete exploit path is demoted to a lead for manual review rather than reported as a confirmed bug.

## What it looks for

- Inescapable blacklists and delegated-approval theft
- Off-chain signer valuation with no on-chain LTV enforcement
- Time-based-only liquidation with no health-factor path
- Unbounded-array DoS in claim and reward functions
- Two-step withdrawals with missing fallback state assignment
- Self-cancelling accounting (add-then-subtract no-ops)
- Cumulative-vs-delta reward confusion that inflates payouts
- Claim / merge / reclaim drains on veToken revenue handlers
- Unlimited governance-token minting via `poke` / `merge` / `reset`
- Missing BPS division leading to large-scale token inflation
- Epoch `<=` boundary off-by-one errors in distribution loops
- Cross-contract liquidation blocking from pause/blacklist coupling
- Flash-loan voting-power manipulation
- Admin emergency functions acting on active collateral

## Installation

Copy this folder into your Claude Code skills directory:

```bash
cp -r RwasKILL ~/.claude/skills/RwasKILL
```

The skill is available the next time you start Claude Code.

## Usage

Scan every contract under the current directory:

```
/RwasKILL
```

Scan specific files — pass the collateral token and the lending contract together so cross-contract bugs are visible:

```
/RwasKILL contracts/RWA.sol contracts/PawnShop.sol
```

Write the findings to `rwaskill-report.md` as well as printing them:

```
/RwasKILL --report
```

By default the scan skips `interfaces/`, `lib/`, `mocks/`, `test/`, and `*.t.sol` / `*Test*.sol` / `*Mock*.sol` files.

## Tips

- Point it at the collateral token and the lending/pawn contract at the same time — the most serious bugs usually live in the interaction between them.
- For veToken systems, include the full set: `Voter.sol`, `VotingEscrow.sol`, `RevenueHandler.sol`, and the reward/flux token.
- Use `--report` when you want a file to attach to an audit or hand back to the dev team.

## A note on scope

RwasKILL is an assistant for security review, not a substitute for one. It's good at surfacing known RWA failure patterns quickly and explaining the exploit path, but it can miss novel or deeply protocol-specific issues. Treat its output as a strong starting point and confirm anything material yourself.

## License

MIT — see [LICENSE](LICENSE).
# SKIlls
