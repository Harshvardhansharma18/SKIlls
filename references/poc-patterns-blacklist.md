# PoC Patterns — Blacklist & Compliance (SK-01)

This is the generation guide for the blacklist node. For each bug class it gives
the precondition to look for, the invariant the PoC must break, and a Foundry
test skeleton. Every PoC follows one rule:

> **A test named `test_<Bug>` PASSES when the vulnerability is demonstrated.**
> If the bug is absent, the exploit cannot be reproduced and the test fails —
> so a failing test means *drop the finding*, not "try harder".

PoCs use an inline cheatcode interface so they run with a bare `forge test` and
no `forge install`:

```solidity
interface Vm { function prank(address) external; function expectRevert() external; }
Vm constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
```

If the target already depends on forge-std, prefer `import "forge-std/Test.sol";`
and extend `Test` instead — use whichever makes the target contract compile.

---

## BL-01 — Inescapable blacklist (revocation blocked)  → CODE class

**Precondition:** `setApprovalForAll` (or `approve`) guards on
`isBlacklisted[operator]` without distinguishing grant from revoke, e.g.
`require(!isBlacklisted[operator])` with no `approved == true` check.

**Invariant broken:** *a token owner can always revoke an operator approval.*

**Exploit:** user approves operator → admin blacklists operator → user's
`setApprovalForAll(operator, false)` reverts → operator stays approved and can
still move the user's assets.

```solidity
function test_InescapableBlacklist() public {
    vm.prank(user);     nft.setApprovalForAll(operator, true);
    vm.prank(admin);    nft.setBlacklist(operator, true);

    vm.prank(user);
    vm.expectRevert();                          // revoke reverts == the bug
    nft.setApprovalForAll(operator, false);

    assert(nft.isApprovedForAll(user, operator)); // still approved
    vm.prank(operator);
    nft.transferFrom(user, operator, tokenId);    // assets moved post-"revoke"
}
```

**Drops if:** the guard is `if (approved) require(!isBlacklisted[...])` — then the
revoke succeeds, `expectRevert` fails, and the test fails. (See the worked
example: `examples/blacklist-trap`, vulnerable vs. fixed.)

---

## BL-02 — Approval delegation bypasses operator blacklist  → CODE class

**Precondition:** `setApprovalForAll` checks the operator blacklist, but
`approve(address,uint256)` does **not** check `msg.sender`.

**Invariant broken:** *a blacklisted account cannot gain transfer rights over a
victim's token.*

**Exploit:** operator is blacklisted but still holds a prior approval (or owns a
token) → operator calls `approve(freshAddr, tokenId)` → `freshAddr` (not
blacklisted) transfers the token out. The blacklist is cosmetic.

```solidity
function test_ApprovalBypassesBlacklist() public {
    vm.prank(admin);    nft.setBlacklist(operator, true);
    // operator was previously approved for the user's token
    vm.prank(operator); nft.approve(freshAddr, tokenId);   // not blocked
    vm.prank(freshAddr); nft.transferFrom(user, freshAddr, tokenId);
    assert(nft.ownerOf(tokenId) == freshAddr);             // theft via delegation
}
```

**Drops if:** `approve` also reverts for blacklisted `msg.sender`, or prior
approvals are cleared on blacklisting.

---

## BL-03 — Cross-contract pause/blacklist blocks liquidation  → CODE class

**Precondition:** a lending/pawn contract's `liquidate` path calls `burn()` /
`transferFrom()` on an *external* collateral contract that can be paused, or
that can blacklist the lending contract.

**Invariant broken:** *a defaulted loan can always be liquidated.*

**Exploit:** position defaults → collateral contract is paused (or has
blacklisted the pawn contract) → `liquidate` reverts permanently → lender funds
and borrower collateral are trapped.

```solidity
function test_LiquidationBlockedByCollateralPause() public {
    _openLoanAndDefault();
    vm.prank(collateralAdmin); collateral.pause();   // or .setBlacklist(address(pawn), true)

    vm.expectRevert();                               // liquidation cannot complete
    pawn.liquidate(loanId);
    // optional: assert lender cannot withdraw and borrower cannot repay either
}
```

**Note:** needs both contracts in the harness. If the collateral contract is out
of audit scope, model it with a minimal mock that exposes `pause()` — but say so
in the finding, because a mock weakens the proof.

---

## BL-04 — Emergency withdrawal on active collateral  → TRUST class

**Precondition:** `emergencyWithdraw*(tokenId, to)` (or similar) moves escrowed
assets under admin authority with **no** `require(!position.active)` check.

This is a **trust-class** finding, not a code invariant: the admin is *permitted*
to call it. A PoC only shows the mechanism (admin can pull an active loan's
collateral), which proves the *capability*, not a *bug* in the usual sense.

**Route:** report it as a centralization / trust assumption with the mechanism
PoC attached, not as a CONFIRMED invariant break. State plainly: "Admin can seize
collateral backing active loans; users rely on admin honesty / timelock /
multisig." Recommend an active-position guard or a timelock.

```solidity
function test_AdminCanSeizeActiveCollateral() public {
    _openLoan(); // loanId active, collateral escrowed in pawn
    vm.prank(admin);
    pawn.emergencyWithdrawNFT(tokenId, admin);
    assert(nft.ownerOf(tokenId) == admin);   // mechanism shown; severity = trust
}
```

---

## Routing summary

| Bug class | Gate | PoC required to report? |
|-----------|------|-------------------------|
| BL-01 inescapable blacklist | code invariant | yes — passing exploit |
| BL-02 approval bypass        | code invariant | yes — passing exploit |
| BL-03 liquidation blocked    | code invariant | yes — passing exploit |
| BL-04 emergency withdraw     | trust assumption | mechanism PoC + documented assumption |

If a CODE-class finding cannot be made to compile-and-break after the retry
budget, it is dropped. That is the design, not a failure.
