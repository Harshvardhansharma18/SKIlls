# RwasKILL Knowledge Base
# Derived from 1947 real-world RWA audit findings (Solodit dataset)

---

## SK-01 — Blacklist & Compliance Logic

### Key Signals
`_isBlacklisted`, `beforeTokenTransfer`, `onlyWhitelisted`, `setApprovalForAll`, `approve(address,uint256)`, `_update override`, `blacklistContract`, `whenNotPaused on burn`, `isApprovedForAll`

### Vulnerability Patterns

**P-01a — Inescapable Blacklist / Revocation Blocked**
setApprovalForAll reverts for ALL calls when operator is blacklisted — including `approved=false` (revocation). The victim cannot remove the blacklisted operator. That operator can still call `approve()` to delegate to an unblacklisted address, enabling full NFT theft.

Vulnerable:
```solidity
function setApprovalForAll(address operator, bool approved) public virtual override {
    if (_isBlacklisted[operator]) revert Blacklisted(); // blocks revoke too
    super.setApprovalForAll(operator, approved);
}
```
Secure: only block when `approved == true`. Also block blacklisted `msg.sender` in `approve()`.

**P-01b — Cross-Contract Pause Blocking Liquidation**
Liquidation calls `burn()` or `transfer()` on external NFT contract. If that contract is paused or PawnShop is blacklisted by it, liquidation permanently reverts, trapping loans and user collateral.

**P-01c — Emergency Withdrawal on Active Collateral**
`emergencyWithdrawNFT(tokenId, to)` with no `require(!pawns[tokenId].active)` check lets admin steal escrowed collateral from active loans and corrupts all subsequent state.

### Exploit Heuristics
- **H-01:** IF setApprovalForAll blocks revoke (approved=false) for blacklisted ops AND approve() doesn't check msg.sender blacklist → HIGH, NFT theft
- **H-10:** IF emergencyWithdraw exists AND no active-position check → HIGH, admin rug

### Edge Cases
- **EC-01:** User granted approval BEFORE blacklisting. Revocation after-the-fact is blocked.
- **EC-02:** Collateral NFT paused exactly at loan deadline. Liquidation window opens but immediately fails.

### False Positives
- Blocking revoke is acceptable if protocol intentionally permanently freezes blacklisted operators (check docs)
- Emergency function on inactive positions only is not a bug

---

## SK-02 — Off-Chain Oracle & Valuation Risk

### Key Signals
`backendSigner`, `pawnSignature`, `offerAmount` from calldata, `_validateSignature`, `validUntil`, no `oracle.getPrice` call, `if (block.timestamp < deadline) revert` as sole liquidation guard, ECDSA.recover

### Vulnerability Patterns

**P-02a — Signature-Only Valuation, No On-Chain LTV**
`offerAmount` from backend signature accepted without on-chain collateral value check. Stale or malicious signature creates undercollateralized position at origination.

Secure: `require(offerAmount <= oracle.getPrice(tokenId) * MAX_LTV_BPS / 10_000)`
Also add staleness check: `require(block.timestamp - oracle.lastUpdated() < MAX_STALENESS)`

**P-02b — Time-Based-Only Liquidation**
`liquidate()` only checks `block.timestamp >= deadline`. No health factor path. Collateral value can fall below principal during the term with zero recourse.

**P-02c — Static Peg Assumption**
Price hardcoded (e.g., `uint256 price = 1e18`) for an off-chain asset. No NAV validation.

### Exploit Heuristics
- **H-02:** IF offerAmount not on-chain verified AND liquidate() has only timestamp check → HIGH, protocol insolvency

### Edge Cases
- **EC-09:** If collateral token is fee-on-transfer and the price oracle quotes the nominal amount, actual received < expected LTV.

### False Positives
- Off-chain signer may be a Chainlink adapter — verify it's not an EOA before flagging
- Some RWA protocols are intentionally trust-based with legal recourse (check whitepaper)

---

## SK-03 — Non-Standard Token Accounting & DoS

### Key Signals
`transferFrom` without balance-delta check, `amount` parameter used directly post-transfer, `Token-2022`, fee-on-transfer, rebasing, 6-decimal asset, array.push in public function, unbounded for-loop iterating external array

### Vulnerability Patterns

**P-03a — Nominal Input Accounting (Fee-on-Transfer)**
`balances[user] += amount` after `transferFrom(user, this, amount)`. With fee-on-transfer token, recorded > actual.
Secure: use `after - before` balance delta.

**P-03b — Unbounded Array DoS in Claim Path**
`predictions[roundId].push(...)` in public function with no cap. `claimReward()` iterates full array. Attacker spams N cheap entries → transaction exceeds block gas limit → funds permanently locked.

Attack: create 2000 entries at $5 USDC each = $10,000 to lock all funds. Gas per entry is low; gas to claim is O(n).

Secure: cap array length OR use merkle distribution OR track per-user amounts in mappings.

### Exploit Heuristics
- **H-03:** IF array.push() in public function with no cap AND claim() iterates full array → HIGH, permanent fund lock

### Edge Cases
- **EC-03:** All participants in prediction market choose same direction. No losers. claimReward() calculates 0 winners → totalWinningAmount=0 → division by zero or all funds locked.
- **EC-09:** Fee-on-transfer token used where standard token expected.

### False Positives
- Known non-fee standard tokens (WETH, DAI) don't need delta check
- Arrays with explicit length caps in push() function are safe

---

## SK-04 — State Accounting Integrity

### Key Signals
Two-step withdraw pattern, `withdrawalRequests[msg.sender]`, `currentWithheldETH +=` then `-=`, `lastRewardAmount`, `syncRewards`, `yieldEth`, fallback branch, second function reading from mapping set by first

### Vulnerability Patterns

**P-04a — Missing State Assignment in Fallback Branch**
Two-step withdrawal: `unstake()` → `withdraw()`. In the fallback path of `unstake()` (when contract ETH insufficient → triggers external validator unstake), the function burns user's shares but NEVER sets `withdrawalRequests[msg.sender]`. `withdraw()` reads from that mapping → user gets 0. Irreversible fund loss.

All code paths in step-1 must set step-2's required state.

**P-04b — Self-Cancelling Add-Then-Subtract**
```solidity
withdrawn = amount;
currentWithheldETH += withdrawn;   // adds back
currentWithheldETH -= amount;      // subtracts same → net zero change
```
Intent was to just subtract. Result: `currentWithheldETH` never decreases → over-reports available ETH → enables over-withdrawal as balance drifts.

**P-04c — Cumulative vs Delta Confusion in Reward Sync**
```solidity
nextRewards = yieldEth - lastRewardAmount;
lastRewardAmount = nextRewards;  // stores delta, not cumulative
```
Cycle 3: yieldEth=30, lastReward=10 (delta from cycle 2) → nextReward=20 (should be 10). Rewards inflate each cycle. First claimers steal from later users.
Fix: `lastRewardAmount = yieldEth` (store cumulative, not delta).

### Exploit Heuristics
- **H-06:** IF two-step withdrawal AND withdrawalRequests not set in all branches → HIGH, permanent fund loss
- **H-07:** IF nextReward = cumulative - lastDelta AND lastDelta := nextReward → HIGH, inflating rewards
- **H-08:** IF X += Y then X -= Z (same var, Y ≈ Z) in same scope → MEDIUM, accounting no-op

---

## SK-05 — Voting Escrow & Token Inflation

### Key Signals
`VotingEscrow`, `veALCX`, `merge()`, `poke()`, `reset()`, `claimableFlux`, `FLUX.mint`, `epochTimestamp <= currentEpoch`, `lastVoted`, `onlyNewEpoch`, `balanceOfTokenAt`, `totalSupplyAtT`, `getUnclaimedFlux`, `bptMultiplier`, `calculateBPT`

### Vulnerability Patterns

**P-05a — Claim-Merge-Reclaim Revenue Handler Drain**
Epoch loop uses `<=` instead of `<`. Combined with `merge()` that inflates surviving token's balance for current epoch:
1. Create lock A (1e18) and lock B (1 wei)
2. Claim all revenue for lock A
3. Merge A into B → B now has inflated historical balance for current epoch
4. Claim revenue for B → receives same epoch's revenue again (double-claim)
5. Repeat with N 1-wei locks → drains all RevenueHandler funds

Fix: change `epochTimestamp <= currentEpoch` to `epochTimestamp < currentEpoch`

**P-05b — Unlimited FLUX Minting via poke/merge/reset**
`poke()` accrues claimableFlux and calls `_vote()` without checking `lastVoted` epoch. Attacker calls `poke()` N times in same epoch → N times the FLUX. Same vulnerability exists in `merge()` (source token FLUX state not reset) and `reset()` (no epoch guard on FLUX accrual).

**P-05c — Flash Loan Voting Power Inflation**
Spot balance used for veToken power calculation instead of time-weighted average. Flash loan inflates balance for one block → disproportionate FLUX accrual or bribe theft.

**P-05d — Missing BPS Division (10000x Inflation)**
```solidity
uint256 public bptMultiplier = 40; // intended: 40/10000 = 0.4%
function calculateBPT(uint256 amount) public view returns (uint256) {
    return amount * bptMultiplier; // missing / 10_000 → 10000x the intended value
}
```
Used in NFT FLUX claims → NFT holders receive 10000x more FLUX than entitled.

**P-05e — totalVoting Not Decremented on Withdraw/Reset**
`totalVoting += weight` in vote path. `withdraw()` and `reset()` do not decrement `totalVoting`. Inflated denominator causes incorrect bribe ratios and permanently freezes unclaimed bribes.

**P-05f — Max Lock Bypass via Repeated updateUnlockTime**
`updateUnlockTime()` adds time to current lock without checking cumulative extension exceeds MAX_LOCK (365 days). Repeated calls push beyond the intended limit.

### Exploit Heuristics
- **H-04:** IF epochTimestamp <= currentEpoch AND merge() doesn't reset claim state → HIGH, revenue drain
- **H-05:** IF amount * constant (BPS intended) AND no / 10_000 → HIGH, 10000x inflation
- **H-09:** IF poke() accrues FLUX/rewards AND lastVoted not checked → HIGH, unlimited minting

### Edge Cases
- **EC-04:** 1-wei lock created specifically to serve as merge target post-claim → inflates per-epoch balance
- **EC-05:** First epoch initialization: rewards sent before first checkpoint → first epoch rewards permanently lost
- **EC-06:** Killed gauge continues to accrue emissions → trapped forever
- **EC-07:** updateUnlockTime called N times → exceeds MAX_LOCK
- **EC-08:** votingCheckpoints not updated on withdraw/reset → stale bribe calculation
- **EC-11:** Merging a token under cooldown into non-cooldown token bypasses cooldown restrictions

### False Positives
- poke() accessible only by governance with epoch guard is not a bug
- BPS multiplication without division is fine if the constant is already in the target unit

---

## SK-06 — Cross-Contract Interaction & Reentrancy

### Key Signals
`safeTransferFrom` (triggers onERC721Received), missing `nonReentrant`, external call before state update, `call{value:}`, `IExternalProtocol(addr).func()`, bridge hub balance tracking, `InterchainTokenFactory`, `deployRemoteInterchainToken`

### Vulnerability Patterns

**P-06a — ERC721 safeTransfer Reentrancy**
`safeTransferFrom` triggers `onERC721Received` callback. If state not updated before transfer, attacker contract re-enters through callback.

**P-06b — Bridge Balance Initialization Exploit**
Bridge hub tracks token balance per chain for flow limits but ignores original chain (minting chain). `InterchainTokenFactory.deployRemoteInterchainToken` initializes hub balance as side effect. Attacker calls factory → manipulates hub's view of source chain balance → bypasses flow limit or blocks bridge.

### Edge Cases
- **EC-10:** Factory deployment inadvertently sets bridge hub balance tracking state, exploitable by token deployer

### False Positives
- nonReentrant on function A does not prevent reentrancy through function B — check all entry points

---

## SK-07 — Precision & Rounding

### Key Signals
Division before multiplication, `/10000` or `/1e18` ordering, `basisPoints`, `BPS`, `RATIO_PRECISION`, decimal mismatch (6 vs 18), `getClaimableFlux`

### Vulnerability Patterns

**P-07a — Division Before Multiplication (Precision Loss)**
```solidity
// Wrong — truncates to 0 for small amounts:
bptOut = (amount / 10_000) * bptMultiplier;
// Correct — multiply first:
bptOut = (amount * bptMultiplier) / 10_000;
```

**P-07b — 6-Decimal Token in 18-Decimal Math**
USDC/USDT have 6 decimals. Without `* 10**(18-6)` normalization, calculations are off by 1e12.

---

## SK-08 — Access Control & Privilege Escalation

### Key Signals
`initialize()` missing `initializer` modifier, no `_disableInitializers()` in implementation, admin functions without timelock, `setBackendSigner`, `setOracle`, `emergencyWithdraw`, no TimelockController

### Vulnerability Patterns

**P-08a — Unprotected Initialization**
Upgradeable contracts without `_disableInitializers()` in implementation constructor or without `initializer` modifier on `initialize()` allow anyone to take ownership.

**P-08b — Admin Rug Path — No Timelock**
Critical parameters (signer, oracle, fee recipient) changeable immediately with no delay → instant rug or frontrunning of users.

### Edge Cases
- **EC-10:** Bridge factory deployment triggers unintended hub state changes without admin intent

---

## Exploit Heuristic Quick Reference

| ID   | Condition → Finding |
|------|---------------------|
| H-01 | setApprovalForAll blocks revoke + approve() no msg.sender check → HIGH NFT theft |
| H-02 | Signature-only LTV + time-only liquidation → HIGH bad debt / insolvency |
| H-03 | Unbounded array.push() + claim iterates array → HIGH DoS fund lock |
| H-04 | epochTimestamp <= current + merge no reset → HIGH revenue drain |
| H-05 | BPS multiply without /10000 → HIGH 10000x inflation |
| H-06 | Two-step withdrawal + fallback missing state set → HIGH fund loss |
| H-07 | cumulative - last_delta (last_delta ≠ cumulative) → HIGH reward inflation |
| H-08 | X += Y; X -= Y same scope → MEDIUM accounting no-op |
| H-09 | poke() accrues tokens without epoch guard → HIGH unlimited mint |
| H-10 | emergencyWithdraw without active-position check → HIGH admin theft |

---

## Edge Case Checklist

| ID    | Edge Case | Easy to Miss |
|-------|-----------|--------------|
| EC-01 | Approval granted before operator blacklisted → revocation blocked | Yes |
| EC-02 | NFT collateral paused at loan deadline → liquidation blocked forever | Yes |
| EC-03 | All prediction market participants choose same direction → fund lock | Yes |
| EC-04 | 1-wei lock as merge target post-claim → epoch balance inflation | Yes |
| EC-05 | First epoch initialization → rewards permanently lost | Yes |
| EC-06 | Killed gauge continues accruing → trapped emissions | Yes |
| EC-07 | Repeated updateUnlockTime calls bypass MAX_LOCK | Yes |
| EC-08 | votingCheckpoints stale after withdraw/reset | Yes |
| EC-09 | Fee-on-transfer token used as collateral or reward token | Sometimes |
| EC-10 | Factory deployment changes bridge hub balance tracking | Very |
| EC-11 | Merge bypasses cooldown on source token | Yes |
| EC-12 | Late-round prediction information advantage (mechanism design) | Sometimes |
