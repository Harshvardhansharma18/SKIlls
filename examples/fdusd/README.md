# Example: FDUSD freeze asymmetry (real deployed contract)

This is a **real, deployed** contract, not a teaching toy. It is the verified
implementation behind First Digital USD (FDUSD) on BNB Smart Chain, and it
demonstrates RwasKILL finding and **proving** a compliance-logic flaw (pattern
BL-05) on live code rather than asserting one.

## Provenance

| | |
|---|---|
| Token | FDUSD (First Digital USD), BNB Smart Chain |
| Proxy | `0xc5f0f7b66764F6ec8C8Dff7BA683102295E16409` |
| Implementation | `0xa6b2c3d2910246fb0adb02e5f6b39e29026e6d50` (resolved via the EIP-1967 slot) |
| Source | verified source, fetched from [Sourcify](https://sourcify.dev/) |

`src/` and `lib/` are the verified source exactly as published; `test/` is the
RwasKILL PoC. The implementation contract is `StablecoinV2`, which inherits the
freeze/approve/transfer logic from `Stablecoin`.

## The finding (BL-05) — PoC-confirmed

`Stablecoin._approve` is gated `notFrozen(spender)`, but `_transfer` checks only
`from` and `to`, **not the caller**. Two coupled effects, both reproduced by the
test against the real source:

1. **Revocation trap** — once a spender is frozen, the holder's
   `approve(spender, 0)` reverts. The holder cannot revoke a standing allowance
   to a sanctioned address.
2. **Freeze bypass** — a frozen spender holding an infinite (`type(uint256).max`)
   allowance can still drain the holder via `transferFrom`, because the
   max-allowance path skips `_spendAllowance`'s `_approve` call and `_transfer`
   never checks `msg.sender`.

## Honest severity

**MEDIUM, contextual** — and quite possibly a known/accepted design tradeoff:

- It requires a **pre-existing (infinite) approval** to the address that is later
  frozen. It does **not** let an arbitrary attacker drain an arbitrary holder.
- It makes the admin freeze control *less effective than intended* and removes
  the holder's ability to self-remediate.
- The PoC deploys `Stablecoin` (V1) directly rather than `StablecoinV2` behind a
  proxy. The freeze/approve/transfer code path under test is defined in
  `Stablecoin` and is **not** overridden in V2, so the behavior is identical —
  but this is a stated harness assumption, not a mainnet replay.

This is an observation on public, verified code. Nothing here attacks a live
system.

## Run it

```bash
# the PoC (passes == the flaw reproduces)
forge test --match-contract RwasKILL_FreezeBypass -vv

# the full RwasKILL pipeline, from the repo root
bash ../../scripts/intake.sh . .rwaskill
python3 ../../scripts/slice.py . --out .rwaskill/slice.md --intake .rwaskill
```

This example also exercises **inheritance-aware slicing**: the slicer selects
`StablecoinV2` even though its freeze logic lives in the parent `Stablecoin`.
