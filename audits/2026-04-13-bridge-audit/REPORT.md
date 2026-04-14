# Cross-Chain Bridge Security Audit Report

**Date**: 2026-04-13
**Scope**: 8 bridge protocols, 200+ contracts
**Method**: Static pattern analysis + Foundry mainnet fork verification

---

## Executive Summary

Conducted a systematic audit of cross-chain bridge smart contracts following the Polkadot Hyperbridge exploit (2026-04-12). Identified one Foundry-verified vulnerability (Ojo Network oracle manipulation via Axelar expressExecute bypass) and multiple code-level findings across bridge protocols.

**Key result**: All confirmed code vulnerabilities have near-zero current financial exposure due to dormant deployments or missing downstream consumers.

---

## Verified Findings

### Finding #1: Ojo Network — Oracle Price Manipulation via expressExecute

| Field | Value |
|-------|-------|
| Severity | **Code: Critical / Impact: Low** (dormant infrastructure) |
| Contract | `0x5BB3E85f91D08fe92a3D123EE35050b763D6E6A7` (Ethereum, Base, Optimism, Arbitrum) |
| Implementation | `0x6e22e02b40cb87dca22628ec1e26326bcc17f543` (verified on Etherscan, name: "Ojo") |
| Pattern | Axelar `expressExecute` bypass (same as CrossCurve $3M exploit, Feb 2026) |
| Axelar SDK | `@axelar-network/axelar-gmp-sdk-solidity ^5.6.4` |
| Foundry Fork Test | **PASS** — price manipulated from ~$3,474 to 42 in single tx |

**Vulnerability**:

`_execute` ignores `sourceChain` and `sourceAddress` parameters entirely (not even named in function signature). Anyone can call `expressExecute` with a random `commandId` and arbitrary payload to write fake price data.

```solidity
// Ojo.sol — parameters unnamed = completely ignored
function _execute(
    string calldata,    // sourceChain — ignored
    string calldata,    // sourceAddress — ignored  
    bytes calldata payload
) internal override {
    (...) = abi.decode(payload, (...));
    postPriceData(_priceData);        // Writes attacker-controlled prices
    contractAddress.call(...)          // Arbitrary call as Ojo contract
}
```

**On-chain verification** (all chains):

| Chain | PriceFeed Clones | With Data | Fresh Data | Ojo Core Nonce |
|-------|-----------------|-----------|------------|----------------|
| Ethereum | 8 | 4 (stale 18-22mo) | 0 | 1 (deploy only) |
| Base | 6 | 0 | 0 | 1 |
| Optimism | 5+ | 0 | 0 | 1 |

**Financial exposure**: ~$0 currently. All 19+ PriceFeed clones are dormant. Active Ojo-branded feeds (MellowPriceFeed) use independent architecture that does NOT read the vulnerable Ojo core contract. No active Morpho market oracle wrapper references these feeds (checked: all 4 oracle addresses have 0 bytes of code on-chain).

**Recommendation**: Disable `expressExecute` by overriding with `revert()`, or add `sourceChain`/`sourceAddress` validation in `_execute`. Even though currently dormant, the vulnerability will activate if feeds are reused.

---

### Finding #2: Hyperbridge — `superApprove` Zero Access Control

| Field | Value |
|-------|-------|
| Severity | **Code: Critical / Impact: None** (not deployed on mainnet) |
| File | `evm/src/utils/HyperFungibleTokenImpl.sol:115` |
| Pattern | Test helper function leaked into production code |

```solidity
// Comment says "Helper function for tests" but lives in src/ not test/
function superApprove(address owner, address spender) public {
    _approve(owner, spender, type(uint256).max);
}
```

Anyone can call `superApprove(victim, attacker)` to get unlimited allowance on any user's tokens. Same contract has proper `onlyRole(MINTER_ROLE)` on `mint()` — this function was simply missed.

**Mainnet status**: NOT deployed. Mainnet uses DAI as fee token. Only deployed on testnets. Risk activates if governance registers a `HyperFungibleTokenImpl` instance as a cross-chain asset.

---

### Finding #3: Snowbridge V2 — AssetHub Origin Check Removed

| Field | Value |
|-------|-------|
| Severity | **Medium** (defense-in-depth regression) |
| File | `contracts/src/v2/Handlers.sol:61-63` |

V1 explicitly verifies mint messages come from AssetHub (parachain 1000). V2 removed this check entirely — `mintForeignToken` has no `origin` parameter. Security now depends entirely on BridgeHub pallet-side filtering.

BEEFY light client verification remains intact (bypassing requires ~34% of Polkadot validators, cost: billions). This is defense-in-depth regression, not a directly exploitable vulnerability.

---

### Finding #4: Snowbridge — SnowbridgeL1Adaptor Pre-funding Frontrun

| Field | Value |
|-------|-------|
| Severity | **High** (design flaw) |
| File | `contracts/src/l2-integration/SnowbridgeL1Adaptor.sol:30` |

`depositToken` and `depositNativeEther` are public with no access control. Design requires pre-funding the contract with tokens before calling. An MEV bot can frontrun the second call, specifying attacker's address as `recipient`.

---

### Finding #5: Hyperbridge — CallDispatcher Unprotected Dispatch

| Field | Value |
|-------|-------|
| Severity | **Medium** (conditional) |
| Address | `0xC71251c8b3e7B02697A84363Eef6DcE8DfBdF333` (all mainnet chains) |

`dispatch()` is external with no access control. Currently holds ~$0.04 across all chains. Risk is conditional on future code changes that cause the dispatcher to accumulate assets.

---

## Protocols Confirmed Safe

| Protocol | Contracts Audited | Result |
|----------|------------------|--------|
| Wormhole Token Bridge | Bridge.sol, TokenImplementation.sol, Messages.sol | No zero-prerequisite vulnerabilities |
| Stargate V2 | Pool, OFT, Messaging contracts | All access controls verified |
| deBridge V1 | DeBridgeGate, SignatureVerifier, CallProxy | Multi-oracle signature protection intact |
| Across Protocol | SpokePool, MulticallHandler | Known design choice (permissioned variant exists) |

---

## Systemic Pattern: Axelar expressExecute

The CrossCurve exploit ($3M, Feb 2026) and the Ojo finding share the same root cause: Axelar SDK v5.x's `AxelarExpressExecutable` allows anyone to call `expressExecute` without gateway validation. Axelar removed this class in SDK v6.0.0.

**Any project using Axelar SDK v5.x with `AxelarExpressExecutable` should audit their `_execute` implementation for source validation.**

---

## Methodology

1. **Pattern detection**: `bridge_patterns.py` — 5 vulnerability patterns across 137 contracts
2. **Manual code review**: Line-by-line audit of critical functions
3. **On-chain verification**: `cast` calls to mainnet contracts for deployed state
4. **Foundry fork testing**: Mainnet fork PoC execution for Ojo expressExecute
5. **Downstream mapping**: Morpho API + on-chain oracle parameter tracing
