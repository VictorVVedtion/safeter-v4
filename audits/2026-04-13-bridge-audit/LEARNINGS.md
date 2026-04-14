# Session Learnings — 2026-04-13 Bridge & DeFi Audit

This document captures the key methodological and pattern learnings from a full-day security audit session covering 75+ protocols and 3000+ contracts. The goal is to codify what actually works for finding exploitable vulnerabilities vs what wastes time.

---

## The Jagged Frontier (AISLE-inspired)

AI security scanners find **many** suspicious patterns. Very few are actually exploitable. The gap between "code looks vulnerable" and "actually exploitable" is the #1 source of false positives.

### The Severity Decay Chain

Every vulnerability goes through this filter:

```
Code-level finding         (AI-detected pattern)
    ↓  -50% (half are intended design)
Real code vulnerability
    ↓  -50% (half not deployed on mainnet)
Deployed vulnerable contract
    ↓  -50% (half are protected by timelock/multisig/kyc)
Live exploitable vulnerability
    ↓  -80% (most have near-zero TVL at risk)
Economically significant exploit
```

**Out of 100 initial AI findings, ~1 becomes a submittable bug bounty.**

### Examples from this session

| Finding | Initial severity | After verification |
|---------|------------------|-------------------|
| Ojo expressExecute | "Critical - $6M" | Low — abandoned infra, zero TVL |
| Symbiosis MetaRouter | "Critical - drain" | Medium — dust balance only |
| Lombard setPeer | "Critical - unlimited mint" | Low — 24h Timelock protection |
| Superstate depeg arb | "Medium-High" | Informational — AllowList gates it |
| Teller V2 Factory | "Critical - anyone can deploy" | Non-issue — permissionless by design |
| Hyperbridge superApprove | "Critical" | Low — not deployed on mainnet |

---

## Verification Methodology That Works

### Step 1: Code pattern detection (cheap, broad)

Use `bridge_patterns.py` or similar regex-based scanners. Fast. Finds candidates.

### Step 2: Read the actual function (free, required)

AI can misunderstand context. Always read the function + callers before claiming severity.

### Step 3: On-chain verification (cheap, essential)

```bash
cast call <addr> "owner()(address)" --rpc-url $RPC    # EOA or contract?
cast codesize <owner>                                  # contract = multisig?
cast call <owner> "getMinDelay()(uint256)"            # timelock?
cast balance <addr>                                   # any funds at risk?
cast nonce <addr>                                     # active or dormant?
```

**This catches ~80% of false positives.**

### Step 4: Foundry fork test (required for Critical claims)

```solidity
vm.createSelectFork(rpc);
vm.prank(attacker);
(bool ok,) = target.call(attackPayload);
assertEq(ok, true);  // prove it works on actual state
```

Without this, "Critical" claims are just speculation.

---

## Verified Vulnerability Patterns (Use These)

### 1. Axelar expressExecute Bypass — CONFIRMED $3M exploit

**Pattern**: Contracts inheriting `AxelarExpressExecutable` (v5.x SDK) whose `_execute` doesn't validate `sourceChain`/`sourceAddress`.

**Detection**:
```solidity
// Vulnerable signature:
function _execute(
    string calldata,    // unnamed param = ignored
    string calldata,    // unnamed param = ignored
    bytes calldata payload
) internal override {
    // No require(sourceChain == expected)
    // No require(sourceAddress == whitelist)
    postPriceData(...);  // or mint, or transfer
}
```

**Prior exploits**: CrossCurve (Feb 2026, $3M)
**Our confirmed finding**: Ojo Network (dormant)

### 2. Test Helper in Production Code

**Pattern**: Functions with names like `superApprove`, `testMint`, `debugSetOwner` committed to `src/` instead of `test/`.

**Our finding**: Hyperbridge `HyperFungibleTokenImpl.superApprove()` — `_approve(owner, spender, MAX)` with zero access control.

### 3. Oracle with balanceOf() (Venus Pattern)

**Pattern**: `getCashPrior()` returns `token.balanceOf(address(this))` instead of internal accounting.

**Prior exploit**: Venus BNB Chain (March 2026, $2.15M)
**Still vulnerable**: Moonwell, Ironbank (original CErc20), BENQI — though first-deposit protection reduces impact.

### 4. Pre-funding Frontrun

**Pattern**: Contract design requires "transfer tokens first, then call function". `recipient` is caller-controlled.

**Our finding**: Snowbridge L1Adaptor `depositToken()`.

### 5. Missing setPeer Timelock (LayerZero OFT)

**Pattern**: OFT adapter inherits `OAppCore` without overriding `setPeer`. `onlyOwner` is immediate.

**Context matters**: Only real if:
- Owner is EOA (not multisig)
- No timelock on owner
- No rate limiter on `_credit`

**Our findings**: wXRP (all 3 missing), Lombard (24h timelock protects), Bedrock (check pending).

---

## What Doesn't Work (Time Wasters)

### 1. Scanning top 10 DeFi protocols

Lido, Aave, EigenLayer, Chainlink CCIP — these are audited dozens of times. Finding a zero-day here requires capabilities we don't have.

### 2. Theoretical "could be exploited if..." patterns

If exploit requires: private key leak + oracle manipulation + liquidation bot failure — it's not a practical finding.

### 3. Agent claims of severity

Agents overclaim. Every "Critical" needs independent code reading + on-chain verification + Foundry test.

### 4. Permissionless factories

Anyone can create a pool/market with bad config. This is Uniswap's model. Not a vulnerability unless the factory promises safety it doesn't deliver.

### 5. Owner-has-power findings

"Owner can mint unlimited tokens" — yes, that's what the MINTER_ROLE does. Not a vulnerability unless the owner assignment is weak.

---

## Where Bugs Actually Live

Based on this session and public exploit post-mortems:

| Location | Probability | Why |
|----------|------------|-----|
| Recently deployed contracts | **High** | Not battle-tested |
| Fork modifications | **High** | Custom code less audited than original |
| Cross-protocol integrations | **High** | Composability assumptions break |
| Upgrade migrations | **Medium** | Storage slot collisions, missing init |
| Oracle/adapter glue code | **Medium** | "Just a wrapper" mentality |
| Small protocols (<$50M TVL) | **Medium** | Less audit budget |
| Major protocols (>$1B TVL) | **Low** | Multiple audits, bug bounties |
| Long-lived contracts | **Low** | Survivorship bias |

---

## Submission Priority Framework

When deciding whether to submit a finding:

```
Can any EOA exploit this RIGHT NOW with no special access?
├─ YES → Submit immediately (Critical)
└─ NO
   └─ Does exploitation require leaked private key?
      ├─ Owner is EOA, no timelock → Submit (High)
      ├─ Owner is multisig, no timelock → Submit (Medium)
      ├─ Owner is timelock >24h → Consider (Low)
      └─ Owner is DAO vote → Skip (Design)
   └─ Does exploitation require favorable external conditions?
      ├─ Common (e.g., any token depegs) → Submit (Medium)
      ├─ Rare (e.g., specific oracle fails) → Consider (Low)
      └─ Never happened → Skip
```

---

## Tooling Improvements Needed

Based on friction points hit during this session:

1. **Contract fetcher should support Etherscan V2 API** — V1 is deprecated, many of our cast calls failed silently
2. **False positive filter for standard ERC20** — Bridge scanner kept flagging approve/transfer/permit
3. **Role resolution** — Many protocols use custom role systems that hasRole doesn't work on
4. **Owner type detection** — Need automated EOA/Multisig/Timelock classifier with delay extraction
5. **TVL lookup** — Should integrate DeFiLlama API to filter out dormant contracts
6. **Proxy implementation tracking** — Some vulnerabilities are in the impl contract, not the proxy

---

## Submittable Findings from This Session

After all the verification, these are the findings worth the effort:

| Finding | Target | Platform | Expected |
|---------|--------|----------|----------|
| Symbiosis MetaRouter `externalCall` no access control | `0xf621Fb08...` | [Immunefi](https://immunefi.com/bug-bounty/symbiosis/) | $500-5,000 (Medium) |
| Hyperbridge `superApprove` test code in prod | polytope-labs/hyperbridge | Direct disclosure | Acknowledgment |
| Ojo Network `expressExecute` oracle manipulation | `0x5BB3E85f...` | Direct disclosure | Acknowledgment |
| Convex `setBoost` validation error | `0x7b29...` | Immunefi (if active) | Medium |

The realistic expected total from this session's findings: **$500-$10,000** across all submissions.

---

## Meta-Learning: The Real Moat

AISLE's thesis confirmed by this session: **the moat is the system, not the model**.

The value comes from:
1. **Pattern catalog** (what we know to look for)
2. **Verification pipeline** (how we filter false positives)
3. **Submission workflow** (how we close the loop to paid bounties)
4. **Maintainer relationships** (how we build trust that leads to more scope)

Model intelligence per token is **not** the bottleneck. A good pipeline with a cheap model outperforms a bad pipeline with an expensive model.
