#!/usr/bin/env python3
"""
Verified Vulnerability Patterns — 2026-04-13 Audit Session
============================================================

Catalog of code patterns that have been VERIFIED as real vulnerabilities
through either historical exploits or Foundry fork testing during the
2026-04-13 audit session.

Each pattern includes:
- Detection regex/signature
- Confirmed exploit example
- Verification method
- False positive filters

These patterns are higher confidence than speculative detections.
"""

from dataclasses import dataclass
from typing import List, Callable
import re


@dataclass
class VerifiedPattern:
    name: str
    severity: str  # Critical, High, Medium, Low
    signature: str  # regex
    exploit_example: str
    verification_method: str
    false_positive_filters: List[str]


VERIFIED_PATTERNS = [
    VerifiedPattern(
        name="AXELAR_EXPRESS_BYPASS",
        severity="Critical",
        signature=r"is\s+AxelarExpressExecutable(?:WithToken)?",
        exploit_example="CrossCurve Feb 2026 — $3M stolen. Attacker called expressExecute with fake commandId, forged sourceChain/sourceAddress bypassing gateway validation.",
        verification_method="Foundry fork: call expressExecute with arbitrary commandId. If _execute mutates state (mint/transfer/price), CONFIRMED.",
        false_positive_filters=[
            "_execute validates sourceChain via require()",
            "_execute validates sourceAddress via whitelist",
            "gateway.validateContractCall is called",
        ],
    ),

    VerifiedPattern(
        name="TEST_HELPER_IN_PROD",
        severity="Critical",
        signature=r"function\s+(super|test|debug|mock|cheat)\w+\s*\([^)]*\)\s*(public|external)[^{]*\{",
        exploit_example="Hyperbridge superApprove — test helper that calls _approve(owner, spender, MAX) with no access control, shipped in production src/ dir.",
        verification_method="Read function body. If it calls _approve/_mint/_burn directly with no require, CONFIRMED.",
        false_positive_filters=[
            "Function has onlyRole/onlyOwner modifier",
            "Function is in test/ or mock/ directory",
            "Function reverts unconditionally",
        ],
    ),

    VerifiedPattern(
        name="BALANCEOF_PRICE_MANIPULATION",
        severity="High",
        signature=r"function\s+getCashPrior\s*\([^)]*\)\s*internal\s+view[^{]*\{[^}]*balanceOf\(address\(this\)\)",
        exploit_example="Venus BNB March 2026 — $2.15M stolen. getCashPrior returned balanceOf() which could be inflated by direct transfers, manipulating exchange rate.",
        verification_method="Foundry fork: direct transfer to cToken, then redeem. If redeem value > deposit value, CONFIRMED.",
        false_positive_filters=[
            "Uses internal accounting variable (e.g. internalCash)",
            "First-deposit protection via initial mint + burn",
            "Minimum deposit threshold prevents small-user manipulation",
        ],
    ),

    VerifiedPattern(
        name="PREFUND_FRONTRUN",
        severity="High",
        signature=r"//.*pre[-_]?fund|//.*transfer.*first.*then.*call",
        exploit_example="Snowbridge L1Adaptor depositToken — 'requires pre-funding of the contract'. Anyone can call with attacker-controlled recipient parameter.",
        verification_method="Check if function operates on contract's balance AND recipient is caller-specified.",
        false_positive_filters=[
            "Recipient is hardcoded or derived from msg.sender",
            "Function requires caller to have deposited",
            "Same-transaction atomicity (transfer + call in one tx)",
        ],
    ),

    VerifiedPattern(
        name="OFT_SETPEER_NO_TIMELOCK",
        severity="Conditional",  # Depends on owner type
        signature=r"contract\s+\w+\s+is\s+(?:\w+,\s*)*OFT(?:Adapter|Core)",
        exploit_example="wXRP (Hextrust) — bare OFT Adapter. If owner EOA leaks, setPeer redirects to malicious contract, allowing unlimited cross-chain mints.",
        verification_method="cast call <oft> owner(); cast codesize <owner>; if contract, cast call <owner> getMinDelay(). Severity depends on result.",
        false_positive_filters=[
            "setPeer() is overridden with timelock",
            "Owner is Gnosis Safe with high threshold",
            "Owner is TimelockController with >= 24h delay",
            "_credit has rate limiter",
            "_credit has supply cap check",
        ],
    ),

    VerifiedPattern(
        name="SPOT_ORACLE_IN_LENDING",
        severity="High",
        signature=r"getReserves\(\).*price|slot0\(\).*oracle|balanceOf.*pool.*price",
        exploit_example="Venus TWAP manipulation Mar 2026, Teller V2 Factory (permissionless config). Spot price from DEX pool manipulable via flash loan.",
        verification_method="Check if collateral valuation uses spot DEX reserves or slot0 without TWAP window.",
        false_positive_filters=[
            "Uses Chainlink feed with staleness check",
            "TWAP window >= 30 minutes enforced",
            "Minimum liquidity threshold for oracle",
            "Dual-oracle (primary + backup) cross-check",
        ],
    ),

    VerifiedPattern(
        name="INT_TO_UINT_UNCHECKED",
        severity="Medium",
        signature=r"uint256\s*\(\s*int256\s+\w+InInt\s*\)|uint256\(.*latestAnswer\(\)\)",
        exploit_example="Stader ETHx Chainlink POR — cast int256 to uint256 without checking for negative values. If feed returns -1, becomes 2^256 - 1.",
        verification_method="Grep for int→uint cast without > 0 guard. Trace to see if used in financial calculation.",
        false_positive_filters=[
            "require(value > 0) before cast",
            "Chainlink feed is known to never return negative",
            "Value is immediately divided (can't overflow)",
        ],
    ),

    VerifiedPattern(
        name="CHAINLINK_NO_STALENESS_CHECK",
        severity="Medium",
        signature=r"latestRoundData\(\)[^;]*;(?![\s\S]{0,500}updatedAt)",
        exploit_example="SparkLend uses deprecated latestAnswer(); Fluid Chainlink source reader ignores updatedAt. Stale price risk during feed outage.",
        verification_method="Read oracle code. Look for block.timestamp - updatedAt vs MAX_STALENESS check.",
        false_positive_filters=[
            "maxStalePeriod or MAX_STALENESS checked",
            "L2 sequencer uptime check covers staleness",
            "Multi-oracle redundancy",
        ],
    ),
]


def scan_for_verified_patterns(code: str, filename: str = "") -> List[dict]:
    """
    Scan a Solidity file for verified vulnerability patterns.

    Returns list of matches with: pattern name, severity, line context.
    """
    findings = []

    # Skip test/mock files early
    lower = filename.lower()
    if any(x in lower for x in ["/test/", "/mock/", "/example/", "/script/"]):
        return findings

    for pattern in VERIFIED_PATTERNS:
        matches = re.finditer(pattern.signature, code, re.DOTALL | re.MULTILINE)
        for m in matches:
            start = max(0, m.start() - 100)
            end = min(len(code), m.end() + 500)
            context = code[start:end]

            findings.append({
                "pattern": pattern.name,
                "severity": pattern.severity,
                "exploit_example": pattern.exploit_example,
                "verification_method": pattern.verification_method,
                "false_positive_filters": pattern.false_positive_filters,
                "context": context[:800],
                "location": m.start(),
                "filename": filename,
            })

    return findings


def recommended_workflow() -> str:
    """Returns the recommended audit workflow based on this session's learnings."""
    return """
Recommended Audit Workflow (2026-04-13 session learnings):

1. PATTERN DETECTION (cheap, broad)
   - Run bridge_patterns.py for fast candidate identification
   - Run verified_patterns.py for high-confidence patterns
   - Expect 80%+ to be false positives — that's normal

2. CODE VERIFICATION (required)
   - Read the full function body + callers
   - Check if "obvious vulnerabilities" have hidden protections
   - Verify the function is actually reachable from external callers

3. ON-CHAIN VERIFICATION (critical for severity claims)
   - cast call <contract> owner()   — who controls it
   - cast codesize <owner>            — EOA or contract
   - cast balance <contract>          — any funds at risk
   - cast nonce <contract>            — active or dormant
   - For contract owners, check multisig threshold or timelock delay

4. FOUNDRY FORK TEST (required for Critical claims)
   - vm.createSelectFork(rpc)
   - Try the exploit as a random attacker
   - Verify state changes (not just call success)
   - Estimate realistic financial impact

5. SUBMISSION OR ABANDONMENT
   - Check bounty platform scope
   - Submit only if code-level, deployed, exploitable, non-trivial TVL
   - Otherwise: document as learning, don't waste team's time

Key insight: ~1% of initial findings become submittable.
If you're submitting more, you're inflating severity.
If you're submitting none, your pipeline is broken.
"""


if __name__ == "__main__":
    import sys
    from pathlib import Path

    if len(sys.argv) < 2:
        print("Usage: python verified_patterns.py <file_or_dir>")
        print()
        print(recommended_workflow())
        sys.exit(1)

    target = Path(sys.argv[1])
    files = [target] if target.is_file() else list(target.rglob("*.sol"))

    total = 0
    for f in files:
        code = f.read_text()
        findings = scan_for_verified_patterns(code, str(f))
        for finding in findings:
            print(f"[{finding['severity']}] {finding['pattern']} in {finding['filename']}")
            print(f"  Prior exploit: {finding['exploit_example'][:100]}...")
            print(f"  Verify by: {finding['verification_method'][:100]}...")
            print()
            total += 1

    print(f"Total: {total} verified-pattern matches in {len(files)} files")
