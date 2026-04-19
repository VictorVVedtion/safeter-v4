#!/usr/bin/env python3
"""
LayerZero V2 DVN Config Fetcher
================================

部署脚本里写死的 UlnConfig 字面量可以由 bridge_patterns.py::LZ_SINGLE_DVN 扫到,
但生产环境的 DVN 配置不在 OApp 合约里 — 它存在于 EndpointV2 的 storage,
由应用调用 setConfig 写入。要判断一个 OApp 是不是像 Kelp 一样用了 1-of-1 DVN,
必须从 Endpoint 读 UlnConfig。

工作流:
  Endpoint.getReceiveLibrary(oapp, srcEid) -> receiveLib
  Endpoint.getConfig(oapp, receiveLib, srcEid, configType=2) -> bytes
  abi.decode(bytes, (UlnConfig))

UlnConfig {
    uint64 confirmations;
    uint8  requiredDVNCount;
    uint8  optionalDVNCount;
    uint8  optionalDVNThreshold;
    address[] requiredDVNs;
    address[] optionalDVNs;
}

哨兵值:
  requiredDVNCount == 255  -> "use default from UlnBase"
  所以 1 和 255 的含义完全不同, 只有 1 才是 1-of-1 单点验证。
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field
from typing import List, Optional

from web3 import Web3
from eth_abi import decode as abi_decode


# ============================================================
# 链常量
# ============================================================

ENDPOINT_V2_ADDRESSES = {
    # LayerZero V2 EndpointV2 (同一地址跨所有主网)
    "ethereum": "0x1a44076050125825900e736c501f859c50fE728c",
    "arbitrum": "0x1a44076050125825900e736c501f859c50fE728c",
    "optimism": "0x1a44076050125825900e736c501f859c50fE728c",
    "base":     "0x1a44076050125825900e736c501f859c50fE728c",
    "bsc":      "0x1a44076050125825900e736c501f859c50fE728c",
    "polygon":  "0x1a44076050125825900e736c501f859c50fE728c",
}

# LayerZero V2 EID (Endpoint ID) — 从主网 OApp 的角度看 "远程链"
REMOTE_EIDS = {
    "ethereum":  30101,
    "arbitrum":  30110,
    "optimism":  30111,
    "base":      30184,
    "bsc":       30102,
    "polygon":   30109,
    "avalanche": 30106,
    "linea":     30183,
    "scroll":    30214,
    "mantle":    30181,
}

ULN_CONFIG_TYPE = 2

# NIL_DVN_COUNT 和 NIL_CONFIRMATIONS 是 LayerZero 的 "use default" 哨兵
NIL_DVN_COUNT = 0xFF
NIL_CONFIRMATIONS = 0xFFFFFFFFFFFFFFFF

# 最小可接受的 EndpointV2 ABI
ENDPOINT_V2_ABI = [
    {
        "name": "getReceiveLibrary",
        "type": "function",
        "stateMutability": "view",
        "inputs":  [{"name": "_receiver", "type": "address"},
                    {"name": "_srcEid",   "type": "uint32"}],
        "outputs": [{"name": "lib",       "type": "address"},
                    {"name": "isDefault", "type": "bool"}],
    },
    {
        "name": "getSendLibrary",
        "type": "function",
        "stateMutability": "view",
        "inputs":  [{"name": "_sender", "type": "address"},
                    {"name": "_dstEid", "type": "uint32"}],
        "outputs": [{"name": "lib", "type": "address"}],
    },
    {
        "name": "getConfig",
        "type": "function",
        "stateMutability": "view",
        "inputs":  [{"name": "_oapp",       "type": "address"},
                    {"name": "_lib",        "type": "address"},
                    {"name": "_eid",        "type": "uint32"},
                    {"name": "_configType", "type": "uint32"}],
        "outputs": [{"name": "config", "type": "bytes"}],
    },
]


# ============================================================
# 数据类
# ============================================================

@dataclass
class UlnConfig:
    confirmations: int
    required_dvn_count: int
    optional_dvn_count: int
    optional_dvn_threshold: int
    required_dvns: List[str] = field(default_factory=list)
    optional_dvns: List[str] = field(default_factory=list)

    @property
    def uses_default(self) -> bool:
        return self.required_dvn_count == NIL_DVN_COUNT

    @property
    def is_single_dvn(self) -> bool:
        """1-of-1 means: 1 required + 0 optional OR 0 required + threshold 1 of a single optional."""
        if self.uses_default:
            return False
        if self.required_dvn_count == 1 and self.optional_dvn_count == 0:
            return True
        if (self.required_dvn_count == 0
                and self.optional_dvn_count == 1
                and self.optional_dvn_threshold == 1):
            return True
        return False

    @property
    def effective_verifier_count(self) -> int:
        """Minimum number of signatures needed to pass ULN verification."""
        if self.uses_default:
            return -1  # unknown without fetching default
        return self.required_dvn_count + self.optional_dvn_threshold


@dataclass
class DvnProbe:
    oapp: str
    remote_eid: int
    direction: str          # "receive" or "send"
    lib: Optional[str]
    is_default_lib: Optional[bool]
    config: Optional[UlnConfig]
    error: Optional[str] = None

    @property
    def severity(self) -> str:
        if self.error or not self.config:
            return "Unknown"
        if self.config.uses_default:
            return "Info"
        if self.config.is_single_dvn:
            return "Critical"
        if self.config.effective_verifier_count <= 2:
            return "High"
        return "OK"


# ============================================================
# 核心查询
# ============================================================

def _decode_uln_config(raw: bytes) -> UlnConfig:
    """Decode EndpointV2 getConfig() bytes into UlnConfig."""
    (confirmations,
     required_cnt,
     optional_cnt,
     optional_thresh,
     required_dvns,
     optional_dvns) = abi_decode(
        ["uint64", "uint8", "uint8", "uint8", "address[]", "address[]"],
        raw,
    )
    return UlnConfig(
        confirmations=confirmations,
        required_dvn_count=required_cnt,
        optional_dvn_count=optional_cnt,
        optional_dvn_threshold=optional_thresh,
        required_dvns=[Web3.to_checksum_address(a) for a in required_dvns],
        optional_dvns=[Web3.to_checksum_address(a) for a in optional_dvns],
    )


def probe_dvn(
    rpc_url: str,
    oapp: str,
    remote_eid: int,
    direction: str = "receive",
    endpoint: Optional[str] = None,
) -> DvnProbe:
    """Read live UlnConfig for one (oapp, remote_eid, direction) tuple."""
    w3 = Web3(Web3.HTTPProvider(rpc_url, request_kwargs={"timeout": 20}))
    ep_addr = endpoint or ENDPOINT_V2_ADDRESSES["ethereum"]
    ep = w3.eth.contract(
        address=Web3.to_checksum_address(ep_addr),
        abi=ENDPOINT_V2_ABI,
    )
    oapp_cs = Web3.to_checksum_address(oapp)

    probe = DvnProbe(
        oapp=oapp_cs,
        remote_eid=remote_eid,
        direction=direction,
        lib=None,
        is_default_lib=None,
        config=None,
    )

    try:
        if direction == "receive":
            lib, is_default = ep.functions.getReceiveLibrary(oapp_cs, remote_eid).call()
            probe.lib = lib
            probe.is_default_lib = is_default
        elif direction == "send":
            lib = ep.functions.getSendLibrary(oapp_cs, remote_eid).call()
            probe.lib = lib
            probe.is_default_lib = None
        else:
            probe.error = f"unknown direction: {direction}"
            return probe

        raw = ep.functions.getConfig(oapp_cs, lib, remote_eid, ULN_CONFIG_TYPE).call()
        probe.config = _decode_uln_config(bytes(raw))
    except Exception as e:
        probe.error = f"{type(e).__name__}: {e}"

    return probe


# ============================================================
# 批量扫描
# ============================================================

def probe_targets(
    rpc_url: str,
    targets: List[dict],
    remote_eids: Optional[List[int]] = None,
    directions: Optional[List[str]] = None,
) -> List[DvnProbe]:
    """Iterate KNOWN_BRIDGE_TARGETS-style records and probe receive+send paths."""
    remote_eids = remote_eids or [
        REMOTE_EIDS["arbitrum"], REMOTE_EIDS["optimism"], REMOTE_EIDS["base"],
    ]
    directions = directions or ["receive"]

    results: List[DvnProbe] = []
    for t in targets:
        if t.get("chain") != "ethereum":
            continue
        if t.get("type") not in (
            "oft_adapter", "oft_token", "oft_pool",
        ):
            continue
        for eid in remote_eids:
            for d in directions:
                p = probe_dvn(rpc_url, t["address"], eid, d)
                p_label = f"{t['name']} <- eid {eid} ({d})"
                sev_badge = {
                    "Critical": "🔴",
                    "High":     "🟠",
                    "OK":       "✅",
                    "Info":     "ℹ️",
                    "Unknown":  "❔",
                }.get(p.severity, "?")
                if p.error:
                    print(f"  {sev_badge} {p_label}: ERROR {p.error[:80]}")
                elif p.config:
                    cfg = p.config
                    if cfg.uses_default:
                        print(f"  {sev_badge} {p_label}: uses DEFAULT UlnConfig")
                    else:
                        print(
                            f"  {sev_badge} {p_label}: "
                            f"required={cfg.required_dvn_count} "
                            f"optional={cfg.optional_dvn_count}/"
                            f"threshold={cfg.optional_dvn_threshold} "
                            f"single_dvn={cfg.is_single_dvn}"
                        )
                results.append(p)
    return results


# ============================================================
# CLI
# ============================================================

def _print_summary(probes: List[DvnProbe]):
    by_sev = {}
    for p in probes:
        by_sev.setdefault(p.severity, []).append(p)
    print("\n" + "=" * 60)
    print("Summary")
    print("=" * 60)
    for sev in ("Critical", "High", "OK", "Info", "Unknown"):
        items = by_sev.get(sev, [])
        if items:
            print(f"  {sev}: {len(items)}")
    crits = by_sev.get("Critical", [])
    if crits:
        print("\n🔴 Critical single-DVN OApps:")
        for p in crits:
            print(f"  {p.oapp}  <- eid {p.remote_eid}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="LayerZero V2 DVN config probe")
    parser.add_argument("--rpc", default=os.getenv("ETH_RPC_URL"),
                        help="Ethereum RPC URL (env ETH_RPC_URL)")
    parser.add_argument("--oapp", help="OApp address to probe")
    parser.add_argument("--eid", type=int, help="Remote EID")
    parser.add_argument("--direction", default="receive",
                        choices=["receive", "send"])
    parser.add_argument("--scan-all", action="store_true",
                        help="Scan KNOWN_BRIDGE_TARGETS from contract_fetcher")
    args = parser.parse_args()

    if not args.rpc:
        print("ERROR: set ETH_RPC_URL or pass --rpc", file=sys.stderr)
        sys.exit(2)

    if args.scan_all:
        from contract_fetcher import KNOWN_BRIDGE_TARGETS
        probes = probe_targets(args.rpc, KNOWN_BRIDGE_TARGETS)
        _print_summary(probes)
        # exit 1 if any Critical single-DVN found
        has_crit = any(p.severity == "Critical" for p in probes)
        sys.exit(1 if has_crit else 0)

    if not args.oapp or args.eid is None:
        print("ERROR: need --oapp and --eid (or --scan-all)", file=sys.stderr)
        sys.exit(2)

    p = probe_dvn(args.rpc, args.oapp, args.eid, args.direction)
    print(json.dumps({
        "oapp": p.oapp,
        "remote_eid": p.remote_eid,
        "direction": p.direction,
        "lib": p.lib,
        "is_default_lib": p.is_default_lib,
        "error": p.error,
        "severity": p.severity,
        "config": None if not p.config else {
            "confirmations": p.config.confirmations,
            "required_dvn_count": p.config.required_dvn_count,
            "optional_dvn_count": p.config.optional_dvn_count,
            "optional_dvn_threshold": p.config.optional_dvn_threshold,
            "required_dvns": p.config.required_dvns,
            "optional_dvns": p.config.optional_dvns,
            "uses_default": p.config.uses_default,
            "is_single_dvn": p.config.is_single_dvn,
            "effective_verifier_count": p.config.effective_verifier_count,
        },
    }, indent=2))
    sys.exit(1 if p.severity == "Critical" else 0)


if __name__ == "__main__":
    main()
