# Kelp rsETH / LayerZero OFT 跨项目安全审计

**日期**: 2026-04-19
**起因**: 2026-04-18, Kelp DAO rsETH OFTAdapter 被伪造的 LayerZero V2 packet 触发, 主网金库被释放 116,500 rsETH, 攻击者存入 Aave 借出约 $236M WETH。追加攻击 (各 4 万枚) 被 Kelp 紧急暂停阻止。
**目的**: 定位攻击根因在合约层面的可检测信号, 扫描其他同类 OFT 部署, 给出优先级处置建议。

---

## 1. 根因分解 (按合约层可观察)

| 层 | 位置 | 问题 | 是否合约层可检测 |
|---|---|---|---|
| 验证层 | LayerZero Endpoint UlnConfig | `requiredDVNCount = 1, optionalDVNThreshold = 0` — 单 DVN 签名即通过 | 部署脚本/配置可检测 (Pattern `LZ_SINGLE_DVN`) |
| 应用层 | `OFTAdapter.lzReceive` | 无 `whenNotPaused`、无 EID 白名单、无单笔金额上限 | 可检测 (Pattern `LZ_LZRECEIVE_NO_GUARD`) |
| 资金层 | `OFTAdapter._credit` | `innerToken.safeTransfer(to, amountLD)` 无 cap / 日累计 / 金库比例保护 | 可检测 (Pattern `LZ_CREDIT_NO_CAP`) |
| 治理层 | `setPeer(eid, bytes32)` | 无时间锁 — owner 泄漏可即时把恶意合约注册为 peer | 可检测 (Pattern `LZ_SETPEER_WEAK`) |
| 供应守恒 | 跨链 burn/credit 账本 | L1 credit 前不校验 L2 是否 burn 对应数量 | OFT 设计层面问题, 非单合约可检测, 需链下 invariant |

**单点归因**: 15 个月前 (2025-01) Aave 治理论坛已公开警示 Kelp 把 DVN 扩为多签, 未修复。攻击者直接调用 EndpointV2.lzReceive 并附伪造 packet (tx `0x1ae232da...`) 完成抽空。

## 2. 为什么 Aave 侧不是根因

rsETH 在 Aave 是白名单抵押品。46 分钟窗口内:
1. OFTAdapter 释放凭空生成的 rsETH → attacker
2. attacker 在 Aave 抵押 rsETH → 借出 WETH/ETH
3. Kelp 冻结桥 + token 时, 坏账已落在 Aave 的 Umbrella 安全模块上

Aave 对抵押品的上游完整性依赖于 token 发行方的跨链信任。这个信任一旦被 OFT 金库抽空, 预言机显示的 1:1 rsETH/ETH 与实际 1:0 已完全脱节。Aave 可做的合约层防御只有: 更激进的 LTV、供应 cap、预言机对单 token 的风险隔离。

## 3. 本次审计落地: 4 个新扫描模式

已加入 `bridge_patterns.py`:

- `LZ_CREDIT_NO_CAP` (High) — 无 cap/rate 的 `_credit`
- `LZ_LZRECEIVE_NO_GUARD` (High) — 无二次校验的 lzReceive
- `LZ_SETPEER_WEAK` (Critical/Medium) — setPeer 无访问控制或无 timelock
- `LZ_SINGLE_DVN` (Critical) — UlnConfig 字面量中 requiredDVNCount == 1

模式入口: `detect_layerzero_credit_no_cap`, `detect_layerzero_lzreceive_no_guard`, `detect_layerzero_setpeer_weak`, `detect_layerzero_single_dvn`。

## 4. 同类 OFT 项目优先级 (已纳入扫描目标)

| 项目 | 代币 | 地址 | 纳入扫描 | 备注 |
|---|---|---|---|---|
| Kelp DAO | rsETH | OFTAdapter 地址未公开 | 待链上复核后补录 | 本次攻击对象 |
| Stargate V2 | USDC/USDT/ETH/mETH | `0xc026…9C7` / `0x9335…3973` / `0x77b2…7931` / `0x268C…31D` | 已纳入 | LZ 官方 OFT 最大部署 |
| Lido | wstETH (非 canonical LZ) | `0xc934…a408` | 已纳入 | Lido DAO 文档标注 |
| Radiant | RDNT | `0x137d…F893` | 已纳入 | 代币本身即 OFT |
| Frax | sfrxETH | `0xbBc4…d960` | 已纳入 | 需链上复核 |

**未纳入** (因地址未能确认, 遵循 "错误地址比缺失更糟"):
- Ether.fi weETH / Ethena USDe / sUSDe / Renzo ezETH / Puffer pufETH / Swell rswETH / Pendle PENDLE / Origin OETH / StakeStone STONE / Manta MANTA
- Renzo 和 Puffer 实际使用 Connext/Hyperlane/xERC20, **不走 LayerZero canonical**, 不在本次范围内。

## 5. DVN 配置只能链上读取 (重要限制)

`LZ_SINGLE_DVN` 模式只能扫到部署脚本 / 测试 / 配置字面量中写死的 UlnConfig。真正生产用的 DVN 列表在 Endpoint 的 storage 里, 需要离线查询:

```solidity
ILayerZeroEndpointV2(endpoint).getConfig(
    oapp,           // OFTAdapter 地址
    sendLib,        // SendUln302
    remoteEid,      // 远程 chain 的 EID
    2               // configType.ULN
);
// 解码返回的 bytes 为 UlnConfig{confirmations, requiredDVNCount, optionalDVNCount, optionalDVNThreshold, requiredDVNs, optionalDVNs}
```

**下一步**: 在 `contract_fetcher.py` 加一个 `fetch_dvn_config(oapp, remoteEid)` 工具函数, 用 JSON-RPC eth_call 读 Endpoint storage, 把 `requiredDVNCount == 1` 的 OApp 自动标记为 Critical。

## 6. 建议处置

### 对任何 LayerZero OFT 项目 (按重要性排序)

1. **立刻**: 在 `_credit` 加单笔金额上限 `require(amountLD <= cap)` — 即使 DVN 被攻破, 单交易损失有上界。
2. **立刻**: 在 `_lzReceive` 加 `whenNotPaused`, 配合 guardian 多签可在 5 分钟内冻结。
3. **一周内**: 接入官方 `RateLimiter` mixin — 24h 滑动窗口累计上限。
4. **一周内**: 把 UlnConfig 的 requiredDVNs 扩到 ≥ 2 个独立运营方 (LayerZero Labs, Google Cloud, Polyhedra, Nethermind 等)。
5. **长期**: `setPeer` 引入 48h timelock + 治理多签。
6. **长期**: 引入跨链供应守恒 invariant — 例如周期性快照 `sum(L2 totalSupply) == L1 balanceOf(OFTAdapter)`, 异常时暂停。

### 对集成方 (Aave, Morpho, Compound 等)

1. 对单一 token 隔离风险模型 — 不让单个 bridge 失败直接吃掉整个协议抵押。
2. 对 OFT 类资产降 LTV 或设供应 cap。
3. 接入 Chainlink CCIP Proof-of-Reserve 或 Lido 式 on-chain oracle, 独立验证 bridge 金库 vs 流通量。

## 7. 持续扫描

```bash
# 单次扫描全部目标 (Etherscan 拉源码 + GitHub repo)
python3 bridge_scanner_loop.py

# 仅扫 LayerZero 模式 (调试新规则时)
python3 bridge_patterns.py <file.sol>

# 每小时循环
python3 bridge_scanner_loop.py --loop 3600
```

首次扫描目标清单见 `contract_fetcher.py::KNOWN_BRIDGE_TARGETS`。

## 8. 信心级别

- Pattern 规则: 在 Kelp-like stub 上 4/4 触发, 在加固版 stub 上 0/4 触发 (见测试)。
- 地址列表: Stargate / Lido / Radiant 来自项目官方文档; Frax 来自 Frax 官方 repo, 有待链上复核; Kelp 本体地址待确认。
- DVN 配置检测: 仅覆盖部署脚本/字面量, 生产配置需链上查询 — 已在 §5 标注为 known gap。
