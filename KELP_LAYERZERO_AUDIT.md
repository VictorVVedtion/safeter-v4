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

## 5. 生产 DVN 配置: 链上实时读 (已落地)

`LZ_SINGLE_DVN` 字面量扫描只能覆盖部署脚本 / 测试中写死的 UlnConfig。真正生产配置在 Endpoint storage 里, 必须 eth_call 读出来。已新增 `layerzero_dvn.py`:

```bash
# 查单个 OApp 的 receive 路径 DVN 配置
python3 layerzero_dvn.py --oapp 0xABC... --eid 30110 --direction receive \
    --rpc "$ETH_RPC_URL"

# 批量扫 KNOWN_BRIDGE_TARGETS, 任何单 DVN OApp 都以非零退出码报告
python3 layerzero_dvn.py --scan-all --rpc "$ETH_RPC_URL"
```

核心数据结构:

```python
UlnConfig {
    confirmations: int,
    required_dvn_count: int,   # 255 (NIL) 表示使用默认
    optional_dvn_count: int,
    optional_dvn_threshold: int,
    required_dvns: [address],
    optional_dvns: [address],
}
# is_single_dvn = True 当:
#   required_dvn_count == 1 AND optional_dvn_count == 0
#   OR required_dvn_count == 0 AND optional_dvn_count == 1 AND threshold == 1
```

单元测试覆盖: 1-of-1, 2+1 安全, default sentinel (255), 0-required + 1-optional-threshold-1 等边界 — 全部通过。

运行时严重度分级:
- `Critical`: `is_single_dvn == True`
- `High`: `effective_verifier_count <= 2`
- `Info`: `uses_default == True` (需进一步查默认 UlnBase)
- `OK`: ≥ 3 DVN

**注意**: 本 sandbox 中所有公共 Ethereum RPC 都被阻挡, 已用同构 ABI 字节串单元测试验证 decoder 正确性。用户自有 RPC (Alchemy / Infura / 本地节点) 时可直接使用。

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

- Pattern 规则: 在 Kelp-like stub 上 4/4 触发, 在加固版 stub 上 0/4 触发。
- 对上游 LayerZero-v2 官方 `OFTCore.sol / OFT.sol / OFTAdapter.sol` 扫描也命中 3 个 (对应 `LZ_LZRECEIVE_NO_GUARD` + 2 × `LZ_CREDIT_NO_CAP`)。**这不是误报** — LayerZero 的官方模板确实把 cap / rate / pause 的责任留给集成方, 只要项目直接继承未加硬化, 就具备 Kelp 同款攻击面。
- 地址列表: Stargate / Lido / Radiant 来自项目官方文档; Frax 来自 Frax 官方 repo, 有待链上复核; Kelp 本体地址待确认。
- DVN 配置检测: 字面量层由 `LZ_SINGLE_DVN` 模式覆盖; 生产层由 `layerzero_dvn.py` 通过 Endpoint.getConfig 覆盖, 解码器单元测试通过。

## 9. 实战发现 (对上游 LayerZero-v2 的扫描)

```
[1] High — LZ_LZRECEIVE_NO_GUARD  OFTCore._lzReceive
    无 pause / rate / EID 白名单 / 金额上限
[2] High — LZ_CREDIT_NO_CAP       OFT._credit
    _mint 直接释放, 无 cap
[3] High — LZ_CREDIT_NO_CAP       OFTAdapter._credit
    safeTransfer 直接释放, 无 cap  <-- Kelp 攻击直接路径
```

结论: 任何直接继承未加硬化的 OFT / OFTAdapter 项目都**默认处于 Kelp 风险面**, 需要自行补 §6 中列出的防御。这是一个协议级默认值问题, 不是 Kelp 独有。
