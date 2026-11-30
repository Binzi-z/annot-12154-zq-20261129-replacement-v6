# REPORT — 实测结果

环境：Windows 11，Python 3.12.1（`D:\python\python3.12.0`），仅标准库，离线。
所有签名 / 设备号 / 承诺标签由 `proofcheck.crypto` 以 HMAC-SHA256 本地合成。

## 1. 小图枚举（`python -m proofcheck enumerate`）

`proofcheck/enumerate_small.py` 用受控参数构造小世界，再用**独立于构造参数**
的期望值比对 `verify_world` 的判定：

| family | 参数 | 期望 valid / class / witness | 结果 |
|--------|------|------------------------------|------|
| field_substitution | substitute=False | true / necessary / – | ✅ |
| field_substitution | substitute=True  | false / invalid / unbound | ✅ |
| shared_commitment | shared=False | true / necessary / – | ✅ |
| shared_commitment | shared=True  | false / invalid / shared_tag | ✅ |
| unknown_epoch | where=record | false / invalid / unbound | ✅ |
| unknown_epoch | where=hop | false / invalid / unbound | ✅ |
| unknown_epoch | where=binding | false / invalid / unbound | ✅ |
| two_paths | 唯一绑定、两条明文路径 | true / ambiguous / – | ✅ |
| two_paths | 路径穿过他人共享承诺 | false / invalid / shared_tag | ✅ |
| cross_binding | 两个互不相交的受信绑定 | false / invalid / cross_binding | ✅ |

**汇总：10/10 通过，0 失败。**

三种题面点名现象都被覆盖并可区分：

* **字段替换**：明文链中途换值（或换来源代）→ 无可达路径 → `unbound`。
* **两条路径共享承诺却不同主体**：共享标签（`bind_subject=False`）不再锁定主体，
  构造出 `shared_tag` 混用见证，判为无效。
* **未知签核代**：record / hop / binding 任一使用不受信代 → 链断 → `unbound`。

## 2. 必然绑定与歧义

| 样例 | valid | classification | 说明 |
|------|-------|----------------|------|
| `examples/valid_necessary.json` | ✅ | necessary | 唯一受信绑定，每条声明唯一路径 |
| `examples/valid_ambiguous.json` | ✅ | ambiguous | 唯一受信绑定，但存在两条合法重签路径 |
| `examples/invalid_mixed.json` | ❌ | invalid (cross_binding, size 2) | 两台设备的声明来自两个绑定，交集为空 |
| `examples/invalid_substitution.json` | ❌ | invalid (unbound) | 中途值替换 |
| `examples/invalid_unknown_epoch.json` | ❌ | invalid (unbound) | 未知签核代 |
| `examples/invalid_shared_commitment.json` | ❌ | invalid (shared_tag) | 共享承诺无法排除混用 |

最短混用见证：`invalid_mixed` 给出 size=2 的 `cross_binding`，正好是两台设备各一条
公开声明的最小冲突集合。

## 3. 独立可核验来源证书

`python -m proofcheck cert examples/valid_necessary.json --claim tenant --record r2`
产出的证书由 `verify_certificate` 在**不调用原校验器**的情况下重算：

* 干净证书：`ok=True`，`errors=[]`。
* 篡改 `target` / record 值 / hop 签名 / binding 主体 / 信任代集合，全部 `ok=False`，
  并给出具体错误（如 `record r0: bad signature`、`declared path ends at r2, not r1`）。

## 4. 大图局部撤回后需重新核验的记录数

`python -m proofcheck bench` 构造单主体重签 DAG（每分支 `depth` 条脊柱记录 + 跨层
skip 边，每叶一条公开声明），基线为**唯一受信绑定、valid、ambiguous**（存在多条路径）。

### 6 分支 × 深度 5（32 记录 / 49 跳 / 1 绑定 / 6 声明 / 30 路径）

| 撤回场景 | 重新核验声明 | 重新核验路径 | 结果 |
|----------|--------------|--------------|------|
| 单条分支内部记录 `b0-2` | **1 / 6** | 5 / 30 | valid |
| 单条分支内跳 | **1 / 6** | 5 / 30 | valid |
| 整个签核代 `epoch=3` | 6 / 6 | 30 / 30 | **invalid** |
| 每分支各撤回一条记录 | 6 / 6 | 30 / 30 | valid（变 necessary） |

* 朴素（无依赖追踪）：4 个场景 × 30 = **120** 条路径全部重核。
* 依赖追踪：**70** 条，节省 **50** 条（约 42%）。

### 12 分支 × 深度 8（98 记录 / 169 跳 / 12 声明 / 252 路径）

| 撤回场景 | 重新核验声明 | 重新核验路径 |
|----------|--------------|--------------|
| 单条分支内部记录 | **1 / 12** | 21 / 252 |
| 单条分支内跳 | **1 / 12** | 21 / 252 |
| 整个签核代 `epoch=3` | 12 / 12 | 252 / 252（invalid） |
| 每分支各撤回一条记录 | 12 / 12 | 252 / 252 |

朴素 1008 条 vs 追踪 **546** 条，节省 **462** 条（约 46%）。

**结论**：局部撤回只影响其身份闭包（记录/跳/签核代/绑定）相交的声明——单条记录
撤回只需重核 1/6～1/12 的声明；而签核代级别的撤回会命中所有分支，必须全量重核并
使证明失效。依赖追踪把重核工作量近似减半。

## 5. 测试

```
python -m unittest discover -s tests
Ran 47 tests ... OK
```

覆盖合成加密确定性、载入/展开、路径合法性（carry/hide/reveal/替换映射）、
必然/歧义/无效分类、四类混用见证、撤回、证书篡改检测、小图枚举、大图基准与 CLI。
