# 脱敏设备凭证证明 · 离线校验器

题面见 `task/PROMPT.txt`，语义见 `SPEC.md`。仓库包含合成输入、对应的输入检查，
以及一个纯 Windows Python 3.12 标准库、完全离线的校验器 `proofcheck/`。

所有签名、设备号与承诺标签都由 `proofcheck.crypto` 用 HMAC-SHA256 从公开标签
本地合成，无需真实证书、凭据或联网。

## 快速开始

```powershell
# 校验一份证明（有效返回 0，无效返回 1 并给出最短混用见证）
python -m proofcheck verify examples/valid_necessary.json

# 区分必然绑定 / 歧义 / 无效
python -m proofcheck verify examples/valid_ambiguous.json

# 打包并独立核验某条公开声明的来源证书
python -m proofcheck cert examples/valid_necessary.json --claim tenant --record r2

# 小图枚举：字段替换、共享承诺不同主体、未知签核代、双路径、跨绑定混用
python -m proofcheck enumerate

# 大图实测：局部撤回后需重新核验的记录数
python -m proofcheck bench --branches 6 --depth 5

# 展开并校验仓库自带的紧凑骨架 fixture.json
python -m proofcheck compact fixture.json
```

## 运行测试

```powershell
python -m unittest discover -s tests -v
```

## 结构

| 文件 | 作用 |
|------|------|
| `proofcheck/crypto.py` | 本地合成签名 / 设备号 / 承诺标签 |
| `proofcheck/model.py` | record / hop / binding / world 数据模型 |
| `proofcheck/loader.py` | rich JSON 载入 + 紧凑骨架展开 |
| `proofcheck/verifier.py` | 重签路径枚举、必然绑定/歧义分类、最短混用见证 |
| `proofcheck/certificates.py` | 独立可核验的来源证书 |
| `proofcheck/enumerate_small.py` | 小图三现象枚举 |
| `proofcheck/bench_large.py` | 大图局部撤回重核验计数 |
| `proofcheck/cli.py` | 命令行入口 |
| `examples/` | 合成证明样例（有效 / 歧义 / 各类无效） |
| `tests/` | 单元与端到端测试 |

实测结果见 `REPORT.md`。
