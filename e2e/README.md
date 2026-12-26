# 测试导航

常规 PR 回归和实机验收共用 `lab/` 中的测试证书生成脚本、策略和探针代码。常规回归无需 root，也不会启动 Firecracker。

## 常规回归

按[本地执行指南](../docs/development/testing.md#本地执行)准备三个 Go 模块的依赖，然后从仓库根目录运行与 [CI](../.github/workflows/e2e.yml) 相同的命令。

```sh
python3 e2e/run.py
```

[测试入口](run.py)在临时目录生成五版策略和 53 个请求，检查命令行判定与内存代理回执。其他检查包括回环策略服务、审批与恢复、审计关联和调度器测试。详见[验收范围](../docs/development/testing.md#验收范围)。

## 网络对标

[取样方法](comparisons/network-e2e.md#取样方法)和[场景复核](comparisons/roadmap-e2e.md)说明上游证据和验证边界。自动检查使用两份 JSON。

| 文件 | 内容 | 维护方式 |
|---|---|---|
| [network-e2e.json](comparisons/network-e2e.json) | CubeSandbox 102 条、OpenSandbox 104 条、E2B 90 条，共 296 条历史样本 | 按 `编号` 查找上游断言、固定版本、主要验收组及取样时的结论。后续进展不覆盖历史记录 |
| [coverage.json](comparisons/coverage.json) | [T01–T17](../docs/development/requirements.md#验收场景) 各组的 `samples` 和 `tests` | 每个样本只归入一个主组和一个分类。测试用仓库相对路径 `file` 和函数名 `name` 标识，允许多组复用同一测试 |

从仓库根目录运行 `python3 e2e/coverage.py` 可离线检查编号、归类和 Go 测试声明。`python3 e2e/run.py` 还会执行[检查器的回归测试](test_coverage.py)，并逐项核对本轮 Go 测试通过记录中的包名和测试名。两条命令均不运行上游项目的测试。

## 实机验收

以下实验在获授权的独立环境中按需执行。先核对宿主、实验目录和回收步骤，单独保存实机结果。

| 要验证的行为 | 实验环境与入口 |
|---|---|
| 相同 IP 的两台沙箱能否独立执行策略，撤权和网关故障如何影响连接 | [单宿主双沙箱](lab/README.md)，一台 Ubuntu ARM64/KVM 宿主 |
| 沙箱暂停并在另一台宿主恢复后能否重新取得授权 | [双宿主验收](lab/cluster/README.md)，macOS 调度两台独立的 Ubuntu ARM64/KVM 宿主 |
| 从沙箱内手动发起请求、调试应用并核对审计结果 | [SSH over vsock](lab/interactive/README.md) 与[双沙箱策略矩阵](lab/policy-matrix/README.md)。矩阵的在线验证会访问公开示例站点 |
