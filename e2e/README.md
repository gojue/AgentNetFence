# 测试导航

常规 PR 回归和实机验收共用 `lab/` 中的测试证书生成脚本、策略和探针代码。常规回归无需 root，也不会启动 Firecracker。

## 常规回归

按[本地执行指南](../docs/testing.md#本地执行)准备三个 Go 模块的依赖，然后从仓库根目录运行与 [CI](../.github/workflows/e2e.yml) 相同的命令。

```sh
python3 e2e/run.py
```

[测试入口](run.py)在临时目录生成五版策略和 53 个请求，检查命令行判定与内存代理回执。其他检查包括回环策略服务、审批与恢复、审计关联和调度器测试。详见[验收范围](../docs/testing.md#验收范围)。

## 实机验收

以下实验在获授权的独立环境中按需执行。先核对宿主、实验目录和回收步骤，单独保存实机结果。

| 要验证的行为 | 实验环境与入口 |
|---|---|
| 相同 IP 的两台沙箱能否独立执行策略，撤权和网关故障如何影响连接 | [单宿主双沙箱](lab/README.md)，一台 Ubuntu ARM64/KVM 宿主 |
| 沙箱暂停并在另一台宿主恢复后能否重新取得授权 | [双宿主验收](lab/cluster/README.md)，macOS 调度两台独立的 Ubuntu ARM64/KVM 宿主 |
| 从沙箱内手动发起请求、调试应用并核对审计结果 | [SSH over vsock](lab/interactive/README.md) 与[双沙箱策略矩阵](lab/policy-matrix/README.md)。矩阵的在线验证会访问公开示例站点 |
