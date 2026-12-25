# 双 Firecracker 满载撤权回归

[实验环境](../e2e/lab/README.md) · [回归脚本](../e2e/lab/pressure_check.py) · [审计字段](audit.md)

## 实验范围与前提

该回归在专用的 UTM Ubuntu ARM64 实验机内运行。它会替换实验的完整策略快照，向实验代理发送 SIGHUP，并在完成后用更高版本恢复初始配置。它不启动或停止虚机，不修改网络命名空间、路由和防火墙。目标固定为实验服务 `10.77.0.2`。

1. 将 `pressure_check.py`、`lifecycle_check.py`、`managed_check.py`、`protocol_check.py`、`check.py` 和 `datagram_check.py` 一同放入本次实验包。脚本依赖 Linux 的 pidfd 和 Python 的 `os.pidfd_open`、`signal.pidfd_send_signal`。
2. 在新建、root 所有且其他用户不可写的 `/opt/nglab-*` 独占目录完成 `bash ubuntu.sh vsock`。确认双 VM 已完成初始检查，配置恢复到 A 可访问 alpha.test 和 TCP 6379、B 可访问 beta.test。此处使用手工接管，自动接管、槽位替换和 netns 模拟环境均不适用。
3. 保持两个 guest、目标、原代理和实验日志存活。停止其他探针、切换和并行测试，避免污染共享 SYN 计数。在该实验目录以 root 执行一次 `python3 -B pressure_check.py`。运行时会替换同名报告，复测前先单独保存上一份证据。

脚本检查目录和固定文件的所有者及写权限，核对 `guard.pid`、systemd 主进程、可执行文件、手工模式参数、ng-edge 命名空间，以及两台 Firecracker 的进程、启动时刻和槽位。全程持有快照写锁，每次发布前复核身份及现有配置。候选在同一文件系统完成写入和 `anf check`，再原子替换 `node.json`，通过原进程的 pidfd 发送 SIGHUP。

## 每轮验收

| 阶段 | 必须同时成立的条件 |
|---|---|
| 满载 | 临时设置每个运行的 TCP 上限为 4。A 建立两条 HTTP/1.1 和两条 TCP 6379 长连接，B 建立一条 HTTP/1.1 长连接。每条先复用一次。新版本保持授权不变，触发同步状态采样，A、B 的连接数分别为 4 和 1 |
| 超额拒绝 | 在 6379 仍有授权时，A 的第 5 条连接遇到明确的传输拒绝，出现 `tcp_limit`，目标 SYN 增量为 0，目标端没有相应请求 ID。超时或单独一条日志均不足以通过。读计数期间 B 保持连接，暂不发送额外请求 |
| 满载撤权 | B 在同一 guest 连接上持续发送 HTTP 请求，只撤掉 A 的 alpha.test。要求 `revocation complete` 对应当前版本，撤销 2 条、保留 2 条。两条 HTTP 均有独立撤权记录、槽位套接字状态变化和 guest 观察到的 EOF 或重置。A 的新 HTTP 探针也被拒绝 |
| 保留与隔离 | A 的每条 TCP 在变更后仍通过原 guest 连接收发，目标回执保持各自原来的连接 ID，且两条 ID 不同。B 的处理器版本不变，变更前后均有成功请求与目标回执。状态中的 A、B 连接数变为 2 和 1 |
| 证据 | 每次核对 `snapshot active`、`anf status --state node.json.state`、两个运行的归属和 `audit_lost=0`。最后按全部请求 ID 再次核对目标回执，防止漏掉迟到的违规请求 |

默认三轮，每轮推进 3 个版本。最后再推进 1 个版本恢复原快照的全部非版本字段，合计推进 10 个版本。一般异常也会尝试恢复。若进程身份、文件或发布者发生变化，脚本拒绝覆盖陌生快照或向新进程发信号。强制中断或恢复失败时先隔离实验槽位，再核对进程归属、磁盘版本、状态和日志，避免重放旧版本。

## 读取结果

查看实验目录内的 `results-pressure.json`。只有退出成功且 `passed`、`restored` 均为真，才能计作通过。原始报告包含本次实验的合成请求、进程与地址信息，应保留在受控环境。

- `rounds[].elapsed_us` 来自管理面撤权完成回执，覆盖代理内部复核、清理及安装。每条失权连接的 `drain_us` 单独记录从标记失权到处理结束的时间。
- `ack_observed_us` 是发送信号到脚本读到激活回执的单调时钟间隔，包含调度和日志轮询。两条断流均被外部观察到时的 `both_closes_observed_us` 还包含状态查询、套接字采样和 guest 控制往返。
- `neighbor.confirmed` 统计 B 同时具备成功响应和唯一目标回执的交换次数。`success_rate` 的分母是全部 B 交换，包括建连、复用、心跳和撤权后复查。每次心跳数受实际调度影响。
- `switches`、`flows`、`fresh` 分别保留各次状态与激活回执、长连接证据和额外探针。拒绝证据按目标 SYN、代理事件及请求 ID 交叉核对。

该样本验证运行级 TCP 预算用尽时的撤权和邻居连续性。三轮结果无法推算生产吞吐量、尾延迟、节点资源余量或多租户容量。它也不覆盖自动接管、HTTP/2 多路流或真实业务负载。
