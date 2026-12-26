# 运行身份与 MicroVM 接入

[项目首页](../../README-zh_hans.md) · [网络架构](../architecture.md) · [远程策略](data-plane.md#策略服务契约) · [测试](../development/testing.md)

AgentNetFence 的授权单位是 **一台 MicroVM 的一次运行**。远程模式及本地自动接管用宿主上的虚拟机监控器（VMM）进程确认运行是否存活，用独占的网络槽位识别流量。guest 中的所有进程共享这次运行的出站权限。

## 两台沙箱能否使用相同的 IP

可以。假设两台沙箱都使用 `10.250.1.2`，网卡都叫 `tap0`。宿主将它们接入不同的网络命名空间，分别创建透明监听器。下表用同一目标 `10.60.1.10:6379` 说明策略如何生效。

| 本节点运行 | VMM 的宿主 PID | 网络入口 | 授权与结果 |
|---|---:|---|---|
| `vm-a` / `run-101` | 4207 | `slot-a` 中的 `tap0` | 获准访问该 TCP 端口，建立中继 |
| `vm-b` / `run-102` | 4208 | `slot-b` 中的 `tap0` | 仅获准访问一个网站，拒绝该连接 |

两台 VM 的源地址相同，接收连接的监听器却各自持有对应运行的策略。宿主无需从每个网络包反推 PID。应用声明的 VM 名称、源端口、IP 或 MAC 都不能选择授权。可用[示例快照](../../examples/slots.json)和[离线命令](../../CLI.md)复核上表的策略判定。

![宿主根据运行身份和槽位接管流量](../../images/agentnetfence-architecture.png)

## 谁负责建立映射

| 关系 | 可信输入 | AgentNetFence 的检查 |
|---|---|---|
| 节点 → 运行 | 调度器分配沙箱和运行标识，[策略服务](policy-server.md)按证书与归属返回授权 | 远端 `node_id` 必须与本地一致，租户、沙箱、运行及归属代次须匹配本机 Worker 的登记。槽位始终由宿主确定 |
| 运行 → 宿主进程 | 编排器登记 `runtime`、`boot_id`、`pid`、`start_ticks` | 校验字段和唯一性。远程模式或启用 `--takeover` 时，Linux 进一步核对进程身份并持续监测退出 |
| 运行 → 槽位 | 编排器独占分配网络命名空间、TAP、guest 地址与 MAC、监听端口及可选 DNS 网关 | 检查[槽位参数](../../internal/ingress/slot.go)，在指定命名空间创建[绑定到 TAP 的监听器](../../internal/ingress/listen_linux.go) |
| 入口 → 连接 | 由编排器手动安装，或显式委托 [AgentNetFence 接管](../../CLI.md#自动接管) | 在接收槽位核对 guest 源地址，保留 TCP 原始目的地址，执行该运行的[出站策略](../features/policy.md) |

远程模式通过[本机 Worker](data-plane.md)逐次登记 VMM，启动文件不接受 `instances` 字段。本地自动接管使用[独立清单](../../examples/inventory.json)。清单中每个 `vm` 最多登记一次，PID 和网络命名空间名称各自唯一。控制套接字 `socket` 可选，填写时要求规范、唯一的绝对路径。它便于关联编排记录。程序不连接该套接字或核对其文件所有者。

**启用 `--takeover` 后如何查验。** [Linux 归属检查](../../internal/runtimeid/owner_linux.go)将 VMM 的网络命名空间与固定的槽位描述符比对，并通过 `pidfd_getfd` 逐一检查其 TUN/TAP 描述符。必须至少有一个已接入的 TAP 队列，允许同一网卡的多个队列。两次扫描的描述符集合须一致，所有队列必须属于登记的 TAP 和命名空间。清单内不同名称若实际指向同一命名空间，也会被拒绝。后续[入口复核](../features/audit.md#自动接管的入口复核与丢包计数)还须与首次固定的队列及设备归属一致。

**编排器仍负责独占性。** 两次扫描不能证明没有其他进程共享网卡。编排器要核准调度归属，限制其他持有者、热插拔、描述符交接和旁路网络。VMM 仅继承另一个命名空间的 TAP 描述符、自身留在宿主网络中的拓扑不满足当前自动接管要求。

## 进程启动、退出和槽位复用

以下行为适用于 Linux 上的 `anf serve --remote` 和 `anf serve --config FILE --takeover --inventory INVENTORY`。本地文件模式未启用自动接管时，由编排器负责进程归属与退出处置。单次 `anf fetch --remote` 仅检查启动配置与远程快照，不监测进程。

1. **登记。** 编排器和 AgentNetFence 必须使用一致的宿主 PID 视图。记录宿主启动标识 `/proc/sys/kernel/random/boot_id` 和 `/proc/<pid>/stat` 第 22 字段的进程启动时刻 `start_ticks`。后者使用时钟滴答数，不能填 Unix 时间戳。
2. **启动核验。** [Linux 监测器](../../internal/runtimeid/watch_linux.go)核对宿主启动标识，先打开指向该进程的 pidfd，再读启动时刻，最后同步检查退出状态。本地清单启动时任一进程校验失败，整份清单均不启用。动态登记逐运行核验。
3. **运行中退出。** 确认某个 VMM 退出后，取消对应运行的监听和上下游连接，其他运行继续工作。已取消的运行上下文不会因新版本再次包含旧授权而恢复。监测器故障时，动态模式隔离对应运行，本地自动接管停止同一份清单的全部运行。
4. **复用。** 重启、迁移或恢复 VM 时分配新运行标识。先封闭旧入口并关流，确认旧进程退出及解绑后才交接。动态模式在本机 Worker 上登记新运行。本地自动接管的清单随进程固定，变更清单需要重启，会影响该服务管理的全部绑定。SIGHUP 只触发策略同步。

## 暂停与迁移

[运行状态](../features/lifecycle.md)将预热、暂停和退役区分开。前两者保持空申请，恢复时必须显式提交更高版本的申请。退役身份不能复活。凭据、环境许可和共享模板订阅均受本次运行的生命周期限制。

换主前先撤回旧节点的授权，检查监听、旧连接、槽位隔离和[状态回读](../features/lifecycle.md)。使用 [`anf-policy`](policy-server.md) 时，调度服务还要求旧节点已发出的租约到期后才向新节点授予对应权限。旧节点网络失联时，仍需按[剩余租期](data-plane.md#版本续租与故障)核算。不要将一次请求失败当作旧主已经停服的证据。

状态文件和锁标记属于原节点，重新启动要保留它们并使用更高版本。新节点需独立核准入口、调度身份和[本机中间 CA](issuer.md)。默认统一根模式在同域同根换主时保留受管客户端的信任锚。单宿主模式必须移除旧宿主信任并验证新锚。两者均需按[云端恢复顺序](../architecture.md#从云端恢复到另一台宿主)重建连接并重新授权。独立发布的[入站服务](../features/inbound.md)也要撤回旧路由并按新运行重新登记。

## 接入其他运行时

可先由新的编排适配器生成相同格式的[宿主清单](data-plane.md#宿主启动文件)。当前要求每个运行有独立的 VMM 进程、独占的网络命名空间和受控 TAP。多个租户共用同一 VMM 进程、共享网络后端或存在未接管的用户态网络路径时，需另行验证隔离模型。

| 代码入口 | 新适配器需保持的约束 |
|---|---|
| [runtimeid.Instance 与 Resolver.Lookup](../../internal/runtimeid/runtime.go) | 只接受可信编排记录，查不到精确的运行标识时拒绝匹配 |
| [Registry.Watch](../../internal/runtimeid/watch_linux.go) 与 [Inventory.RunContext](../../internal/source/source.go) | 在准入前固定进程身份，区分单次退出和公共监测故障，禁止旧回调影响后继运行 |
| [source.Source.Fetch](../../internal/source/source.go) | 合并本地边界和远端授权，交付完整快照。若引入新的来源，需在[命令入口](../../cmd/anf/main.go)接好监测和刷新流程 |
| [node.Lifetimes 与 Manager.Apply](../../internal/node/node.go) | 为每次运行关联独立生命周期，复用监听器前检查身份、授权和租期 |

[清单测试](../../internal/runtimeid/runtime_test.go)和[双运行映射测试](../../internal/source/source_test.go)使用不同运行时标签、相同 guest 地址验证查找与隔离。[进程退出测试](../../internal/runtimeid/watch_linux_test.go)在 Linux 上使用子进程，[迟到授权测试](../../internal/node/lifetime_test.go)检查已退出运行无法恢复。接入新的真实 VMM 仍需独立验证 TAP 独占、入口规则、进程回收和槽位交接。
