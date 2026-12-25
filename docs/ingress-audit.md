# 自动接管的入口复核与丢包计数

使用 [`anf serve --takeover`](../CLI.md#自动接管) 时，可信编排器须先隔离运行，独占新建网络命名空间和 TAP，确认接管就绪后再启动业务。每个槽位只对应一个运行。手动安装规则的模式由编排器负责复核，程序不采集下述内核计数。

## 接管后仍要核验什么

- [运行归属](../internal/runtimeid/owner.go)以本机同一次启动的清单为准。检查目标进程持有的全部 TUN/TAP 队列，连续两次观察须一致，随后与初次登记的描述符集合、设备名和网络命名空间核对。代理不长期持有复制的队列。编排器仍须禁止热插拔、其他进程共享设备以及就地交接，进程描述符扫描没有原子快照保证。
- [监听器](../internal/takeover/network_linux.go)交付前和存续期间均复核套接字所属命名空间、绑定设备、类型、透明模式、本地地址、端口及监听状态。运行退出、隔离或换代时已关闭的监听器退出检查，避免把正常关停误判为漂移。
- [内核状态](../internal/ingress/plan.go)包括接口、路由、标记规则和整套 nftables 规则。一次读取同时取得规则和计数，剥离匿名计数值后仍须匹配预期规则及顺序。缺失、格式错误、溢出或工具输出超过 1 MiB 都使检查失败。程序不会把漂移状态采纳为新基线。

激活前复核，运行中另有独立任务每 2 秒触发检查。检查耗时、调度和槽位数都会影响实际检测时延。已确认的 VMM 退出只撤销对应运行。无法确认归属、监听属性改变或内核复核失败时，动态节点隔离受影响的运行并关闭已有连接。本地清单模式整组停止，其他运行也会受影响。保留已装的防护规则，禁止自动直转或在原槽位盲目重装。编排器先隔离出错资源并核对归属，再按新槽位流程恢复。

## 如何看日志

[`kernel_drop`](../internal/takeover/drops.go) 事件写入标准错误，`vm`、`run`、`slot` 取自宿主清单，`slot` 为 `netns` 名。仅在累计值变化后上报，每槽位最多每 2 秒一条，不包含报文、域名或来源地址。示例只展示主要字段。

```json
{"event":"kernel_drop","vm":"a","run":"run-1","slot":"ns-a","counters":{"other_protocol":{"packets":2,"bytes":96}}}
```

[`counters`](../internal/ingress/counters.go) 按命中显式丢弃规则的原因累计 `packets` 和 `bytes`，全零类别省略。同一套规则存续期间可取相邻读数之差。不要跨槽位重建、计数清零或计数回退计算差值。

| 类别 | 核对项 |
| --- | --- |
| `identity` | 入接口、源 MAC 或源 IPv4 不符 |
| `non_ipv4` | 未获准的非 IPv4 帧或协议族，含 IPv6 |
| `options`、`fragments` | IPv4 首部长度异常、分片或保留标志 |
| `other_protocol` | 帧校验末尾拒绝的协议，含未经允许的 UDP |
| `destination` | 禁止的目的地址、本地地址或广播 |
| `prerouting`、`intercept` | 预路由兜底丢弃或透明接管未命中 |
| `input`、`forward`、`output` | 本地输入、转发或输出链的兜底丢弃 |

不统计网卡或其他内核路径提前丢弃的包，也不包含用户态策略拒绝。无日志不能证明没有流量。队列拥塞或写入失败时需同时核对 `audit_lost`。验证端到端阻断还需检查出口和合成目标回执。

## 验证范围

普通测试使用合成回读和可控时钟，不需要网络权限。

```sh
go test -count=1 -run 'Test(VerifiedDropCounters|DropCountersFailClosed|DropReportsArePerSlotAndBounded|ConcurrentDropReports|OwnerPinRetainsAssignment)' ./internal/ingress ./internal/takeover ./internal/runtimeid
```

仅在获授权、可销毁的独立 Linux 测试机按[隔离宿主接管测试](testing.md#隔离宿主接管测试)运行 `TestIsolatedTakeover`。[测试](../internal/takeover/isolated_linux_test.go)以两个独立命名空间内的合成 VMM 为对照。A 的网关 UDP 53 须收到测试数据，UDP 443 和 123、IPv4 分片与 IPv6 帧分别计入 A 的对应类别，B 不应出现同类增量。另分别注入 TCP 透明模式漂移和标记路由漂移并确认拒绝。该场景不执行外部解析，也无法覆盖真实 Firecracker 及跨机交接。
