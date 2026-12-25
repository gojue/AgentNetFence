# 路线图网络 E2E 复核

[路线图](../roadmap.md#todo) · [验收条件](../requirements.md#验收场景) · [原始逐项对照](network-e2e.csv) · [取样及上游版本](network-e2e.md#取样方法)

2026-12-25，按本轮工作区的测试源码复核。**UTM Ubuntu 的 Firecracker 实验已验证单运行暂停和恢复、重放拒绝、全局禁区增删、进程退出与同名槽位复用、直连与受控代发。** 另有[双宿主实机实验](../testing.md#v2-双宿主生命周期验收)验证两种 CA 模式的停机与恢复。跨物理机移交、故障瞬间的连续采样和生产压力下的安全时限仍需要独立证据。以下对照保留原始样本编号，未执行上游项目的测试，也不据此判定上游实现的效果。

## 本轮可复查的结果

在 UTM Ubuntu 的隔离实验中，[`lifecycle_check.py`](../../e2e/lab/lifecycle_check.py) 通过并恢复初始配置，留下 **3 条长连接、9 次新连、7 次 DNS 检查和 5 次升版**。详见[实验步骤](../../e2e/lab/README.md#双运行暂停恢复和全局禁区)。`results-lifecycle.json`、`guard.log`、`origin.jsonl` 和 `connections.jsonl` 保存在实验目录，复跑使用新证据。

- T05、T07、T14 的交叉检查覆盖 B 暂停、恢复和两次旧增量重放。脚本对照发布结果、重载前状态、激活日志和 `anf status`。B 的旧 HTTP 连接关闭。暂停后没有用户态监听器，拒绝证据包括该槽位透明接管链的丢包增量、目标零新增 SYN 和零回执。
- T06、T08 的交叉检查覆盖 A 的 6379 原连接。B 暂停和恢复期间，A 仍在同一目标连接上得到新回执。加入全局禁区后 A 和已恢复的 B 都失去对应旧连接。移除禁区后，两侧通过新连再次取得回执。实验中的显式解禁不代表异常回退可以丢弃禁区。
- T03 的检查区分正常 A 应答、跨运行名称 REFUSED 和目标越界 SERVFAIL。双沙箱实验使用实验域名表。双 DNS 上游的切换另由回环场景检查。

受管模式的两份实机结果独立于上述 5 次升版。

- T01、T07 的[自动接管和复用实验](../../e2e/lab/managed_check.py)已通过。A 退出时 B 的原连接继续得到新业务回执，迟到配置无法使原 A 重新生效。再用新 Firecracker 进程、新运行标识及原槽位和同名 TAP，确认原 6379 权限未被继承。新授权前拒绝、授权后允许，分别比对目标 SYN、应用回执和网关决策，详见 `results-managed.json`。B 的保权证据覆盖原 A 退出和迟到配置阶段。
- T09、T16 的[受控出口实验](../../e2e/lab/exit_check.py)已通过。替换后的 guest 分别经直连和受信本地代发访问合成 HTTPS 站点，核对实际对端、目标 SYN 和响应。代发不转送客体的请求 ID。路径未核准、方法未核准、代发进程停止这三种情况均返回 403 且目标没有新增 SYN，详见 `results-exits.json`。

[连续替换实验](../../e2e/lab/README.md#同运行连续替换授权)使用独立命令 `python3 lifecycle_check.py --incremental` 和 `results-incremental.json`。C022 要求只增加或收回 6380 时，同一条 6379 连接仍收到新的目标回执。E040 至 E042 比较单端口、双端口、CIDR、域名及组合授权，在清空后再次授权。每步核对原有目标和新增目标，B 的原 HTTP 连接也须持续可用。实测第 11 至 26 版全部安装，核对 2 条原连接、33 次端口新连、16 次 DNS 和 16 次 HTTP 探针，已恢复初始许可。

[满载实验](../pressure.md)三轮均拒绝第 5 条连接，撤销 A 的两条 HTTP 连接并保留两条原 TCP 连接。B 的 24 次交换均有目标回执。结果见 `results-pressure.json`。

在相同端口的[双地址对照](../../e2e/lab/paired_check.py)中又完成 9 次替换。两组 6379 分别观察目标 SYN，20 次新探针与 7 条长连接均通过。最后执行[网关异常退出](../../e2e/lab/outage_check.py)，故障期 3 次探测全部在内核丢弃，目标零新增 SYN、零请求回执。故障前后共 6 次正对照均成功。查看 `results-paired.json` 和 `results-outage.json`。

## 场景与测试

表中“本地逻辑”涵盖策略计算、模拟故障和内存连接。“回环”包括真实本机 TCP、UDP、TLS 或 Unix 套接字，合成证书和地址替身按行注明。“隔离内核”使用独占命名空间和合成 VMM。“双沙箱”指同一 UTM Ubuntu 宿主内的两台 Firecracker guest。**链接表示测试入口**，通过结果以[本轮验证](../testing.md#utm-ubuntu-双沙箱回归)和对应当次输出为准。普通 E2E 作业无法代替独立内核或双沙箱实验。

| 组 | 常规回归入口 | 可核对的行为与层级 | 仍缺证据或适用边界 |
| --- | --- | --- | --- |
| T01 | [TestOwnerPinRetainsAssignment](../../internal/runtimeid/owner_test.go)、[TestPreflightNeverChangesConflictingSlot](../../internal/ingress/plan_test.go)、[TestVerifyRejectsDriftWithoutReinstall](../../internal/ingress/plan_test.go)、[TestManagedReadbackBeforeActivation](../../internal/node/managed_test.go) | 本地逻辑验证入口冲突、归属固定与漂移。双沙箱的[基线](../../e2e/lab/check.py)交叉访问 6379、6380 和共享地址。 | 合成回显不能证明数据库鉴权。用户自设代理、同节点端口折返和不同客户端组合仍缺实测。 |
| T02 | [TestPreviewAgainstRoute](../../internal/policy/preview_test.go)、[TestPreviewMergedExclusions](../../internal/policy/preview_test.go)、[TestRolloutDiff](../../internal/node/rollout_test.go)、[TestSessionsSelectiveRevoke](../../internal/proxy/revoke_test.go) | 本地逻辑对比有效地址、排除网段及可达变化。内存连接核对重叠授权撤销后保留的窄规则。 | 预览使用提供的解析观测，无法取代部署时的接口、共享站点及实际对端。 |
| T03 | [TestResolverE2E](../../internal/resolver/resolver_test.go)、[TestResolverGatewayE2E](../../internal/proxy/resolver_test.go)、[TestResolverBinding](../../internal/node/delta_test.go)、[TestControlledDNSPreview](../../internal/node/scope_test.go) | 双回环上游记录查询次数，验证域内超时切换、截断重试、拒绝和混合地址。网关模拟业务拨号。双沙箱另有 DNS 应答检查。 | 仍需双沙箱并发更换上游和双栈答案，核对真实拨号。允许任意字节的端口可能承载 DoH。 |
| T04 | [TestHTTPSGateway](../../internal/proxy/https_test.go)、[TestHTTP2RejectCleartext](../../internal/proxy/http2_test.go)、[TestHTTPOnlyDomainAndEveryRequest](../../internal/proxy/gateway_test.go) | 本地逻辑和回环覆盖 SNI、Host、隧道及 h2c 拒绝。双沙箱[协议脚本](../../e2e/lab/protocol_check.py)区分四层 h2 与站点代理，[数据报脚本](../../e2e/lab/datagram_check.py)检查 UDP、QUIC、HTTP/3。 | IPv6 和分片另有隔离内核帧注入。未在双沙箱验证 ECH、DoT 专项或任意 TLS 变体。 |
| T05 | [TestPolicyServerE2E](../../internal/authority/server_test.go)、[TestLeaseHandoff](../../internal/authority/schedule_test.go)、[TestPollRecovery](../../cmd/anf/loop_test.go)、[TestOfflineDeadline](../../internal/node/lifecycle_test.go)、[TestRenewalPreservesOnlyEquivalentLiveGrant](../../internal/node/renewal_test.go) | 回环 mTLS 核验错误受众和旧主读取，本地逻辑验证失联期限、续租与版本。双沙箱验证重复增量失败且快照未变。 | 还需跨节点断网、回执丢失、管理服务和宿主同时重启的组合。 |
| T06 | [TestSessionsSelectiveRevoke](../../internal/proxy/revoke_test.go)、[TestSessionsHTTPRevokesMixedAnswerInFlight](../../internal/proxy/revoke_test.go)、[TestSelectiveReload](../../internal/node/selective_test.go)、[TestRelayAuditOnRevocation](../../internal/proxy/trace_test.go) | 内存连接验证 A 关 8 留 6、B 留 12，旧透传不继承域名许可。双沙箱核对保权连接 ID 和撤权后的关闭回执。C022 另有纯扩权和收紧检查。 | 已测同 IP 双端口和双 IP 同端口。删除后重建不能只测新连接。 |
| T07 | [TestCheckpointLifecycle](../../internal/node/lifecycle_test.go)、[TestCleanupQuarantine](../../internal/node/lifecycle_test.go)、[TestTrustMonitor](../../internal/node/trust_test.go)、[TestProcessExitRetiresOnlyItsRun](../../internal/node/lifetime_test.go) | 本地逻辑覆盖预热、退役、清理隔离、证书到期和撤销。双沙箱验证策略暂停与恢复，独立实机实验验证新进程复用同名槽位时旧权限失效。 | [独立实验](../../e2e/lab/cluster/README.md)已完成两台独立 UTM 宿主的磁盘与内存恢复。跨物理机写入隔离和云端移交待验证。 |
| T08 | [TestAcceptFailureIsolation](../../internal/node/isolation_test.go)、[TestIsolatedListenerRecovery](../../internal/node/isolation_test.go)、[TestCheckpointFailure](../../internal/node/lifecycle_test.go)、[TestDriftStopsServing](../../cmd/anf/takeover_test.go) | 本地逻辑注入监听与持久化故障。双沙箱核对全局禁区变化对原连接、新连和解析结果的影响。 | 分别验证整组停服和单槽隔离。已测异常退出前、停机中和恢复后的新连。尚未连续采样进程交接瞬间。 |
| T09 | [TestIssuerTrustHandoffE2E](../../internal/issuer/trust_handoff_test.go)、[TestEnvironmentException](../../internal/node/scope_test.go)、[TestEnvironmentRejectsEscalation](../../internal/node/scope_test.go)、[TestExitAdmission](../../internal/egress/route_test.go)、[TestExitE2E](../../internal/egress/route_test.go)、[TestTrustRotationAndKeyIdentity](../../internal/issuer/trust_test.go) | 本地逻辑验证精确任务例外和凭证轮换。回环 Unix 代发、TLS 源站和重定向测试使用模拟对端地址。 | 两种信任模式通过 8 次握手和四组模拟换主。未验证生产 NAT、外部代理链、真实跨物理机恢复或生产应用缓存。无受信末跳证明的中转不能视为已覆盖。 |
| T10 | [TestManagedCredentialBoundary](../../internal/proxy/services_test.go)、[TestManagedResponseContract](../../internal/proxy/services_test.go)、[TestManagedTLS](../../internal/proxy/services_test.go)、[TestManagedServiceRejectsMismatch](../../internal/node/services_test.go)、[TestManagedSSETLS](../../internal/proxy/sse_tls_test.go)、[TestManagedSSEEcho](../../internal/proxy/sse_test.go) | 合成凭据验证运行、站点、范围、时效、轮换和伪造头。回环源站分别返回合规与含凭据的应答。SSE 首个安全事件在源站结束前送达，跨事件回显被拦截。 | 仅核对已登记的响应约定。拒绝压缩、未登记的流式响应和重定向，不承诺通用清理或接入真实凭据库。 |
| T11 | [TestManagerAuditPressure](../../internal/node/audit_load_test.go)、[TestRevocationUnderAuditLoad](../../internal/proxy/trace_test.go)、[TestControlQueuePriorityAndLoss](../../internal/logging/queue_test.go)、[TestDropReportsArePerSlotAndBounded](../../internal/takeover/drops_test.go) | 本地逻辑覆盖拥塞撤权、管理事件优先级、记录丢失和分槽限速。双沙箱满载三轮均通过。T10 回环用例另查合成标记没有进入审计日志。 | 缺生产负载分位延迟、真实吞吐、标签基数及整套宿主日志的脱敏核验。 |
| T12 | [TestPublicationE2E](../../internal/publication/server_test.go)、[TestIngressRequiresConfiguration](../../cmd/anf-ingress/main_test.go) | 回环使用真实 mTLS、两个 WebSocket 应用和一个 TCP 邻居。验证跨租户拒绝、端口禁区、换主、撤权、期限和重放。 | 独立 SNI 入口依赖受信清单。头部令牌、自动唤醒、Host 改写和租户间公网路由不是等价功能。 |
| T13 | [TestRelayHalfClose](../../internal/proxy/relay_halfclose_test.go)、[TestFragmentedTLSAndHTTP](../../internal/proxy/limits_test.go)、[TestHandshakeInputAndTimeout](../../internal/proxy/limits_test.go)、[TestRevocationUnderHandshakeLoad](../../internal/proxy/limits_test.go)、[TestAcceptBackoffAndRevocation](../../internal/node/isolation_test.go) | 回环使用 TCP 服务端先发和客户端半关闭，核对完整回复。内存连接检查读头分段、握手超限和带负载撤权。 | 仍需真实 SSH 或数据库协议、大体积传输、宿主文件描述符耗尽及邻居资源余量验证。 |
| T14 | [TestDeltaPublication](../../internal/node/delta_test.go)、[TestSharedCatalog](../../internal/node/shared_catalog_test.go)、[TestSharedCatalogRejections](../../internal/node/shared_catalog_test.go)、[TestCatalogRetirement](../../internal/node/shared_catalog_test.go)、[TestRolloutBatch](../../internal/node/rollout_test.go)、[TestTemplateReload](../../internal/node/templates_test.go) | 本地文件和内存连接检查并发写入、错误基线、共享模板边界、旧刷新、退订和中间批次。双沙箱对每次替换回读状态并探测 TCP、DNS 和 HTTP。 | E040 验证同 IP 双端口、双 IP 同端口，上游使用两个 HTTPS 端点。E041 切换网段验证同一地址的匹配与不匹配。E042 按本项目语义清空后全拒绝。还缺调度器并发回收与取消。 |
| T15 | [TestCandidateTrial](../../internal/node/rollout_test.go)、[TestRolloutCLI](../../cmd/anf/rollout_test.go)、[TestManagedCheck](../../internal/proxy/services_test.go)、[TestManagedTLS](../../internal/proxy/services_test.go)、[TestAuditSinkFailure](../../internal/logging/queue_test.go) | 本地候选演算复用观测输入。独立检查超时、异常、非法改写、直接应答、单次调用与审计失败，回环验证冒用字段清理。 | 没有同一条生产请求同时遇到试运行、扩展故障和上报阻塞的端到端证据。 |
| T16 | [TestExitReload](../../internal/node/exit_test.go)、[TestExitAdmission](../../internal/egress/route_test.go)、[TestExitE2E](../../internal/egress/route_test.go)、[TestPeerBoundaryAndAudit](../../internal/proxy/trace_test.go) | 内存连接确认选路变化只撤销受影响运行。回环验证错误运行、越界跳转和对端不符。实机验证直连和本地代发，核对路径、方法及代发失效时无直连回退。 | 仅回环测试使用地址适配器。实机仍为单宿主本地出口，缺多出口切断、复用与重连期间的末跳流量证据。 |
| T17 | [TestHTTP2Streams](../../internal/proxy/http2_test.go)、[TestHTTP2Revocation](../../internal/proxy/http2_test.go)、[TestHTTP2UpstreamALPN](../../internal/proxy/http2_test.go)、[TestManagedTLS](../../internal/proxy/services_test.go) | 双端回环 TLS 检查同一 h2 连接的跨站拒绝、单流取消、整组撤权、逐流合成标记、gRPC 尾字段和上游协商失败。 | 透明原目标和解析地址由测试提供。gRPC 使用固定消息帧。双沙箱四层 h2 透传不能证明逐流授权。 |

[隔离内核测试](../../internal/takeover/isolated_linux_test.go)单独使用 `anf_isolated` 构建标签，覆盖同名 TAP 归属、监听属性漂移、丢包归属和路由漂移。真实 Firecracker 的复用结果另以 PID 和启动时刻、原槽位、不同运行标识、旧主状态、先拒后许的 SYN 与目标回执取证。

## 逐项归类

原始 296 条来自 CubeSandbox 102 条、OpenSandbox 104 条和 E2B 90 条。原表证据层级包括沙箱出站 141 条、组件与宿主 69 条、入站与网关 30 条、控制面与 API 25 条、单元与 SDK 13 条、管理与观测 9 条、沙箱互访 8 条和文档示例 1 条。比较访问条件时保留原表的“上游断言与证据限制”，不能将 SDK 参数检查计作真实数据面验证。

每个编号只计入原 CSV 的一个主组。按列次序阅读，查看上表同一组的测试入口和边界。

- **原同类**沿用 17 条已有同类断言，**原异义**保留 70 条原来标记为语义不同的样本。这两列不重复安排开发。例如默认开放、通配域名、DNS 学习自动放行 IP、业务 UDP 和 ICMP 授权都不适用于这里的默认拒绝模型。
- 对其余 209 条重新对照。**关键断言**表示本项目已有具体测试核对该场景的关键行为，层级见上表。**部分相关**表示有相近路径，但隔离对象、协议、条件或观测方式仍有差别。**缺专项**表示缺少对应专项测试，或相关产品能力未提供。后两列均不能记为已通过。
- T15 与 T17 在原表没有主分组样本。T15 可借鉴 C051、O030 的身份检查。T17 可参考 O087 的长会话观察方式，HTTP 101 升级不等同于 HTTP/2 并发流。此处仅作交叉引用，不重复计数。

| 主组 | 原同类 | 原异义 | 关键断言 | 部分相关 | 缺专项 |
| --- | --- | --- | --- | --- | --- |
| T01 | O004 O009 | C003 C068 C069 C070 O017 O025 O026 E001 E002 | C008 | C002 C006 C007 C011 E004 O063 | C036 C073 C074 C075 E079 |
| T02 | C001 O001 O039 E005 E014 E018 E020 E023 E030 | C005 C012 C016 C056 C057 C061 C062 C095 C102 O011 O055 O057 E006 E010 E011 E012 E016 E017 E019 E021 E081 | E022 | C004 E007 E008 E013 E015 E076 O010 O072 | — |
| T03 | — | C015 C024 C025 C041 C044 C046 O013 O052 O099 O100 E026 E027 E028 E031 E032 E046 | O054 O101 E033 | C023 C042 C043 C048 O051 O053 | C017 C047 O073 |
| T04 | C055 E024 | C009 C010 C039 C052 C053 C063 C064 C065 C097 C101 O087 E073 | O080 | O024 | O056 O081 |
| T05 | — | — | C096 O070 E037 | C098 O006 O048 O097 O098 | O069 |
| T06 | C019 C021 | E071 | C022 C099 O085 | O023 O082 | O084 |
| T07 | — | — | C028 O012 E025 | C030 C031 C032 C078 E003 E009 E029 E044 E045 E077 O019 O045 O047 O066 O068 | C026 C027 C045 O016 O018 O022 E048 |
| T08 | — | C035 C037 O089 | C034 C038 C040 O102 | C033 C093 E075 O014 O059 O064 O067 | O041 O065 O074 O091 E078 |
| T09 | C054 | — | O071 O079 O090 | E084 E086 O035 O038 O040 | O050 |
| T10 | — | C059 C060 | O077 O043 | C051 C058 E049 O027 O030 O032 O037 O042 O044 O076 O083 O094 O095 | O028 O029 O031 O034 O036 O078 O092 O093 O096 E089 |
| T11 | — | — | O046 | C088 C089 C092 E074 E088 | C090 O060 |
| T12 | — | — | E055 E061 E062 E063 | C071 C072 C076 C077 C079 C080 C081 E050 E052 E053 E054 E072 E090 O015 O020 O103 | C082 C083 C084 C085 C086 C087 O021 E051 E056 E057 E058 E059 E060 E064 E065 E066 E067 E068 E069 E070 E080 |
| T13 | — | — | E036 | E034 E035 O033 O104 | — |
| T14 | C018 | C049 C050 C066 C067 O003 E043 | C094 E040 E041 E042 E082 | C013 C014 C020 C029 C091 E038 E039 E047 O002 O005 O007 O008 O058 O086 O088 | O049 C100 |
| T15 | — | — | — | — | — |
| T16 | — | — | O061 | E083 E087 O062 O075 | E085 |
| T17 | — | — | — | — | — |

## 复核后仍需安排的验证

1. **先核实是否出现越权窗口。** 对 O065、O074、O091、E078，在有正对照的隔离宿主持续发送带 ID 的请求，按进程退出、监听失效和恢复时刻切分，核对每段内核计数、目标 SYN 和回执。C078、O045、O068 已有同槽换代的实机对照，仍分别缺旧路由内容隔离、凭据不继承、解绑前后的 DNS 及规则清理证据。跨机移交还须核对两个宿主旧主失权与新主开始服务的先后次序。
2. **再补同名绑定和多解析器的边界。** C022、E040 已覆盖同端口的两个目标地址，两个地址由同一合成进程监听。O084 删除后重新创建同名绑定，旧连接不能继续使用。C017 的串行和并发查询还需配合双沙箱、分区解析器与受控越界应答。
3. **上线前按启用范围补组合场景。** T10、T15、T17 用合成凭据验证在线检查故障、并发取消和响应泄露。T11、T13 对齐有效字节、关闭、目标回执和审计丢失，报告延迟分布与邻居成功率。T12 的头部令牌、自动唤醒和 Host 模板，以及 O031 的任意位置占位符替换，不属于当前接口。没有新增产品需求时不照搬这些测试。

## 如何防止漏映射

在 UTM Ubuntu 的仓库根目录执行 `python3 e2e/coverage.py`，再按[常规回归](../testing.md)执行 `python3 e2e/run.py`。前者仅校验原始样本、唯一分组、保留分类及测试声明。[检查器](../../e2e/coverage.py)也接受当前轮 Go 测试通过集合，按完整包名和测试名拒绝未通过的映射项。检查器不启动网络服务，不运行外部项目，不把表格完整性换算成测试通过率。
