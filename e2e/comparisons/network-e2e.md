# 沙箱网络管控 E2E 用例与差异

[项目首页](../../README-zh_hans.md) · [历史样本 JSON](network-e2e.json) · [17 组验收场景](../../docs/development/requirements.md#验收场景) · [当前实现](../../docs/development/roadmap.md#实现进度) · [PR 测试](../../docs/development/testing.md)

**历史对照，2026-12-25。** 本文与样本数据保留取样时的实现差异和回归建议。后续已补充[存量连接选择性撤权](../../docs/development/testing.md#linux-接管与撤权验证记录)、[凭据注入和流式回显检查](../../docs/development/testing.md#验收范围)、[跨宿主重新授权](../../docs/development/testing.md#v2-双宿主生命周期验收)等验证。选型时请以[当前实现与限制](../../docs/development/roadmap.md#实现进度)和[后续复核](roadmap-e2e.md)为准。

**取样时建议优先补三类实机回归。** 第一，收紧同一沙箱的部分权限时，观察失权连接、仍获授权的连接和邻居连接。第二，暂停、恢复或复用槽位后，验证新运行没有继承旧权限。第三，平台新增禁区时，同时检查旧流、新连、解析结果和实际出口。现有双沙箱实验已经验证了大量稳定策略下的允许与拒绝，最需要追加的证据集中在**策略变化和运行身份变化的时刻**。

## 取样方法

2026-12-25 静态审阅三家项目的 88 个公开文件。下表记录测试代码的断言与证据限制。本次未运行上游套件，不据此认定其已通过。带条件的用例可能依赖专用节点、功能开关或配套目标。未触发条件、被跳过、实验结果不确定都不能算通过。

| 项目和固定版本 | 检索入口与适用范围 |
|---|---|
| [CubeSandbox bdba5535bc39](https://github.com/TencentCloud/CubeSandbox/tree/bdba5535bc397a8a46521450d732bd4036ab7f6c) | SDK 兼容套件、暂停恢复、全局出站、七层代理、网络指标。注意区分节点全局拒绝与沙箱规则。[网络策略说明](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/docs/guide/network-policy.md) |
| [OpenSandbox ed8ad962402c](https://github.com/opensandbox-group/OpenSandbox/tree/ed8ad962402ccd741ca5f2050742c902ccaba7cf) | Python、Go、Java 用例，Fast Sandbox 验证脚本，egress 和 ingress 组件。区分 Docker、Kubernetes、Fast Sandbox 和模拟网络空间。[架构说明](../../docs/comparisons/opensandbox.md) |
| E2B · [runtime d3dc195eefe4](https://github.com/e2b-dev/runtime/tree/d3dc195eefe49b7a2adff96baebe9099d4299399) · [E2B 3b5bddd7d9c4](https://github.com/e2b-dev/E2B/tree/3b5bddd7d9c47439c782a8e32d32eaf6b977c5d4) | runtime API 沙箱和入口代理、Linux 网络命名空间、SDK 测试。SDK 调试模式或环境能力不足时部分测试跳过。[公开规则](https://docs.e2b.dev/network/internet-access) |

**可直接借鉴的断言**

- **CubeSandbox**　[C021](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L159-L185) 与 [C022](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L193-L225) 分别要求已撤销的会话结束、仍被允许的会话保留。后者把观察期内未断开视为存活，建议再要求同一个连接收到新回执。[C040](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/global_egress/test_dataplane.py#L381-L391) 在运行中切换全局禁区，同时检查旧流、新连和解除后的恢复。
- **OpenSandbox**　[O009](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L606-L707) 和 [O012](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L755-L793) 将同一目标的三端口探测复制给对照沙箱，更新或暂停恢复后两组都复测。[O045](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/credential-bound.sh#L770-L797) 要求观察到同一 Pod 和源地址被新身份复用，未命中复用条件记为未执行。[O065](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-forward.sh#L426-L448)、[O091](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_quarantine_image.py#L489-L521) 提供进程退出和故障期间的阻断判据，证据限于组件环境。
- **E2B**　[E040](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L181-L247)–[E043](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L304-L358) 在同一运行中重置并连续执行 15 步更新。借鉴时同时复测旧目标和新目标。[E046](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L428-L478) 同时看 DNS 配置读回与实际应答。[E036](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L1136-L1174) 检查客户端结束写入后还能收到匹配的响应。受控目标应避免依赖公网可用性。

**如何读样本**　JSON 数组中的每条记录对应一个独立断言场景或一组紧密相关的参数。连续更新可拆成多条记录，多个 SDK 的相同断言可合并。按“证据层级”筛选“沙箱出站”，可以单独查看出站探测。只检查 API 回读、SDK 序列化、组件容器或请求构造的条目另列。编号前缀 C、O、E 分别对应 CubeSandbox、OpenSandbox、E2B。正文编号可直接打开对应源码，样本记录给出原测试名、代码位置及最相关的本地证据。场景数不等同于函数数、执行次数或覆盖率。未收录某类测试只代表这次抽样没有取到证据。

| 项目 | 沙箱出站 | 沙箱互访 | 入站与网关 | 管理与观测 | 控制面与 API | 组件与宿主 | 单元与 SDK | 文档示例 | 合计 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| CubeSandbox | 61 | 8 | 8 | 4 | 12 | 6 | 2 | 1 | 102 |
| OpenSandbox | 36 | 0 | 4 | 4 | 6 | 53 | 1 | 0 | 104 |
| E2B | 44 | 0 | 18 | 1 | 7 | 10 | 10 | 0 | 90 |
| 合计 | 141 | 8 | 30 | 9 | 25 | 69 | 13 | 1 | 296 |

**只看沙箱出站的 141 组**　按最主要的差异给每行一个归类。沙箱互访、入站和观测独立计数，凭据、解析和生命周期只在实际探测出站时计入。分类依据是源码中设计的步骤，不保证每个环境都执行到这些步骤。

| 沙箱出站 | 已有同类 | 部分覆盖 | 缺专项测试 | 语义不同 | 待补能力 | 已知偏差 | 合计 |
|---|---:|---:|---:|---:|---:|---:|---:|
| CubeSandbox | 6 | 16 | 3 | 27 | 8 | 1 | 61 |
| OpenSandbox | 4 | 16 | 1 | 3 | 12 | 0 | 36 |
| E2B | 7 | 13 | 1 | 17 | 6 | 0 | 44 |
| 合计 | 17 | 45 | 5 | 47 | 26 | 1 | 141 |

“已有同类”表示已有测试核对相同的核心结果。“部分覆盖”表示覆盖部分步骤或只在更低层验证。“缺专项测试”表示已有可用机制，未找到针对该边界的专门验证。“语义不同”表示应保留本项目的策略预期。“待补能力”包含需要编排方配合或尚未启用的按需能力。“已知偏差”表示现有行为与本项目目标不一致。多个案例可能对应同一缺口，表格不能换算成缺陷数或需求完成率。

### 现有机制缺少哪些专项测试

出站样本里有五组适合先补验证。下面给出适用于本项目的通过条件。并发解析与 TCP 半关闭可以先做无特权回归，入口接管与故障窗口还需要隔离环境。

| 参考案例 | 可复用的本地机制 | 本项目新增断言 |
|---|---|---|
| [C017](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_dns_concurrent_af_unspec.py#L134-L190) 并发双栈解析 | [网关 DNS](../../internal/proxy/dns_test.go) | 同名串行、并行 A 和 AAAA 交错查询。获准 A 返回合法地址，AAAA 空答，未获准名拒绝，不发生跨请求串答 |
| [C036](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/global_egress/test_dataplane.py#L214-L224) 端口集合扩展 | [CIDR 和端口](../../internal/policy/policy_test.go) | 多端口白名单新增末项，只改变该端口的通断。撤销后再测相邻端口。八个端口是上游样本取值，不能推出本项目容量上限 |
| [C047](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/global_egress/test_dataplane.py#L615-L621) DNS 与业务规则共存 | [网关例外](../../internal/ingress/slot_test.go) | 大量业务规则切换时，网关 UDP 和 TCP 53 均只回答获准名称，未获准的相邻端口保持拒绝 |
| [O041](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/credential-bound.sh#L665-L677) 出口组件重启 | [默认拒绝入口](../../internal/ingress/rules.go) | 重启前、重启期间和恢复后持续探测。就绪前不直转，恢复后两台 VM 只获得各自有效授权，记录故障期间邻居是否中断 |
| [E036](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L1136-L1174) TCP 半关闭 | [relay](../../internal/proxy/gateway.go#L276-L293) | 在授权的合成 TCP 端口，客户端关闭写方向，目标读到 EOF 后才回包。客户端须收到完整响应，不能提前断开 |

### 哪些期望不能照搬

| 争议点 | 上游样本 | AgentNetFence 应坚持的判据 |
|---|---|---|
| 默认与冲突 | [E010](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L307-L327) 空列表仍可连，[E012](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L355-L378) 同一用户地址规则中允许优先。[O010](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L709-L728)、[O011](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L731-L753) 在 Fast Sandbox 中验证 IP 和端口拒绝的优先级。[C033](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/global_egress/test_dataplane.py#L135-L167) 检查节点全局拒绝 | 有效运行的空业务授权拒绝。平台禁区优先。域名已获准，若原始目标或可信解析候选命中禁区，整次访问拒绝且业务零拨号。E2B 的用户允许项不能解读为覆盖平台禁区 |
| 域名和 IP | [C015](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_dns_allow.py#L137-L157) 允许解析后按学习到的地址控制连接，[C095](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/CubeNet/cubevs/port_rules_test.go#L377-L398) 只检查同址冲突时的内核表。[E023](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L687-L712) 的域名与 IP 组合没有验证同址冲突 | 精确域名独立授权。DNS 成功不放开裸 IP。明确允许 IP 加 TCP 443 后会透传该端口的其他站点。撤掉该许可后重新连接须按域名复核 |
| 拒绝证据 | [C023](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L233-L253) 用字符串包含判断解析成功，未严格区分失败标记。[O056](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-nft.sh#L115-L120) 只检查 HTTPS 请求失败。[E015](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L437-L501) 缺少可用性对照 | 核对 DNS 响应码、受控服务可达性、网关决定和目标零到达。一次连接失败不能证明具体协议被策略拦截 |
| 生命周期 | [O018](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L258-L320) 以快照时点的策略恢复，[C026](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L344-L366) 验证克隆继承更新后的策略，[E044](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L391) 复测最近一次热更新 | 快照记录用于核对历史。新运行按当前有效授权重新绑定。期间已撤销的目标不能因恢复旧快照而重新开放 |
| TLS 与凭据 | [C051](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194)、[E049](https://github.com/e2b-dev/E2B/blob/3b5bddd7d9c47439c782a8e32d32eaf6b977c5d4/packages/js-sdk/tests/sandbox/network.test.ts#L198-L258) 的回显证明请求注入。[O077](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-fast-sandbox.sh#L1286-L1298) 检查一个响应头和签名值。[O085](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_live_vault_image.py#L631-L664) 在组件中核对其他规则变更时同一 socket 可复用 | 当前只有合成钩子测试。另行定义请求范围、响应头、Set-Cookie、新令牌、正文和流式响应契约。路径和方法继续由业务方鉴权 |
| 非目标协议 | [C009](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_port_scoped_allow.py#L177-L181)、[C010](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_port_scoped_allow.py#L184-L190) 有 UDP 和 ICMP 正例，[C101](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/CubeEgress/tests/websocket_test.sh#L1-L96) 有 WebSocket 组件正例 | 业务 UDP、ICMP 与域名代理的协议升级仍拒绝。额外验证这些拒绝不影响允许的 DNS 和显式 TCP 授权 |

## AgentNetFence 的现有证据

| 证据 | 观察范围 | 能说明什么 |
|---|---|---|
| [双沙箱矩阵](../lab/policy-matrix/plan.py) · [用例生成与复核](../lab/policy-matrix/README.md) | 2026-12-24，Linux ARM64、Firecracker 1.19.0，第 45 版快照。两台 guest 共用相同的源 IPv4 和 MAC，各有独立 TAP 和网络命名空间 | 43 个场景各执行两次。允许 26 次，含 8 次 DNS 和 18 次业务通信。拒绝 60 次，含 12 次 DNS 和 48 次业务通信。86 条符合预期 |
| [长连接实验](../lab/protocol_check.py) · [报文实验](../lab/datagram_check.py) | 2026-12-23 双实例，两轮历史实验合计。对照原连接、在途响应、重连与邻居 | A 变更时观察到 14/14 条旧连接断开，其中 6 条仍获授权。未变更的 B 保留 12/12 条。此处的断开符合当时实现，但未达到 T06 的保留要求 |
| [策略切换计划](../lab/check.py) · [代理回放](../../internal/proxy/lab_matrix_test.go) | 同一组 53 个向量分为基线 34、撤销 7、恢复 2、追加四层授权 6、还原 4。PR 逐项执行 CLI 演算及内存代理 | 核对判定、拨号及回执。两种检查共用输入，不能计为 106 个独立场景。逐版回放不能证明切换瞬间的连接行为 |
| [管理器](../../internal/node/node_test.go) · [续期](../../internal/node/renewal_test.go) · [进程退出](../../internal/node/lifetime_test.go) · [远程策略](../../cmd/anf/remote_test.go) | 管理器模拟监听，临时证书与回环 mTLS，另有 [Linux 子进程监测](../../internal/runtimeid/watch_linux_test.go) | 分别验证运行替换、故障关闭、续期、局部退出、远程受众和凭据。未串联真实控制面、VMM 及宿主入口 |

本次在临时副本上用 [audit.py](../lab/policy-matrix/audit.py) 离线复核历史通信，重建的 86 行结果与归档逐字节相同。A、B 用例和策略文件的摘要也与当时记录一致。历史实验与当前工作树分开计，不代表当前二进制已在 Linux 重跑。原始流量和实验凭据不随仓库分发。

**本次本地回归**　2026-12-25 在 macOS ARM64、Go 1.26.11、Python 3.14.3 上，从可分发文件副本执行 `python3 e2e/run.py`。53 次 CLI 判定、53 项代理回放及 55 个顶层 Go 测试通过，包含回环 mTLS。Linux pidfd 测试不适用，未新建 MicroVM 或向真实平台发送流量。

### 双沙箱用例索引

编号沿用 [plan.py](../lab/policy-matrix/plan.py)。I、E 是内网和公网的传输层及跨层对照，L、W 分别是内网名和公网名。下表中的 L/W 表示两套编号均有，例如 L/W25 指 L25 和 W25。

| 编号 | 核心判定 |
|---|---|
| I01–I02、E01–E02 | 允许指定 IP 和 TCP 端口。保持 IP 不变，更换未授权端口即拒绝。E01 额外核对 TLS 透传 |
| I04、E04 | 即使携带允许的域名，原始目标落在禁区也拒绝。另一运行的四层地址和站名不给当前运行授权 |
| I03、I05–I06、E03、E06–E07 | 业务 UDP、QUIC、HTTP/3 在 TAP 入口丢弃，区分客户端超时与入口丢包 |
| E05、L/W28 | 获准的 TCP 443 可以透传 h2。只获域名授权时，严格要求 h2 的握手失败 |
| L/W10–14 | 网关 DNS 在 UDP、TCP 53 上允许本运行的名称，拒绝另一运行的名称。额外以 UDP 验证子域不继承 |
| L/W20–24 | HTTP Host、HTTPS SNI 的正反例及未授权子域。内网两个站点使用同一个 IP |
| L/W25–27 | 放行的 SNI 与另一个允许的 Host 冲突、IP 形式 Host、没有有效域名 SNI 都拒绝 |
| L29–30 | 对同一获准站点放行 HTTPS POST 和 HTTP DELETE。路径和方法由服务自行鉴权 |

## 按本项目验收场景对照

T01–T17 沿用[需求文档](../../docs/development/requirements.md#验收场景)。下表按验收目标找缺口，[样本数据](network-e2e.json)则从上游场景定位本项目证据。每条记录只选一个主要验收组，T15、T17 仅有相邻能力的参考样本。一个案例可以涉及多项要求，某项里的一条正例不能代表整项达标。

| 验收组 | 上游可借鉴的断言 | 本项目已有证据 | 差异及应补的检查 |
|---|---|---|---|
| T01 入口与端口 | [C008](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_port_scoped_allow.py#L159-L174) 同址同端口跨协议，[O009](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L606-L707) 双沙箱同目标 | I01–02、E01–02、[入口规则渲染](../../internal/ingress/slot_test.go) | 增加宿主服务、相邻沙箱、未登记入口、代理设置改变后的同一组正反例。端口通还要验证目标确实是预期服务 |
| T02 四层与域名 | [C015](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_dns_allow.py#L137-L157) 地址学习，[E020](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L608-L631) 子域，[O011](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L731-L753) 原目标端口 | I04、L/W20–27、[grantip](../lab/check.py)、[优先级](../../internal/policy/policy_test.go) | 补 CIDR 边界、重叠授权撤销时的连接保留及预览对照。显式 TCP 443 覆盖共享 IP 上所有站点，域名授权不自动转换成 IP 授权 |
| T03 解析 | [C017](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_dns_concurrent_af_unspec.py#L134-L190) 并发查询，[E046](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L428-L478) 三态配置，[O101](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/pkg/dnsproxy/upstream_test.go#L161-L213) 拒绝后不再转发 | L/W10–14、[无效答案与 TCP 分帧](../../internal/proxy/dns_test.go)、[拒绝时零拨号](../../internal/proxy/gateway_test.go) | 实机补并发 A/AAAA、地址轮换、部分答案越界、无记录与超时。分域上游与同域切换仍待实现 |
| T04 协议边界 | [C101](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/CubeEgress/tests/websocket_test.sh#L1-L96) 升级，[O080](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_live_vault_image.py#L852-L891) 请求目标与 Host，[E024](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L716-L740) 直连 IP | L/W25–28、E05、I03/I05–06、E03/E06–07、[复用换站](../../internal/proxy/gateway_test.go) | 补真实入口的隧道和升级拒绝、IPv6、分片与非业务控制报文。保持网关 DNS 例外和业务 UDP 关闭 |
| T05 远程与租期 | [O070](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-fast-sandbox.sh#L599-L631) 重启重放，[E040](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L181-L247) 连续换版。样本未覆盖完整租约链 | [回环 mTLS](../../cmd/anf/remote_test.go)、[续期](../../internal/node/renewal_test.go)、[远程绑定](../../internal/source/source_test.go) | 补控制面到 guest 的连续流量、重启后旧版本、丢回执、失联与安全截止时间。目前远程获取失败会整组停服 |
| T06 局部撤权 | [C021](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L159-L185)、[C022](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L193-L225) 成对验证，[O085](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_live_vault_image.py#L631-L664) 复用原连接 | [变更和删除绑定](../../internal/node/node_test.go)、两轮长连接实验 | 已知差距。等价续租可以保留连接，实际规则变化会关闭整个变更绑定。需要在同一次变更里保留仍有效的连接 ID |
| T07 生命周期 | [C078](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_sandbox_to_sandbox.py#L815-L938) 地址复用，[O018](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L258-L320) 快照时点，[O045](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/credential-bound.sh#L770-L797) 新身份，[E044](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L391) 恢复 | [进程退出](../../internal/node/lifetime_test.go)、[槽位替换](../../internal/node/node_test.go) | 替换模拟绑定没有覆盖实际暂停、恢复、克隆和换主。复用时要求新运行、新策略、旧证书和旧回调失效 |
| T08 全局限制与故障 | [C040](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/global_egress/test_dataplane.py#L381-L391) 全局禁区，[O065](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-forward.sh#L426-L448) 退出阻断，[E075](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/orchestrator/pkg/sandbox/network/firewall_platform_deny_test.go#L61-L107) 零到达 | I04、[平台变更和加载失败](../../internal/node/node_test.go) | 补全局禁区命中现有长流、撤回限制、安装失败与恢复。当前全局变化可重建多个绑定，无效重载会停服，不承诺沿用旧策略 |
| T09 选路与证书 | [C054](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L335-L359) 证书签发者，[O079](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_live_vault_image.py#L823-L850) 原站与代理分别验信 | E01、L/W22、[独立 TLS、错误 SAN 和不可信 CA](../../internal/proxy/https_test.go) | 业务跳转逐跳检查、代发与直连切换、宿主换证还要端到端验证。控制面拒绝跳转不能替代业务验证 |
| T10 凭据范围 | [O043](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/credential-bound.sh#L703-L735) 轮换，[O077](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-fast-sandbox.sh#L1286-L1298) 响应清理，[E049](https://github.com/e2b-dev/E2B/blob/3b5bddd7d9c47439c782a8e32d32eaf6b977c5d4/packages/js-sdk/tests/sandbox/network.test.ts#L198-L258) 请求回显 | [测试钩子](../../internal/proxy/https_test.go)仅验证合成请求头与一个响应头 | 缺少真实交付链路。另验换租户、轮换、过期、错误和流式响应。删除一个响应头无法证明 Cookie、新令牌和正文安全 |
| T11 并发与审计 | [C088](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/network_metrics/network_metrics.py#L273-L521) 指标独立回收，[O060](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-webhook.sh#L112-L154) 拒绝上报，[E074](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/orchestrator/pkg/sandbox/network/firewall_udp_packet_test.go#L428-L490) 换版计数 | [版本日志](../../internal/node/logging_test.go)、[出口计数与回执](../lab/policy-matrix/verify.py)、长流邻居对照 | 补并发发布中撤权时延、吞吐、指标基数、拒绝原因、审计拥塞与相邻运行成功率 |
| T12 对外入站 | [C078](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_sandbox_to_sandbox.py#L815-L938) 旧路由不串租户，[O020](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/java/src/test/java/com/alibaba/opensandbox/e2e/SandboxSecureAccessE2ETest.java#L49-L122) 令牌，[E056](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/proxies/traffic_access_token_test.go#L211-L296) 鉴权后唤醒 | [ingress](../../internal/ingress/rules.go) 接管 guest 发出的流量 | 对外服务入口尚未实现。后续独立验证错误租户、端口、过期路由、恢复、换主和 WebSocket 旧会话 |
| T13 TCP 连续性 | [E034](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L1061-L1088) SSH 协商，[E036](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_out_test.go#L1136-L1174) 半关闭，[O033](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_credential_vault_e2e.py#L494-L534) 请求体边界 | [服务端先发测试](../../internal/proxy/gateway_test.go)、[中继半关闭逻辑](../../internal/proxy/gateway.go) | 半关闭已有实现，未找到“客户端结束写入后仍收到完整回复”的专门回归。另补分段首部、慢握手、资源耗尽期间撤权 |
| T14 模板与变更顺序 | [C014](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_template_network_merge.py#L212-L274) 模板合并，[O008](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_fsb_e2e.py#L530-L604) 分组删除，[E041](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L248-L277) 切换规则类型 | [快照校验](../../internal/node/node_test.go)、[运行归属](../../internal/runtimeid/runtime_test.go) | 当前接收最终快照。模板上限、申请合并、读写与暂停并发、迟到更新、失败回收与重新入池时序仍缺实机证据 |
| T15 扩展和试运行 | [C051](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194)、[O030](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/tests/python/tests/test_credential_vault_e2e.py#L232-L282) 注入正反例。没有等价的候选策略试运行证据 | [HTTP 代理](../../internal/proxy/http.go)、[模拟扩展](../../internal/proxy/https_test.go) | 尚无候选策略只观察、重复调用防护、故障降权和审计丢失的组合测试 |
| T16 出口失效 | [O061](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-forward.sh#L95-L173)、[O062](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/tests/smoke-forward.sh#L174-L192) 末跳与拒绝，[E087](https://github.com/e2b-dev/E2B/blob/3b5bddd7d9c47439c782a8e32d32eaf6b977c5d4/packages/js-sdk/tests/sandbox/egressProxy.test.ts#L56-L432) 只查代理参数 | [直连拨号和对端检查](../../internal/proxy/gateway.go)、[绑定续期与过期](../../internal/node/renewal_test.go) | 单次拨号不能证明末跳或通道寿命。实现受控出口后补路径失效、新旧通道、最后一跳与无直连回退 |
| T17 h2 与 gRPC | [O087](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/scripts/test_live_vault_image.py#L679-L697) 只涉及升级流。样本未见等价的 h2 跨站逐流矩阵 | E05、L/W28、[长流实验](../lab/protocol_check.py) | 四层透传 h2 和域名代理拒绝严格 h2 都有证据。逐流鉴权、独立取消、尾字段和 gRPC 尚无等价覆盖 |

## 建议增加的回归

表中 P0、P1 表示建议追加测试的先后顺序。功能需求优先级沿用原文。以下是拟议判据，不纳入已通过记录。上游相似场景只作为设计参考。

| 顺序 | 场景与前置条件 | 核心断言及失败判据 |
|---|---|---|
| P0 · T06 | A 保持两个不同授权的长连接，B 保持第三条。先只新增授权，再仅撤 A 的一项，最后移除覆盖站名的 TCP 443 | 新增授权不打断原连接。撤权后旧失权流停止、新连被拒，A 的保权流和 B 的连接 ID 不变。移除四层权限后旧透传必须断开，新连才可按域名重新检查。重连成功不能替代连接保留 |
| P0 · T07 | 暂停 A，期间收紧权限，再恢复或从旧快照创建 C。另一次让 C 实际复用 A 的槽位和地址 | 核对新运行与最新授权的绑定，旧流、旧路由、旧授权和迟到回调均不影响 C。B 正常。未观测到复用要标记未验证，不能报通过 |
| P0 · T08 | 对已获四层和域名授权的合成目标增加平台禁区，覆盖原始目的和可信解析两条路径，再提交无效版本、修复版本 | 已失权流停止，禁区内新请求无业务拨号和目标回执。无效版本不能造成直转。修复必须是更高版本且保留最新撤权。单独记录其他运行的中断范围 |
| P0 · T02/T03 | 分离两个运行的解析上下文，允许名称先返回合法地址，再混入禁区地址，最后恢复。并发发起 A/AAAA 和非授权名称查询 | 不授予结果 IP 任意端口。越界答案整组失败且业务零拨号，未授权名不访问上游。核对网关 DNS、直接 TCP、域名代理三组互不替代的结果 |
| P0 · T05/T14 | 用合成控制面下发真实运行的有限期快照，覆盖等价续租、乱序、失联、进程重启及重复发布 | 核对版本、租期、目标流量和管理回执。旧版不能复活权限，未通过校验时禁止扩权。分别记录当前整组停服和未来按故障范围隔离的表现 |
| P1 · T01/T04/T13 | 复用受控目标，增加 TCP 半关闭、服务端先发、分段首部和代理设置改变，另设显式拒绝的对照端口 | 半关闭后完整回包，反方向正常结束。拒绝对照没有目标连接。连接仍在握手时撤权应生效，不允许自动切换为直转 |
| P1 · T11 | 在上述流程中增加并发和目标侧计数，记录策略版本和运行标识 | 对齐版本生效、最后有效字节、旧流关闭与回执时间，报告分位延迟、吞吐、拒绝数、丢失记录与邻居成功率 |
| 按能力启用 · T09/T10/T12/T15–17 | 服务发布、受控代发、真实凭据、扩展试运行、逐流代理分别具备实现后，先在隔离环境用合成服务和凭据 | 各自建立正反对照。不能用出站代理代替入站鉴权，不能用请求注入成功代替响应清理，也不能用四层 h2 成功代替逐流授权 |

**取证要求**　先证明合成目标可达，再检查拒绝。对新建 TCP 连接要核对策略版本、运行、出口 SYN 和目标回执。对复用连接要比对原连接 ID、撤权前后的有效字节和应用回执。对 DNS 核对响应码和上游查询次数，对 UDP 核对入口丢包与出口计数。超时、目标故障或缺少观测都单列为未验证。普通 PR 运行无特权测试，涉及 TAP、真实进程归属与生命周期的试验需独立的授权环境。
