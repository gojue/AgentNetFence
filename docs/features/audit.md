# 业务审计与内核丢包排查

[命令行指南](../../CLI.md) · [授权顺序](policy.md) · [集成测试](../development/testing.md)

排查一次请求时，先判断流量到达了哪一层。

- 有代理决策时，按[请求和响应](#从决策找到响应)关联同一次操作，查看[拒绝原因](#从拒绝日志定位原因)。策略更新后断流，另查[撤权记录和日志丢失](#核对撤权与丢失)。
- 自动接管后未见代理决策时，检查[入口归属、规则漂移和内核丢包](#自动接管的入口复核与丢包计数)。同一槽位可能同时有多个请求，累计丢包数不能归因到某一次请求。

## 从决策找到响应

`anf serve` 将数据面审计事件按 JSON 行写入标准错误。用 `audit_session` 和 `connection_id` 追踪同一连接，加上 `request_id` 区分复用连接内的 HTTP 请求或 DNS 查询。每个 UDP 查询按一次独立处理编号。编号由宿主分配，不采信客户端提供的追踪头。进程重启后使用新的 `audit_session`。

- `vm`、`run`、`installed` 表示宿主选定的运行和处理该事件的策略版本。同一连接复用时，下一请求的版本可以更新。等价续租和只修改其他运行时，保留的处理器版本可能小于最近安装的快照版本。
- `original` 为入口观察到的目的地址，`target` 为准备拨号的字面地址，`peer` 来自套接字实际对端。发生地址转换、再代理或额外转发时，该记录只能证明宿主看到的这一跳。外部中转的最终目标需要由受托末跳独立核验。
- `basis` 区分四层授权、HTTP 或 HTTPS 站名检查、受控 DNS 和默认拒绝。`exact_http` 和 `exact_https` 标识按站名检查的代理路径，授权规则可以是精确名或通配符。`event` 给出具体判定。例如 `api_denied` 对应 `API_NOT_ALLOWED`。
- `dial` 的 `none` 表示此步骤没有业务拨号，`failed` 表示拨号失败，`peer_rejected` 表示连接后核验失败，`verified` 表示对端地址与授权相符。证书验签还可单独失败。

| 日志 `msg` | 可以核实的事实 |
|---|---|
| `decision` | `relay` 表示四层中继已连到核准对端。`domain_forward` 表示代理完成请求检查，准备提交给上游。原有 `port` 字段只用于这类决策 |
| `http response` | `upstream_headers` 表示收到上游响应头，`status` 为状态码。代理自行拒绝的响应记录在对应决策中，`response` 为 `gateway` |
| `dns decision` | 本地 DNS 处理结果和可用的 `rcode`。网关生成答复并不保证报文已送达，带宽或撤权仍可阻止发送 |
| `flow closed` | 每次处理结束的 `lifetime_us`。四层中继的 `sent` 与 `received` 分别是向上游和向 guest 成功复制的字节数。存在上游返回字节时 `response` 为 `upstream` |
| `source refused` | `assigned=false` 标明入口身份不符。运行字段仅标识预期槽位归属，未向未知发送者分配权限 |
| `kernel drops` | 自动接管时按槽位采集的[内核丢包计数](#如何看日志)。入口丢弃发生在代理接入之前 |

受管 SSE 的同一 `request_id` 可以先出现 `upstream_headers`，再出现 `managed_response_denied`。这表示响应头已通过，随后流被中断。客户端可能已收到部分安全事件。

日志不含正文、请求路径、查询串、密钥或原始头部。站名默认关闭。地址、运行标识与时间仍需限制访问。只有目标端回执才能证明目标实际处理了请求。HTTP 响应头和复制字节数均无法证明写操作已经提交。

## 从拒绝日志定位原因

建议先查 `action`、`reason_code` 和 `stage`，再用 `audit_session`、`connection_id`、`request_id` 查上下文。旧版 `event` 保留兼容。例如 `tls_denied` 可能表示站名未获准，也可能表示客户端在 TLS 握手中断开。后者并不能证明策略阻断。握手超限另记 `tls_limit`。

| action | 常见 reason_code | stage | 含义 |
|---|---|---|---|
| deny | DEFAULT_DENY | route | 原始目标未获转发授权。四层检查在读取应用数据前结束，此时无站名 |
| deny | DOMAIN_NOT_ALLOWED、SNI_INVALID | tls_sni | 未授权或无效的 SNI |
| deny | DOMAIN_NOT_ALLOWED、SNI_HOST_MISMATCH、AUTHORITY_INVALID | http_host | 站点未获准、Host 与 SNI 不符或域名与端口格式错误 |
| deny | API_NOT_ALLOWED | http_request | 方法、路径或改写头未通过 API 规则校验 |
| deny | SERVICE_CHECK_DENIED、CREDENTIAL_DENIED | service、credential | 受管服务检查或凭据校验未通过 |
| deny | RESPONSE_REJECTED | http_response | [受管响应](credentials.md)未通过检查。密钥回显和响应格式不符都可能触发 |
| deny | DNS_NOT_ALLOWED | dns_query | 本地 DNS 未授权，或不支持该查询类别或类型 |
| deny | DNS_ADDRESS_DENIED | resolution | 解析候选不符合地址边界 |
| error | DNS_UPSTREAM_REFUSED、DNS_TIMEOUT、DNS_FAILURE | resolution | 上游 DNS 拒绝、超时或查询失败 |
| error | TLS_HANDSHAKE_FAILED、CERT_SIGN_FAILED | tls_handshake、tls_sign | guest 侧握手失败或网关无法签发证书 |
| error | CERT_VERIFY_FAILED、UPSTREAM_HANDSHAKE_FAILED | upstream_tls | 原站证书校验失败或其他上游握手失败，此时 `dial` 可能已是 `verified` |
| deny | QUOTA_EXCEEDED | budget | 连接、解析、握手、请求或流量超限，可由 `event` 细分 |
| revoke | POLICY_REVOKED、POLICY_EXPIRED | revocation、lease | 在策略变更中撤权，或该运行租约到期 |
| allow | TCP_ALLOWED、DOMAIN_ALLOWED、DNS_ANSWER | route、http_forward、dns_query | 当前阶段允许，仍须结合响应和目标回执核实交付 |
| observe | FLOW_CLOSED、UPSTREAM_HEADERS、KERNEL_DROP_COUNTERS | flow、http_response、ingress | 关闭、响应头或内核计数，仅作为关联证据 |

[字段映射](../../internal/logging/outcome.go)只记录预定义原因，不输出来自 TLS、DNS 或其他依赖的原始报错。已分派流量的 `policy_id` 优先使用绑定提供的策略编号。缺省时用 `local-` 加去除租期字段后绑定内容的 SHA-256 十六进制摘要。该编号标识绑定，不精确定位某一条重叠规则，也不包含全部平台禁区。核查时须结合 `installed` 和相应版本的完整快照。配置了节点名和租户时还会输出 `node_id`、`tenant_id`。入口身份不明、内核丢弃及超出连接准入预算的事件没有完整的流量上下文。

### 按需记录站名

启动 `anf serve` 时用 `--audit-domain` 选择本机记录方式。远端授权不能改变该开关。只记录能按域名规范化的值，统一转成小写并去掉末尾的根点。无法验证的原始 Host、SNI、含端口的非法输入或 URL 不写入日志。

| 模式 | 输出 |
|---|---|
| `off` | 默认省略名称和摘要 |
| `sha256` | `domain_sha256` 和 `sni_sha256` 为规范化名称的 SHA-256 小写十六进制摘要。常见域名可以按字典比对，摘要仍属受限数据 |
| `plain` | 明文 `domain` 和 `sni`，适合使用合成数据的隔离实验。真实业务如需启用，应限制访问和保留时间 |

`domain` 来自受控 DNS 查询、HTTP Host、HTTP/2 的 `:authority` 或 TLS 握手时的 SNI。可用时另记 `sni`，用于交叉检查。四层透传不解析请求内容。启用站名记录不改变判定顺序，也不会从 IP 反查域名。

以下命令在当前实验目录从标准错误的 JSON 行副本中筛选策略拒绝、依赖错误和撤权事件。

```sh
jq -c 'select(.action == "deny" or .action == "error" or .action == "revoke") |
  {time,vm,run,policy_id,installed,event,action,stage,reason_code,domain,sni,domain_sha256,sni_sha256,original,peer}' guard.log
```

## 核对撤权与丢失

1. 查找同一连接的 `flow closed`。若 `event=revoked`，`drain_us` 表示该流从标记失权到处理结束的耗时，包含待调度、待握手或待解析任务。已被撤销的排队连接可能没有任何拨号记录。
2. 查找管理面的 `revocation complete`。其中 `generation` 对应新快照，`revoked` 是已取消并完成清理的流数，`retained` 只统计参与此次复核且判定可保留的流。`elapsed_us` 覆盖该次复核、清理和安装，不能代表端到端时延或最后一笔业务写入的时间。
3. 核对 `snapshot active`、运行状态回读和邻居连接的后续响应。比较事件时间和版本。两类日志分别排队，文件行顺序可能与实际发生顺序不同。

`serve` 的[审计队列](../../internal/logging/queue.go)为数据面预留 1024 条记录，为管理面预留 64 行完整 JSON。入队不等待空位。一个消费协程串行写标准错误，每次写完优先取已排队的管理日志。管理回执不能打断正在进行的写入。标准错误阻塞时撤权仍可执行，关闭队列只等到调用方设定的期限。超时退出可能丢失尚未写出的记录。

队满或写入失败时累计丢失数。消费端按一秒间隔及关闭时尝试用 `event=audit_lost` 报告两类日志合计的增量 `lost` 和累计值 `lost_total`。其中管理日志的累计丢失数为 `control_lost_total`。运行状态中的 `audit_lost` 反映采样时的合计值。持续阻塞或写入失败可能连告警也无法送达。主动限频的超额日志不计入该数值。出现丢失时，相关区间的证据视为不完整。

[队列测试](../../internal/logging/queue_test.go)覆盖共享输出阻塞、两类队列同时饱和、优先顺序、写入失败和并发关停。[并发测试](../../internal/node/audit_load_test.go)在节点 TCP 预算用尽、审计输出阻塞且管理回执仍可写时验证选择性撤权。[代理测试](../../internal/proxy/trace_test.go)另覆盖不符对端、服务端先发、复用请求、整运行撤权及原始敏感数据排除。[矩阵校验](../../e2e/lab/policy-matrix/verify.py)逐行核对新格式中的响应与关闭事件，并保留历史归档原有的决策和回执要求。

## 自动接管的入口复核与丢包计数

使用 [`anf serve --takeover`](../../CLI.md#自动接管) 时，可信编排器须先隔离运行，独占新建网络命名空间和 TAP，确认接管就绪后再启动业务。每个槽位只对应一个运行。手动安装规则的模式由编排器负责复核，程序不采集下述内核计数。

### 接管后仍要核验什么

- [运行归属](../../internal/runtimeid/owner.go)以本机同一次启动的清单为准。检查目标进程持有的全部 TUN/TAP 队列，连续两次观察须一致，随后与初次登记的描述符集合、设备名和网络命名空间核对。代理不长期持有复制的队列。编排器仍须禁止热插拔、其他进程共享设备以及就地交接，进程描述符扫描没有原子快照保证。
- [监听器](../../internal/takeover/network_linux.go)交付前和存续期间均复核套接字所属命名空间、绑定设备、类型、透明模式、本地地址、端口及监听状态。运行退出、隔离或换代时已关闭的监听器退出检查，避免把正常关停误判为漂移。
- [内核状态](../../internal/ingress/plan.go)包括接口、路由、标记规则和整套 nftables 规则。一次读取同时取得规则和计数，剥离匿名计数值后仍须匹配预期规则及顺序。缺失、格式错误、溢出或工具输出超过 1 MiB 都使检查失败。程序不会把漂移状态采纳为新基线。

激活前复核，运行中另有独立任务每 2 秒触发检查。检查耗时、调度和槽位数都会影响实际检测时延。已确认的 VMM 退出只撤销对应运行。无法确认归属、监听属性改变或内核复核失败时，动态节点隔离受影响的运行并关闭已有连接。本地清单模式整组停止，其他运行也会受影响。保留已装的防护规则，禁止自动直转或在原槽位盲目重装。编排器先隔离出错资源并核对归属，再按新槽位流程恢复。

### 如何看日志

[`kernel_drop`](../../internal/takeover/drops.go) 事件写入标准错误，`vm`、`run`、`slot` 取自宿主清单，`slot` 为 `netns` 名。仅在累计值变化后上报，每槽位最多每 2 秒一条，不包含报文、域名或来源地址。示例只展示主要字段。

```json
{"event":"kernel_drop","vm":"a","run":"run-1","slot":"ns-a","counters":{"other_protocol":{"packets":2,"bytes":96}}}
```

[`counters`](../../internal/ingress/counters.go) 按命中显式丢弃规则的原因累计 `packets` 和 `bytes`，全零类别省略。同一套规则存续期间可取相邻读数之差。不要跨槽位重建、计数清零或计数回退计算差值。

| 类别 | 核对项 |
| --- | --- |
| `identity` | 入接口、源 MAC 或源 IPv4 不符 |
| `non_ipv4` | 未获准的非 IPv4 帧或协议族，含 IPv6 |
| `options`、`fragments` | IPv4 首部长度异常、分片或保留标志 |
| `other_protocol` | 帧校验末尾拒绝的协议，含未经允许的 UDP |
| `destination` | 禁止的目的地址、本地地址或广播 |
| `prerouting`、`intercept` | 预路由兜底丢弃或透明接管未命中 |
| `input`、`forward`、`output` | 本地输入、转发或输出链的兜底丢弃 |

计数不包含网卡或其他内核路径提前丢弃的包，也不包含用户态策略拒绝。未见丢包日志时，先核对[审计丢失数](#核对撤权与丢失)。验证端到端阻断还需检查出口和合成目标回执。

### 验证范围

普通测试使用合成回读和可控时钟，不需要网络权限。

```sh
go test -count=1 -run 'Test(VerifiedDropCounters|DropCountersFailClosed|DropReportsArePerSlotAndBounded|ConcurrentDropReports|OwnerPinRetainsAssignment)' ./internal/ingress ./internal/takeover ./internal/runtimeid
```

仅在获授权、可销毁的独立 Linux 测试机按[隔离宿主接管测试](../development/testing.md#隔离宿主接管测试)运行 `TestIsolatedTakeover`。[测试](../../internal/takeover/isolated_linux_test.go)以两个独立命名空间内的合成 VMM 为对照。A 的网关 UDP 53 须收到测试数据，UDP 443 和 123、IPv4 分片与 IPv6 帧分别计入 A 的对应类别，B 不应出现同类增量。另分别注入 TCP 透明模式漂移和标记路由漂移并确认拒绝。该场景不执行外部解析，也无法覆盖真实 Firecracker 及跨机交接。
