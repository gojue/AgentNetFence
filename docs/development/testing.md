# AgentNetFence 集成测试

[项目首页](../../README-zh_hans.md) · [需求验收场景](requirements.md#验收场景) · [当前实现进度](roadmap.md#实现进度)

[三项目网络用例与差异](../../e2e/comparisons/network-e2e.md) · [历史样本](../../e2e/comparisons/network-e2e.json) · [场景映射](../../e2e/comparisons/coverage.json)

每个新特性都要有对应的测试。每次推送到 `master` 或更新 PR，GitHub Actions 都会自动运行 **AgentNetFence E2E**。PR 只有在当前版本通过后才可合并。[工作流](../../.github/workflows/e2e.yml)与本地使用[同一入口](../../e2e/run.py)，无文件路径过滤。

## 本地执行

在仓库根目录运行。需要 Linux 或 macOS、Go 1.26.x、Python 3.10 以上、Bash 和 OpenSSL 3。测试无需 root、云服务凭据或运行中的沙箱。

```sh
python3 e2e/run.py
```

测试入口关闭 Go 模块联网下载。首次使用且本地没有依赖时，在允许下载公开 Go 依赖的环境先准备三个模块。

```sh
for module in . e2e/lab/datagrams e2e/lab/policy-matrix/protocols
do
  (cd "$module" && export GOWORK=off GOTOOLCHAIN=local && go mod download && go mod verify) || exit 1
done
```

每轮在独立临时目录创建合成证书、两套沙箱身份、五版快照和 53 个请求。程序复用 [configure.py](../../e2e/lab/configure.py) 的副本和 [check.py](../../e2e/lab/check.py) 的 plan 模式。测试结束自动清理，不会覆盖外部 `ANF_LAB_FIXTURES` 指向的材料，也不修改本机信任库。

## 验收范围

| 检查 | 通过条件 |
|---|---|
| CLI 黑盒 | 编译并运行 `anf`。核对 Cobra 根命令和子命令帮助、`--config` 与 `-config` 的兼容性，确认无效参数返回非零退出码且错误日志不回显敏感值。验证 `check` 和 `rules`，逐项运行 53 个矩阵判定，另验通配符的单级与多级子域、主域、相似后缀和跨 VM 隔离。重复键配置必须失败，stdout 为空，stderr 为结构化错误 |
| API 权限与回显 | [双沙箱示例](../../examples/api.json)核对 7 个 CLI 判定。[代理回环](../../internal/proxy/api_tls_test.go)验证 HTTP/1.1 和 HTTP/2 注入、双层授权、轮换及跨块回显拒绝。[响应测试](../../internal/proxy/api_response_test.go)覆盖 JSON 转义、头字段、尾字段、编码和长度边界。仅使用合成凭据 |
| 受管 SSE | [离线示例](../../examples/sse.json)限定 HTTPS、方法和路径。[TLS 回环](../../internal/proxy/sse_tls_test.go)让上游等待客户端读到首个事件，再轮换合成密钥，核验跨事件回显拦截与 HTTP/2 并发流隔离。虚拟时钟验证长停顿。[逐字节测试](../../internal/proxy/sse_test.go)覆盖全部密钥切分点、JSON 转义、超限、尾字段和撤权 |
| 子域通配符 | [授权上限](../../internal/policy/catalog_test.go)、[分区重叠](../../internal/node/scope_test.go)、[受管凭据](../../internal/node/services_test.go)、[TLS 站名](../../internal/proxy/https_test.go)和 [HTTP/2](../../internal/proxy/http2_test.go) 均单独验证。授权收窄到单站时[只关闭失权连接](../../internal/proxy/revoke_test.go) |
| 模板和权限预览 | CLI 对[示例](../../examples/templates.json)的 8 个地址逐项核对 `preview` 和 `decide`，验证越权错误无部分输出。[目录](../../internal/policy/catalog_test.go)检查端口、网段缺口和域名信任区。[版本切换](../../internal/node/templates_test.go)验证旧 TLS 失权、相邻运行、重放及扩大不补发 |
| 故障隔离 | [模拟 TCP 故障和回环 UDP](../../internal/node/isolation_test.go)，核对 6 次退避、撤权中断、持续耗尽、邻居 TLS 连接、恢复时仍缺资源及共享核验失败。UDP 仅绑定 127.0.0.1 的临时端口，未获准的查询在本地拒绝 |
| 资源保护 | [三级额度](../../internal/budget/budget_test.go)、[满载撤权与重载](../../internal/node/quota_test.go)及[代理限制](../../internal/proxy/limits_test.go)覆盖并发竞争、用量跨版、固定窗口、慢握手、分段保真、读头上限和超额不拨号 |
| 进程与日志 | 启动无业务绑定的 serve 进程，确认首版回执。原子替换快照并发 SIGHUP，核对新版本、绑定数与时间，SIGTERM 正常退出 |
| 代理数据路径 | [TestLabMatrix](../../internal/proxy/lab_matrix_test.go) 全部 53 个子项通过，逐项核对请求 ID、放行结果、上游拨号次数和回执数量。覆盖 DNS、TCP、HTTP、HTTPS、授权收紧与恢复 |
| 精细化撤权 | [代理回归](../../internal/proxy/revoke_test.go)用同一批双向内存连接验证 A 关 8 留 6、B 留 12。覆盖 HTTP 复用、TLS 站名、重叠许可、解析候选和待判任务。[节点重载](../../internal/node/selective_test.go)验证存量 TLS 连接和新禁区 |
| 审批与恢复 | [离线审批模型](../../e2e/approval/test_renewal.py)和[恢复回归](../../e2e/approval/test_remote_check.py)在临时目录验证版本、租期、退役、写入中断和节点状态不可读时的撤权。控制器实际行为由回环及双沙箱验收单独验证 |
| 远程策略 | `TestRemotePolicyE2E`、`TestPolicyServerE2E` 与 `TestPolicyCLI` 使用临时身份验证动态控制器、节点拉取、作用域隔离和拒绝路径。另验状态格式、启动命令、续租、账本丢失及重放。需要允许本机回环监听 |
| 自动接管 | 检查参数互斥、可信清单与策略的匹配。模拟同一命名空间的别名、错误归属、初装冲突、核验失败和入口漂移，检查监听就绪前的回读 |
| Linux 进程归属 | Linux 上强制核对两个子进程依次退出，拒绝错误开机标识、启动时间和命名空间。其他系统仅运行通用映射和运行隔离测试 |
| 受管站点与出口 | 使用不存在的凭据文件和代发套接字做 CLI 离线验证。明文拒绝，HTTPS 预览要求在线核验，执行演算不得直接放行。另验跨重启不能省略已安装的服务目录 |
| 实验打包 | [策略矩阵](../../e2e/lab/policy-matrix/test_plan.py)在临时目录生成两组各 43 项用例，按策略独立复核预期并拒绝摘要不符的文件。[Worker 测试](../../e2e/lab/cluster/test_worker_v2.py)核对部署包内的五个脚本及原有远端路径。两项均不访问实机 |
| 网络 E2E 对照 | [对标检查](../../e2e/README.md#网络对标)校验两份 JSON，覆盖 T01–T17 和 296 条样本。映射到的 Go 测试必须在本轮实际通过。详见[证据范围](../../e2e/comparisons/roadmap-e2e.md#场景与测试) |
| 全模块回归 | 主模块和两个实验子模块均通过 `go test -mod=readonly -count=1 -json ./...`。测试失败、跳过、缺少必测项或缺少证据均返回非零状态 |

CLI 和信号检查运行真实二进制。代理回放使用内存连接、合成解析与测试证书，验证各版快照下的代理行为。自动接管使用模拟命令及回读结果，不写入宿主。需要证明 TAP、TPROXY、nftables、真实 VMM 或跨机撤权行为时，另在获授权的隔离环境按[双沙箱实验说明](../../e2e/lab/README.md)复核单宿主数据路径，按[双宿主验收](../../e2e/lab/cluster/README.md)复核跨机移交，并在 PR 中说明范围和证据。不得在不受信任的 PR 作业中挂载宿主网络、私钥或生产配置。

### 故障隔离、资源保护与模板验证记录

2026-12-25，Go 1.26.11，macOS ARM64。执行 `python3 e2e/run.py`，109 个 Go 顶层用例通过，含 53 个代理场景、回环 mTLS 和 UDP。CLI 另核对模板示例的 8 个地址。提供同批合成夹具后，主模块 `go test -race -count=3 -timeout 90s ./...` 通过。

另在无外部网卡的临时 Linux 6.10.14 ARM64 虚拟机中执行主模块的 11 个 Go 测试包，使用默认构建标签，全部通过。TCP 接收故障由测试注入，UDP 监听故障使用回环套接字，握手与应用流量使用内存连接。此次没有启用真实 TAP、Firecracker 或生产流量，未测得生产容量和撤权时延上界。

## 隔离宿主接管测试

[专用测试](../../internal/takeover/isolated_linux_test.go)需要可销毁的独立 Linux 测试机，普通 PR 作业不执行。先核对[自动接管条件](../../CLI.md#自动接管)、`/dev/net/tun`、网络命名空间创建和挂载权限，以及内核是否允许检查子进程的 TAP 描述符。仅在获授权的测试机上，从仓库根目录运行。

```sh
go test -tags=anf_isolated -count=1 -v -run '^TestIsolatedTakeover$' ./internal/takeover
```

测试启动两个合成 VMM 子进程，分别持有独立命名空间内的同名 TAP。先把一个进程指向另一槽位并确认拒绝，再安装规则和路由，检查 TCP 与 DNS 套接字归属、绑定设备及透明模式，最后移除一个测试槽位的标记规则，确认复核报错。测试退出时清理临时命名空间和进程。若异常中断，只核对并回收本次创建的测试资源。

### Linux 接管与撤权验证记录

2026-12-25，在无外部网卡的临时 ARM64 虚拟机运行上述测试。Linux 6.12.123，iproute2 6.15.0，nftables 1.1.3，Go 1.26.11。环境为 `/usr/sbin/ip` 提供了指向 `/sbin/ip` 的链接。进程退出、错误归属、TAP 接管、监听器回读及路由漂移测试通过。

另做一次本地全量快照的 TCP 通信实验。两个合成 VMM 各自持有 TAP，分别与使用相同 IP 和 MAC 的两个独立网络命名空间交换以太帧。目标服务按每条新建连接返回唯一编号。

| 操作 | 实测结果 |
|---|---|
| `anf serve --config … --takeover --inventory …` 启动，A 建 14 条 TCP 连接，B 建 12 条 | 两个运行就绪，目标端共接受 26 条连接 |
| 撤销 A 的 TCP 6379，保留 TCP 6380，SIGHUP 发布第二版 | A 关闭 8 条，另 6 条与 B 的 12 条均返回原编号。A 再访问被撤端口未到目标，目标端连接总数仍为 26 |
| A 进程退出，第三版仍带 A 旧授权 | 仅 B 活跃，12 条连接编号不变 |
| 删除 B 的策略路由规则 | 监测到入口漂移，服务以错误状态退出 |

该次使用 Linux 内核的网络栈、TPROXY 和真实 TCP，未启动 Firecracker。后续的[双沙箱实验](../../e2e/lab/README.md)使用独立临时目录。[协议实验](../../e2e/lab/protocol_check.py)按三类授权分别验证撤销和同运行保留，检查对端关闭与原始连接编号。使用 `--takeover` 的自动接管由单独的 managed 实验验证。

## UTM Ubuntu 双沙箱回归

2026-12-25，UTM 内的 Ubuntu 26.04.1 ARM64，Linux 7.0.0-56-generic，Go 1.26.8，Firecracker v1.19.0。每个 guest 使用 1 vCPU 和 256 MiB 内存。实验使用专用 systemd 单元、网络命名空间和合成证书，没有公网默认路由。不同实验使用不同的单元、命名空间和 vsock CID，原有实验保持运行。脚本和二进制的摘要连同原始测量留在测试机。

| 层级 | 本轮通过的检查 | 复核入口 |
|---|---|---|
| 普通用户 | `python3 e2e/run.py` 通过 194 个 Go 顶层测试。另有 CLI 判定、53 项内存代理回放、进程重启及发布回执。主模块提供合成夹具后通过 `go test -race -mod=readonly -count=3 -timeout=120s ./...` | [集成入口](../../e2e/run.py) |
| 样本映射 | 该次实验的 T01–T17 映射包含 66 个通过的 Go 测试。检查 296 条上游参考样本无缺号和重复归类。没有执行上游 296 个用例 | [逐项对照](../../e2e/comparisons/roadmap-e2e.md)和[自动检查](../../e2e/coverage.py) |
| 隔离内核 | 编译并单独运行 `anf_isolated` 下的 `TestIsolatedTakeover`，核验 TAP 归属、策略路由、透明监听、网关 UDP、非 IPv4、分片、其他协议的丢弃计数和漂移检测 | [测试源码](../../internal/takeover/isolated_linux_test.go) |
| 双沙箱手工接管 | 基线 53/53。B 暂停恢复、两次重放拒绝和全局禁区变动通过。第 6 至 10 版共核对 3 条长连接、9 次新连、7 次 DNS | [生命周期](../../e2e/lab/README.md#双运行暂停恢复和全局禁区) |
| 单运行增量 | 第 11 至 26 版连续替换 A 的申请，核对原连接、33 次端口新连、各 16 次 DNS 和 HTTP。B 的原连接和安装版本保持不变 | [连续替换](../../e2e/lab/README.md#同运行连续替换授权) |
| 满载撤权 | 第 27 至 36 版，三轮均超额拒绝、撤 2 留 2，B 成功 24/24，审计丢失为零。双地址实验中代理内部处理耗时依次为 41.037、46.361、43.682 毫秒，发出信号至观察到回执为 63.954、63.723、64.083 毫秒。此前单地址三轮内部耗时 36.244 至 40.678 毫秒 | [口径和限制](../../e2e/lab/pressure.md) |
| 长流和协议 | 第 37 至 49 版，依次撤销站名、TCP 443、6379，分别确认旧流关闭和保权流复用。中断 A 的单路 HTTPS 和双流 h2 透传响应，B 均完成。18 项数据报探测含 UDP、QUIC、HTTP/3 正反对照。已恢复基线 | [协议实验](../../e2e/lab/protocol_check.py) |
| 双地址同端口 | 第 50 至 58 版，两个不同地址的 TCP 6379 各探测 10 次。A 的 6 条原始 TCP 连接中先后关闭 5 条，B 在同一 HTTP 连接上跨越全部变更。两组独立 SYN 计数与回执一致 | [双地址](../../e2e/lab/paired_check.py) |
| 网关异常退出 | 通过核验的 pidfd 终止专用网关。A 与 B 的 HTTP、A 的 TCP 6379 各观察到 3 个内核丢包，目标没有收到 SYN 或业务请求。第 59 版恢复，两侧的正对照均通过 | [故障与恢复](../../e2e/lab/outage_check.py) |
| 双沙箱自动接管 | 基线 53/53。A 退出后旧上游关闭，迟到版本不能恢复授权，B 保留原连接。同名槽位的新进程未继承旧许可。新授权后获得目标回执 | [自动接管](../../e2e/lab/managed_check.py) |
| 受控出口 | 替换后的 A 分别通过直连和本机代发获得 HTTPS 200。路径越权、未批准的 POST 和代发进程停止都返回 403，目标 SYN 增量为零 | [出口实验](../../e2e/lab/exit_check.py) |

HTTP/2 逐流授权、gRPC、分区解析、远程 mTLS、入站 WebSocket 和托管凭据主要由回环或内存测试验证。双沙箱协议实验中的 h2 长流使用四层透传。以上结果限本机合成目标和本次短样本，不能推出生产容量、撤权时延上限或跨宿主移交结论。未执行远端 PR 作业。

### 证书与云端恢复的证据边界

常规测试使用合成证书。[签发器](../../internal/issuer/issuer_test.go)核对叶证书和中间证书顺序，[授权文件](../../internal/issuer/trust_test.go)与[宿主监测](../../internal/node/trust_test.go)核对节点、期限、撤销和运行中失效。[实验信任包](../../e2e/lab/certs.sh)包含本机中间证书和独立的合成原站根，覆盖单宿主信任场景。控制面 mTLS 成功、同一宿主的双 VM 或策略暂停恢复都不能证明云端镜像已成功换主。

真实跨宿主验证按 [T07 和 T09 的分模式验收](requirements.md#证书与跨宿主恢复验收)另行记录。统一根模式核对同域免换锚和旧运行失权，单宿主模式另查旧链被拒。分别记录新旧连接、客户端缓存、签发链、授权版本、目标回执和邻居影响。未完成的组合保留为待验证。

## v2 双宿主生命周期验收

2026-12-25，Mac 上部署 Go 模拟调度器与 `anf-policy serve`，两台 UTM Ubuntu 26.04.1 ARM64 上各部署 `anf serve` 和 Firecracker v1.19.0。两台宿主启动 ID 和节点证书各不相同。使用 Go 1.26.11 构建服务，Linux 7.0.0-56-generic 上的每个沙箱配置 1 vCPU 与 256 MiB。复跑入口为 [accept.py](../../e2e/lab/cluster/accept.py)，见[部署与判据](../../e2e/lab/cluster/README.md)。

| 组别 | 运行路径 | 验证点 |
|---|---|---|
| 统一根、单宿主中间 CA 各一次 | A → 内存快照 → B | 快照两端摘要一致、同一 guest 启动 ID、新运行和新签发链 |
| 统一根、单宿主中间 CA 各一次 | A → 数据盘 → B | 新启动 ID、读回旧持久标记、手动调度时越序拒绝 |
| 暂停态直接销毁 | A → 保存 → 销毁 | 无需启动 B，禁止再恢复 |

2026-12-25，常驻双宿主环境部署当前实现，移除调度器的协议选项和远程节点的静态实例字段。五组均通过，所有沙箱最终均进入 `destroyed`。两台宿主运行表为空，待发回执、拒绝回执与审计丢失计数均为零。Worker 使用默认参数，登记时指定模板、环境和在线限制的分支另由 Go 测试覆盖。本轮共 5 次创建、5 次保存退出、4 次跨机恢复和 5 次销毁。四次换主中 B 在旧租约和时钟余量结束前只得到 `warm`，不含规则、策略 ID 和凭据。四次实际预热探针均在入口丢弃。B 的安装确认必须对应第 2 代归属及更新后的策略。恢复后 `alpha.test` 可达，`beta.test` 的 `DOMAIN_NOT_ALLOWED` 均无目标 SYN 和上游回执。

- 按每个已准入运行检查另一宿主只能读取空绑定。指定其他节点的请求头与查询参数返回 400，未登记证书、节点冒充调度器、非归属节点提交 ready 及调度器读取节点快照返回 403。迟到旧 A 的回执和旧代次竞争恢复返回 `409 STALE_EPOCH`。用相同操作 ID 改请求内容返回 `409 IDEMPOTENCY_CONFLICT`。
- 长连接在等价续租后成功复用，暂停和活动态销毁前均检查隔离、断流、入口丢弃与解绑。每个暂停操作还测试缺少真实记录的 `fenced` 证明被拒。只有核验真实停机记录后才可进入暂停态。销毁后再次提交恢复被拒，两宿主均只返回空授权。
- 首次接入时，ANF 在 VMM 之前启动，私有挂载使它看不到稍后创建的命名空间，attach 因归属不匹配被拒。检查进程、网络和临时镜像已退出后完成外部隔离对账。实验 Worker 改为接收宿主挂载事件的 slave 传播模式，保留私有 hosts 挂载和原有身份核验，重新跑通上述用例。
- [普通回归](../../e2e/run.py)另测解析、幂等、并发恢复、重启保留状态、回执乱序、无效证明、工作进程身份及传输异常。普通回归不执行真实 KVM 部署。控制器重启复用同一账本。未验证多副本共识、跨物理机存储隔离、真实 E2B 或生产规模，单次实验仅调度一个逻辑沙箱。

## 单独运行各模块测试

本地已有 Go 工具链与依赖缓存时，可运行以下测试。

```sh
for module in . e2e/lab/datagrams e2e/lab/policy-matrix/protocols
do
  (cd "$module" && GOWORK=off GOPROXY=off GOTOOLCHAIN=local go test -mod=readonly -count=1 ./...) || exit 1
done
```

直接运行 `go test` 时，若缺少实验材料，`TestLabMatrix` 会跳过。E2E 入口会自行生成材料并对跳过的测试报错。要单独检查双沙箱通信证据，可按[离线复核说明](../../e2e/lab/policy-matrix/README.md#复核与维护)在证据副本上运行 `audit.py`。

## 合并要求

[GitHub Actions 工作流](../../.github/workflows/e2e.yml)在推送到 `master`、新建 PR、向 PR 推送新提交、重新打开 PR、转为待评审或进入合并队列时自动运行，也支持手动触发。作业使用只读仓库权限，不向检出的代码保留 Git 凭据。可对照 [GitHub 事件说明](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows)核验触发方式。

在 GitHub 托管时，还需在目标分支的[必需状态检查](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches#require-status-checks-before-merging)中选定 `AgentNetFence E2E`，限制绕过权限。工作流文件本身无法设置远端分支保护。若使用其他 CI，保持同一入口与合并前置条件。PR 作者按[提交模板](../../.github/pull_request_template.md)记录新特性的正反例、当前提交结果、未覆盖部分和回退影响。

## 版本发布

向 GitHub 推送新建的三段式版本标签（如 `v1.2.3` 或 `V1.2.3`）会触发[发布工作流](../../.github/workflows/release.yml)。各段只含十进制数字，除 `0` 外不允许前导零。分支推送、标签删除、移动旧标签和预发布后缀都不会创建正式版。

工作流在标签指向的提交上运行[完整 E2E](../../.github/workflows/e2e.yml)，通过后才[构建](../../scripts/package-release.sh)并[校验](../../e2e/check_release.py)两个 Linux 归档。发布任务会再次核对校验和以及标签对应的提交。成功后可在 [GitHub Releases](https://github.com/gojue/AgentNetFence/releases) 下载 AMD64、ARM64 两个 `.tar.gz` 包及 `SHA256SUMS`。每个包包含 `anf`、`anf-policy`、`anf-ingress`、`anf-exit`、版本文件、许可证和示例配置。

在仓库根目录可用以下命令试打包。需要已准备好主模块依赖。命令只写入新建的临时目录，不会创建 Git 标签或上传文件。

```sh
out=$(mktemp -d)
bash scripts/package-release.sh v1.2.3 "$out"
python3 e2e/check_release.py v1.2.3 "$out"
```
