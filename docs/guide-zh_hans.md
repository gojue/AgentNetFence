# AgentNetFence 技术指南

**面向 Agent 沙箱的网络防火墙与凭据保护服务**

[中文首页](../README-zh_hans.md) · [English](guide.md) · [架构与部署](#架构与部署) · [适用范围与限制](#适用范围与限制) · [验证结果](#验证结果) · [从源码构建](#从源码构建) · [文档与开发指南](#文档与开发指南)

## 架构与部署

### 从沙箱到目标服务

平台为每次 MicroVM 运行分配独占的网络命名空间和 TAP。宿主按 VMM 进程身份与入口识别运行，复用 IP、MAC 或镜像不会继承旧权限。[同 IP 沙箱示例](../images/agentnetfence-product.png) · [示例配置](../examples/slots.json) · [产品图 SVG](../images/agentnetfence-product.svg)

[![每次运行的 TAP 通过 nftables 和 TPROXY 接入宿主，按原始目标和站名授权](../images/agentnetfence-architecture.png)](../images/agentnetfence-architecture.svg)

1. **隔离入口**　平台先关闭普通转发，排除额外网卡、桥接和 NAT 等旁路。nftables 校验来源和协议，TPROXY 与策略路由将 TCP 交给该运行的监听器，保留原始目的地址。
2. **核对目标**　先查平台禁区，再查 IPv4 地址与 TCP 端口。命中四层授权即允许任意应用字节，包括共享 IP 上相同端口的其他站点。
3. **检查请求**　未命中四层授权的 HTTP 80 和 HTTPS 443 可进入域名检查。代理在宿主重新解析并核验全部候选地址，按请求检查站名和可选的 API 规则。校验失败即拒绝。

[接管位置与故障范围](architecture.md) · [运行身份](deployment/runtime.md) · [Linux 接入条件](../CLI.md#linux-接入边界) · [网络图 SVG](../images/agentnetfence-architecture.svg)

### 选择部署方式

| 需求 | 平台要准备什么 | 从哪里开始 |
|---|---|---|
| 本地快照 | 可信编排器绑定运行，安装并回读规则。自动接管时提供独占的新槽位和[运行清单](../examples/inventory.json) | `anf serve --config FILE`，自动接管另加 `--takeover --inventory INVENTORY`。无需远程控制器 |
| 远程策略 | 调度器分配宿主，Worker 动态登记 VMM。每台宿主凭独立证书领取本机短租约并提交回执 | [控制面部署](deployment/policy-server.md) → [宿主部署](deployment/data-plane.md) → [调度接入](deployment/README.md) |

纯 TCP 中继无需代理 CA。检查 HTTPS 时，先按[证书指南](deployment/issuer.md)为客户端安装信任锚。默认由镜像信任专用根 CA，各宿主保留独立中间 CA 和私钥。只信任当前宿主时，换机须更新客户端信任库。平台负责[存量镜像升级](deployment/issuer.md#存量镜像如何升级)，管理 mTLS 另用独立身份。

### E2B 接入设计

下图说明调度器与 Worker 需要提供的接口。**已用 Go 模拟调度器和真实 Firecracker 验证，尚未接入真实 E2B。** 业务流量经本机 `anf`，无需经过控制器或调度器。

[![调度器分配宿主，Worker 登记运行，anf 向 anf-policy 拉取本机授权并提交回执](../images/agentnetfence-v2-architecture.png)](../images/agentnetfence-v2-architecture.svg)

平台先隔离业务，再登记运行。只有控制器状态为 `active` 且运行、归属代次、策略版本和租约均匹配时，才能交付沙箱。跨宿主恢复时先确认旧运行失权，新宿主在隔离下预热，以新的运行身份重新申请授权。快照存储、调度和镜像信任分发由平台提供。

[架构图 SVG](../images/agentnetfence-v2-architecture.svg) · [三方职责](architecture.md#e2b-调度与网络管控) · [证书与数据路径](architecture.md#三项核心服务) · [跨宿主恢复](architecture.md#从云端恢复到另一台宿主) · [生命周期 API](api/README.md) · [OpenAPI](api/openapi.yaml)

### 凭据注入

同一次沙箱运行可访问多个受管 HTTPS 服务。宿主逐请求选择对应站点的凭据，Agent、脚本和命令行工具共享这次运行的调用权限。若要限制某个工具使用其他工具的权限，应将它放在独立沙箱中。明文 HTTP、原始 TCP、UDP 和 gRPC 不支持凭据注入。

[多站点示例](../examples/credentials.json)展示同一运行如何读取代码仓库 Issue、创建工单和调用模型。各站点的凭据文件与 API 白名单独立配置。[查看注入方式与跨站拒绝示例](features/credentials.md#同一沙箱访问多个服务) · [离线演算](../CLI.md#api-调用演算)

### 策略发布与回读

| 命令 | 用途 |
|---|---|
| `anf serve --config FILE` | 沿用本地快照。编排器负责运行归属，SIGHUP 重载更高版本 |
| `anf update --config FILE --delta CHANGE` | 在本地核对基准版本、节点和运行后原子写入新快照。发布后另行重载并核验 |
| `anf status --state FILE` | 回读最近一次持久化的版本、阶段、运行和隔离状态。采样无法单独证明服务存活 |
| `anf-policy init --config FILE` | 首次建立[控制器账本](deployment/policy-server.md)，已有状态拒绝覆盖 |
| `anf-policy check --config FILE` | 只读核验配置、审批目录和账本 |
| `anf-policy serve --config FILE` | 使用管理 mTLS 接收调度操作，按节点归属签发短租约 |
| `anf fetch --remote FILE` | 拉取本节点的完整快照并输出校验摘要，不接管流量 |
| `anf serve --remote FILE --state STATE --takeover` | 监听本机 Worker 的登记、隔离与解绑，按运行安装远端授权并回报状态 |

本地状态默认写入配置文件路径加 `.state`。远程模式须显式指定独立的持久状态路径，开启 `--takeover`，由 Worker 经私有 Unix socket 登记运行。部署前核对 VMM 已独占 TAP，切勿混用两种状态或删除版本水位来绕过检查。[安装回执](deployment/data-plane.md#如何判断是否生效) · [重启与恢复](deployment/data-plane.md#版本续租与故障)

## 适用范围与限制

| 选型问题 | 当前边界 |
|---|---|
| 只有托管沙箱的应用权限，能自行部署吗？ | 需要受信 Linux 宿主权限、独占网络入口和编排器配合。实机验证限 Firecracker。其他 VMM 或容器环境需另行适配和验证 |
| 能控制哪些流量？ | 透明接管覆盖 IPv4 TCP。UDP 仅给网关 DNS 开例外，普通 UDP、QUIC、IPv6 业务不在支持范围。`*.example.com` 匹配各级子域，主域另行授权 |
| 能限制具体业务操作吗？ | [API 白名单](features/policy.md#按方法和路径限制-api)按 HTTP 方法和路径或路径前缀判定，忽略查询参数和正文。同一组规则不得透传 TCP 80 或 443。账户、资源、模型选择和配额由上游校验 |
| 密钥由谁管理？ | 可信供应端签发、保存并轮换宿主私有文件。代理验证上游 HTTPS 后逐请求读取，核对运行、受众、范围和有效期，注入 Bearer、`X-API-Key` 或 `Api-Key`。已发出的请求按原密钥检查响应 |
| 一个 Agent 能否同时用受管密钥和直连数据库？ | **不能。** [受管运行](features/credentials.md#宿主配置)只允许精确绑定的 HTTPS 站点，要求 `online_only` 和到期时间，禁止裸 TCP、通配符和受托代发。普通运行可单独授权数据库端口 |
| 同一站点能否混用 JSON 和 SSE？ | 同一运行、同一受管站点只能选一种响应类型。`api-v1` 完整检查最多 1 MiB JSON 或文本。`sse-v1` 只接受未压缩的 HTTP 200 事件流，单事件最多 256 KiB，连接最长 15 分钟。`ack-v1` 用于固定确认 |
| 回显过滤能保证什么？ | 检查本次注入的密钥原值、JSON 转义和[受支持的连续流式片段](features/credentials.md#sse-流式响应)。任意编码、跨通道重组和其他新令牌不保证检出。已交付事件无法撤回，写请求可能已执行，不能因响应中断就自动重试 |
| 撤权一定只影响一条连接吗？ | 同一运行更新规则时逐连接复核。身份、入口或受管服务变化可能关闭整次运行的旧连接。共享 CA 或解析器变更可能影响多个运行。远程策略生效还取决于同步和租期，详见[更新与故障范围](architecture.md#更新与故障范围) |

## 验证结果

下列记录对应不同实验环境，适合用来确定自己的验收清单。

| 选型关注点 | 验证方法与结果 |
|---|---|
| 旧连接和相邻沙箱 | [Linux 真实 TCP 与模拟 VMM](development/testing.md#linux-接管与撤权验证记录)中，撤销 A 的 TCP 6379 后关闭 8 条连接。A 另 6 条和 B 的 12 条保留原连接编号 |
| 凭据注入与流式输出 | [HTTP/1.1 和 HTTP/2 回环测试](development/testing.md#验收范围)使用合成密钥，核对首个事件提前交付、轮换、跨分片及跨事件回显拦截和并发流隔离。[API 测试](../internal/proxy/api_tls_test.go) · [SSE 测试](../internal/proxy/sse_tls_test.go) |
| 真实沙箱数据路径 | [双沙箱回归](development/testing.md#utm-ubuntu-双沙箱回归)覆盖 Firecracker 目标回执、暂停恢复、策略更换及槽位复用。[独立 TAP 测试](development/testing.md#隔离宿主接管测试)另验内核接管 |
| 跨宿主迁移 | [2026-12-25 双宿主验收](development/testing.md#v2-双宿主生命周期验收)使用两台 UTM Ubuntu ARM64 和 Firecracker。两种 CA 信任模式分别完成内存恢复、磁盘冷启动，另验暂停后直接销毁。共 5 组通过，其中 4 组实际换主 |

**仍需实测**　真实 E2B、[云端镜像跨机恢复](development/requirements.md#证书与跨宿主恢复验收)和生产规模尚未验收。现有[压力实验](../e2e/lab/pressure.md)验证预算耗尽时的隔离。部署前应以自身负载测量吞吐量、并发上限、HTTPS 额外延迟、SSE 首事件延迟和撤权耗时。

## 从源码构建

Linux 用户可直接[下载预编译包](../README-zh_hans.md#快速开始)。如需修改源码，或在 macOS 上离线预览策略，请准备 Git 和 Go 1.26 或更高版本。

```sh
git clone https://github.com/gojue/AgentNetFence.git
cd AgentNetFence
go build -mod=readonly -o ./anf ./cmd/anf
./anf preview --config examples/credentials.json
```

继续在仓库根目录运行[快速开始中的 API 权限演算](../README-zh_hans.md#快速开始)。如需在 macOS 上为 Linux 编译，参阅[交叉编译命令](../CLI.md#复核与构建)。实际接管沙箱流量需要 Linux 宿主。

## 文档与开发指南

| 任务 | 入口 |
|---|---|
| 试用策略 | [命令行与配置](../CLI.md) · [策略判定](features/policy.md) · [模板与预览](features/policy.md#模板与权限预览) · [冲突示例](features/policy.md#冲突示例) · [模板](../examples/templates.json) · [观测](../examples/hints.json) |
| 接入受管 HTTPS 服务 | [API 示例](../examples/api.json) · [SSE 示例](../examples/sse.json) · [凭据注入](features/credentials.md#凭据注入) · [响应检查](features/credentials.md#检查-api-响应) · [HTTP/2 与 gRPC](features/protocols.md) |
| 管理策略 | [远程策略](deployment/data-plane.md#策略服务契约) · [运行生命周期](features/lifecycle.md) · [共享目录](features/policy.md#共享模板目录) · [差异、试运行与分批发布](features/rollout.md) |
| 配置与排障 | [DNS](features/policy.md#dns-分区与故障切换) · [出口](features/exits.md) · [入站](features/inbound.md) · [资源保护](../CLI.md#资源保护) · [审计](features/audit.md) · [入口计数](features/audit.md#自动接管的入口复核与丢包计数) |
| 核对同类方案 | [E2B](comparisons/e2b.md) · [OpenSandbox](comparisons/opensandbox.md) · [取样方法](../e2e/comparisons/network-e2e.md#取样方法) · [样本 JSON](../e2e/comparisons/network-e2e.json) · [测试映射](../e2e/comparisons/coverage.json) · [后续复核](../e2e/comparisons/roadmap-e2e.md) |
| 复现实验 | [测试导航](../e2e/README.md) · [双沙箱](../e2e/lab/README.md) · [SSH over vsock](../e2e/lab/interactive/README.md) · [生成用例](../e2e/lab/policy-matrix/plan.py) · [实验步骤](../e2e/lab/policy-matrix/README.md) · [入口规则](../e2e/lab/policy-matrix/policy/ingress.nft) |
| 核对双宿主恢复 | [部署与验收](../e2e/lab/cluster/README.md) · [拓扑](../e2e/lab/cluster/README.md#双宿主部署拓扑) · [验收判据](../e2e/lab/cluster/README.md#v2-验收判据) |
| 参与开发 | [需求](development/requirements.md) · [路线图](development/roadmap.md) · [协作规则](../AGENTS.md) · [PR 模板](../.github/pull_request_template.md) · [CI 工作流](../.github/workflows/e2e.yml) · [版本发布](development/testing.md#版本发布) |

新特性须附自动化测试。每次推送到 `master` 和每次向 PR 推送新提交都会自动运行 AgentNetFence E2E。PR 合并前必须通过检查。按[集成测试指南](development/testing.md#本地执行)准备三个模块的依赖后，在仓库根目录执行以下命令。

```sh
python3 e2e/run.py
```

普通回归包含命令行、信号重载、回环 mTLS、模拟接管、53 项内存代理场景和 Linux 专用的进程退出监测。真实 TAP、KVM 和跨宿主试验另在获授权的隔离环境中执行。[测试记录](development/testing.md)
