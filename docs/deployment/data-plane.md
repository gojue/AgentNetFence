# anf 宿主数据面部署与故障处理

[部署顺序](README.md) · [策略控制器](policy-server.md) · [证书与信任](issuer.md) · [Linux 接管条件](../../CLI.md#自动接管) · [进程身份](runtime.md)

每台受信 Linux 宿主运行自己的 `anf`。平台 Worker 负责创建运行、分配独占网络、保存快照和验证存储写权。`anf` 按运行执行防火墙策略、处理撤权并上报回执。启用[凭据保护](../features/credentials.md)后，`anf` 还为获准的受管 HTTPS 请求注入凭据并检查密钥回显。

本页介绍远程模式。下例使用 `node-a`，另一台宿主替换为 `node-b` 并使用自己的证书与状态。只需本地快照时，参阅[本地部署与增量更新](../features/lifecycle.md)。

## 准备节点

1. 将[管理证书](policy-server.md#准备管理面双向-tls)中的 `service-root.crt`、`node-a.crt`、`node-a.key` 安装至 `/etc/anf/control/`。
2. 按[平台签发授权](issuer.md#四平台发布宿主签发授权)将本机的 `intermediate.pem`、`intermediate.key` 和 `authorization.json` 安装至 `/etc/anf/proxy/`。私钥仅服务账户可读。镜像只预置信任锚。
3. 确认 Worker 和 `anf` 使用同一 PID 视图，节点进程能看到动态挂载的网络命名空间。检查 `/usr/sbin/ip`、`/usr/sbin/nft` 以及 pidfd、setns、透明监听所需权限。平台须为每次运行分配独占的网络命名空间和 TAP，在交付前隔离业务，封闭旁路。

## 宿主启动文件

以[节点配置示例](../../examples/bootstrap.json)创建 `/etc/anf/bootstrap.json`。核对 `node`、证书、服务地址和 `min_generation`。示例 URL 用于回环联调。跨机直连时改用与管理证书 SAN 匹配的 HTTPS 地址，双 UTM 实验由 Worker 设置隧道。路径固定为 `/v2/current`。

宿主提供管理凭据、签发材料、平台禁区、内网范围、服务和预算。控制器不能替换本机配置，也不能指定宿主 PID、接口或密钥。更改启动文件须在业务隔离下有序重启。

进程与槽位由本机 Worker 动态登记。启动文件不接受 `instances` 字段，即使是空数组也会被拒绝。启用模板或环境目录时，Worker 在[登记运行](../api/README.md#报文示例)时绑定对应的本地名称。

## 启动与核对

仅在未分配运行的新节点上执行首次连通性检查。

```sh
anf fetch --remote /etc/anf/bootstrap.json
```

预期摘要中有 `bindings=0`、`policy_valid=true`、`processes_verified=false`、`applied=false`。`fetch` 单次拉取快照，返回版本、绑定数和校验结果。它不会核验存活进程、读取节点安装水位、接管网络或上报安装回执。控制器处理拉取时仍可能记录新版本和租约。

随后以 root 启动服务。已有宿主沿用原来的持久状态路径。

```sh
install -d -m 0700 /run/anf /var/lib/anf/remote
anf serve --remote /etc/anf/bootstrap.json --state /var/lib/anf/remote/node.json \
  --worker-socket /run/anf/worker.sock --takeover --audit-domain off
```

本机接口只接受 Unix socket，套接字权限为 `0600`，通过 `SO_PEERCRED` 核验调用者 UID 为 0。Worker 通过 `PUT /v2/runs/{run_id}` 登记 VMM。`anf` 核对宿主启动 ID、PID、启动时刻、pidfd、网络命名空间和 TAP，持久记录并发送 `ready` 回执，立即同步策略。此时保持默认拒绝。

## 策略服务契约

| 请求 | 身份和参数 | 结果 |
|---|---|---|
| `GET /v2/current` | 节点管理证书。无查询参数、请求体或代选宿主的请求头 | 控制器根据叶证书指纹返回本机完整快照。未分配运行时绑定为空 |
| `POST /v2/receipts` | 同一节点，回执绑定租户、沙箱、操作、运行和归属代次 | 上报 `ready`、`applied`、`isolated`、`detached` 或失败。持久队列重试时沿用原回执 ID |

调度器证书不能拉取节点快照，节点不能提交调度操作。控制器按[审批目录](policy-server.md#发布续租和撤权)发放授权。节点按 `node_id` 和 `generation` 校验快照的受众与版本，并核对授权项是否匹配本地已登记的运行。预热状态 `warm` 没有规则、策略 ID 和凭据引用。节点只为当前有效的 `active` 项安装规则。完整协议见 [OpenAPI](../api/openapi.yaml)。

## 如何判断是否生效

在另一终端读取最近的本机检查点。

```sh
anf status --state /var/lib/anf/remote/node.json
```

| 字段 | 核对内容 |
|---|---|
| `generation`、`installed` | 前者为已消费的快照水位，后者为各运行实际执行的规则版本。等价续租可以保留旧连接及规则版本 |
| `pending`、`rejected` | 分别为待提交的回执数和明确被拒、需要对账的隔离或解绑回执数 |
| `audit_lost` | 采样时的审计丢失数，与管理回执分开核查 |

交付前核验实际进程和网络入口，对照控制器日志中的角色、租户、节点、运行、归属代次、操作 ID、策略版本、动作、决定和时间。确认控制器已收到对应运行的有效 `applied` 回执，当前调度操作进入 `active`，授权尚未过期，平台复核通过后再交付。操作失败时保持隔离。

## 版本、续租与故障

[节点同步循环](../../internal/hostv2/agent_linux.go)先核对本机状态、补发回执，有可同步的运行时再拉取。除 Worker 登记外，SIGHUP 也可唤醒同步。活动运行按剩余租期约三分之一轮询，最长 6 秒。预热、准备、存在待发回执或临时不可达时最多约 1 秒。

| 情况 | 处置 |
|---|---|
| 空授权、首次拉取失败、旧主租约尚未安全到期 | 保持默认拒绝。新宿主可在隔离中预热，不能借用旧主的授权 |
| 控制器暂时不可达 | 未确认的运行不能交付。普通运行最多使用到自身原截止时间。环境绑定或 `online_only` 运行立即关流，须用新运行重新准入。禁止离线续租或扩权 |
| 认证错误、异常快照、归属或版本冲突 | 拒绝错误数据。不可恢复的同步错误停止服务并保留入口隔离，不回退到文件或直连 |
| 进程退出、单运行安装失败或准入回执明确被拒 | 关闭相应运行，保留其他独立运行。隔离与解绑回执被拒须对账 |
| 暂停、撤销或销毁 | Worker 可直接调用本机隔离接口关流，按下述顺序核验和回收 |

### 隔离、解绑与跨宿主恢复

1. Worker 先调用 `POST /v2/runs/{run_id}/isolate`。本机关闭连接并等待任务结束，保留入口拒绝，发送零剩余连接的 `isolated` 回执。本机隔离标识优先于迟到的活动快照。
2. 确认关流后停机。VMM 退出后才可调用 `POST /v2/runs/{run_id}/detach`，核对 `detached` 回执和停机证明。不能确认旧主停机时，走[可信隔离证明流程](README.md#3-调度与可信证据)。
3. 换主时保留逻辑沙箱标识，更换运行标识并增加归属代次。控制器以已发出的最长租约和时钟余量决定新授权最早生效时间。

## 验证与恢复

按[接口时序](../api/README.md)依次执行创建、暂停、跨机恢复和销毁。用测试目标的握手与业务回执验证获准站点。对拒绝的站点，结合[拒绝审计](../features/audit.md#从拒绝日志定位原因)和[入口计数](../features/audit.md#自动接管的入口复核与丢包计数)，确认目标端没有新连接或业务回执。应用到网关的 TCP 握手成功不能证明上游已收到请求。实验仅对合成域名启用明文审计。

发生异常时保持入口隔离，先保存检查点和日志，核对进程身份、网络规则、证书、控制器账本及待发回执。重启时保留控制器和节点各自的持久状态，读取日志并重新核验现存入口，旧授权不会自动生效。禁止通过降低版本下限、清空状态或复制其他节点账本恢复服务。

[控制器回环测试](../../internal/authority/server_test.go) · [节点命令测试](../../cmd/anf/remote_test.go) · [双宿主实机验收](../../e2e/lab/cluster/README.md)
