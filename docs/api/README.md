# AgentNetFence 沙箱调度与网络管控接口 v2

**已实现联调版 · 2026-12-25**　[E2B 与 ANF 架构图](../architecture.md#e2b-调度与网络管控) · [OpenAPI 3.1 契约](openapi.yaml) · [部署与限制](../deployment/README.md) · [节点拉取与租期](../deployment/data-plane.md#策略服务契约) · [运行归属](../deployment/runtime.md) · [信任与快照恢复](../architecture.md#从云端恢复到另一台宿主)

**调度系统决定沙箱在哪运行，`anf-policy` 决定这次运行能访问什么，`anf` 在宿主机上执行网络策略和凭据保护。** 策略快照用[凭据引用](../features/credentials.md#宿主配置)指定受管服务，业务密钥由宿主在转发获准的 HTTPS 请求时读取。 一个逻辑沙箱同一时刻最多有一个可用的网络授权主体。迁移保留沙箱身份，重新核准运行身份和最新策略。

下文以基于 E2B 的调度系统为例。中心调度器与宿主 Worker 同属调度系统，图中合称「调度系统」。Worker 经本机 Unix socket 调用 anf。对外的创建、暂停、连接、销毁 API 仍由平台提供，快照、存储和 VMM 生命周期均归平台。以下接口由 ANF 及 [Go 模拟调度器](../../e2e/lab/cluster/README.md)实现，实际 E2B 分支需对照接入。

## 接口一览

| 调用方 → 接收方 | 方法和路径 | 完成语义 |
|---|---|---|
| 调度器 → anf-policy | `POST /v2/tenants/{tenant_id}/sandboxes/{sandbox_id}/operations` | `202` 持久化操作，返回 `Operation`。动作是 `create`、`pause`、`resume` 或 `destroy` |
| 调度器 → anf-policy | `GET …/operations/{operation_id}` | `200` 查询该操作当前阶段、目标运行及阻塞原因 |
| 调度器 → anf-policy | `POST …/operations/{operation_id}/proofs` | `200` 记录可核验的停机或外部隔离证据，返回更新后的操作 |
| Worker → 本机 anf | `PUT /v2/runs/{run_id}` | `204` 已核验进程和网络入口，默认拒绝已生效。以下称为 attach |
| Worker → 本机 anf | `POST /v2/runs/{run_id}/isolate` | `204` 已封闭该运行并完成关流，无需等待 VMM 退出 |
| Worker → 本机 anf | `POST /v2/runs/{run_id}/detach` | `204` 已确认旧进程退出并解除绑定，入口继续封闭至平台销毁或安全回收 |
| anf → anf-policy | `GET /v2/current` | `200` 按节点身份裁剪的完整快照，不接受查询参数、请求体或代选节点的请求头 |
| anf → anf-policy | `POST /v2/receipts` | `204` 已持久接收指定操作、运行和归属代次的回执 |

### 三条信任边界

- **调度器与控制器**使用专用 mTLS 服务身份。控制器由证书登记确定集群并检查租户、目标节点和策略引用的授权范围。只有调度角色可提交归属意图。`policy_id` 指向已审批的策略，调度方无权在创建请求中夹带规则或密钥。
- **节点与控制器**在端到端 mTLS 上使用每台宿主独立的节点证书。控制器从验证后的身份确定 `cluster_id + node_id`。节点没有调度写权限、租户列表接口或按沙箱任意查询策略的接口。接收 `ready` 必须已有同节点、同运行的分配记录。该回执单独不能建立归属。
- **Worker 与本机 anf**使用 `/run/anf/worker.sock`，限制目录和套接字权限，核对 `SO_PEERCRED` 与受信 Worker 身份。Guest 不可达。PID、启动时刻、TAP 等只在本机传递。平台先建立独占、无旁路、默认隔离的网络，anf 再通过 pidfd、启动标识和入口回读核验。这里假设宿主及调度控制面可信，节点证书无法独立证明物理进程仍在运行。

### 标识和状态

| 字段 | 谁分配 | 约束 |
|---|---|---|
| `tenant_id + sandbox_id` | 调度系统 | 在集群内唯一定位逻辑沙箱。暂停和迁移保留，销毁后不复用 |
| `node_id + run_id` | 调度系统 | 指定宿主和本次 VMM 运行。恢复快照须分配全新的 `run_id`，即使回到原宿主 |
| `placement_epoch` | anf-policy | 每次接受新归属原子加一，持久保存最高值。暂停和销毁不重置。调度写入须比较 `expected_epoch` |
| `operation_id` | 调度系统 | 每次生命周期动作的幂等键。重试保留原值，新的业务动作分配新值 |
| `policy_id + policy_version` | 策略管理方 | 策略引用及其内容版本。恢复沿用当前审批关系并重新解析有效版本，快照内的历史规则无效 |
| `generation + expires_at` | anf-policy | 前者为节点快照水位，后者为每项绝对到期时间。续租提高快照版本，不能改变归属 |

操作阶段与节点绑定状态是两个维度。`preparing` 表示等待本地核验，`waiting_lease` 表示待旧租约结束，`applying` 表示已具备发放条件，`active` 表示已收到有效安装回执。`revoking`、`isolated`、`releasing` 依次表示收权中、已封网、等待退出与回收证据。终态为 `paused` 或 `destroyed`。`failed` 只说明操作失败，不能代替隔离证明。调度器按目标阶段或其已满足条件推进，允许查询时跳过短暂中间阶段。存储写权和卷挂载的交接始终由平台核实。

### 调度系统应接入的时机

| 平台动作 | 网络操作 | 向用户交付或返回的条件 |
|---|---|---|
| 新建沙箱 | 选宿主后提交 `create`，运行进程出现后 attach | 当前运行有有效的 `active` 回执，平台复核后交付 |
| 保存后暂停 | 冻结并保存前提交 `pause` 和 isolate，保存并停止后 detach | 控制器确认 `paused`，平台已验证快照可用 |
| 连接已有沙箱 | 已运行时只复核当前准入。只有实际从暂停恢复时才提交 `resume` | 同一恢复动作复用操作编号，所有并发连接等待同一结果 |
| 主动销毁或超时回收 | 按平台实际选择提交 `destroy`，自动暂停走 `pause` | 收到 `destroyed` 后再安全回收，保留审计 |

只制作副本且原运行继续运行时，不走本协议的暂停流程。用副本克隆成另一台沙箱须新建沙箱身份并单独审批。

## 1. 创建

`sb-001` 首次分配到 A，`expected_epoch=0`。控制器原子保留 `run-a1` 和代次 1，此时不返回业务规则。调度系统可以启动受隔离的 VMM 取得 PID，不依赖 Guest 内程序联网来完成 attach。

```mermaid
sequenceDiagram
    participant S as 调度系统
    participant P as anf-policy
    participant A as anf · 宿主 A
    S->>P: POST operations · create(A, run-a1, policy-web, 0)
    P-->>S: 202 preparing · epoch 1
    S->>S: 建独占入口并封闭业务，启动 VMM
    S->>A: PUT runs/run-a1 · 进程和槽位
    A->>A: 固定 pidfd，核验 TAP 与默认拒绝
    A-->>S: 204 本地绑定就绪
    A->>P: POST receipts · ready(1)
    A->>P: GET /v2/current
    P-->>A: 仅 A 的快照，run-a1 已获短租约
    A->>A: 核对运行与边界，安装规则并回读
    A->>P: POST receipts · applied(1, generation, policy_version)
    S->>P: GET operation
    P-->>S: active 与有效期
    S->>S: 复核仍为当前运行，开放业务
```

**完成条件**为同一归属已安装当前有效策略，节点仍在租期内且本机运行未失效。平台在拿到有效结果前保持业务隔离，不将实例交付用户。超时只查询原操作，不能重复创建另一条运行。

## 2. 暂停并保存快照

本接口的 `pause` 用于保存后退出。调度器先阻止新业务并提交 `pause`，`anf-policy` 停止向旧运行续租。Worker 调用本机 `isolate` 立即关流。即使节点暂时访问不了控制器，也要能关闭旧流。

```mermaid
sequenceDiagram
    participant S as 调度系统
    participant P as anf-policy
    participant A as anf · 宿主 A
    S->>P: POST operations · pause(A, run-a1, 1)
    P->>P: 停发活动租约，记住已发最大到期时间
    P-->>S: 202 revoking
    S->>A: POST runs/run-a1/isolate
    A->>A: 封闭入口，撤回入站，关闭连接与排队请求
    A-->>S: 204 本地已隔离
    A->>P: POST receipts · isolated(1, 剩余流为 0)
    S->>P: GET operation
    P-->>S: isolated
    S->>S: 冻结 VMM，持久化快照，停止旧进程并撤回存储写权
    S->>A: POST runs/run-a1/detach
    A-->>S: 204 解绑完成
    A->>P: POST receipts · detached(1)
    S->>P: POST proofs · stopped + snapshot_id
    P-->>S: paused · 保留 epoch 1 和旧租约上限
```

**本机封网与解绑分开**，避免 Worker 等关流而 anf 又等 VMM 退出。正常路径需要 `isolated`、`detached` 和可信停机证据三者齐全，后两者允许乱序到达。快照失败时保持隔离，不能自动恢复旧权限。仅本地文件模式允许冻结并保留原进程，使用 `paused` 空绑定并沿用同一 `run`。动态调度恢复时必须分配新的 `run`。

## 3. 跨宿主机恢复

平台选择 B，保留 `sb-001`，分配 `run-b1`。控制器比较旧代次 1 后签发新代次 2。迁移的是沙箱状态，A 的证书、私钥、账本、网络槽位、授权和已建立的网络连接均不迁移。

```mermaid
sequenceDiagram
    participant S as 调度系统
    participant P as anf-policy
    participant A as anf · 宿主 A
    participant B as anf · 宿主 B
    opt 暂停时 A 失联，已有可验证快照
        S->>S: 平台从外部隔离旧运行的网络与存储写权
        S->>P: 向原暂停操作提交 fenced 证据和 snapshot_id
        P-->>S: 核验通过才进入 paused
    end
    S->>P: POST operations · resume(B, run-b1, snapshot_id, 1)
    P-->>S: 202 preparing · epoch 2
    S->>S: B 建全新隔离入口，加载快照但暂不交付业务
    S->>B: PUT runs/run-b1 · 本机进程与槽位
    B-->>S: 204 入口核验完成
    B->>P: POST receipts · ready(2)
    opt 旧租约尚未到期
        B->>P: GET /v2/current
        P-->>B: 此项 warm，无规则和凭据，其他运行正常
    end
    P->>P: 核验旧运行已隔离、租约已结束，重算最新策略
    B->>P: GET /v2/current
    P-->>B: 仅 B 的快照，run-b1 active(2)
    B->>P: 安装并回读后 POST receipts · applied(2)
    S->>P: GET operation
    P-->>S: active · B / run-b1 / 2
    S->>S: 解除业务隔离，恢复服务
    opt A 重新联网
        A->>P: 迟到的旧运行回执
        P-->>A: 409 STALE_EPOCH，不改变 B 的授权
    end
```

- **A 离线**时由独立基础设施完成隔离，控制器核验 `fenced` 所引用的可信记录，记录必须绑定旧节点、运行、代次、网络和存储隔离。无法确认时停在撤权阶段。失联不等于隔离。没有有效快照也不能承诺恢复成功。外部隔离替代原节点的本地回执，不能缩短已发租期。
- **等待旧租约**时，允许 B 在隔离下预热。控制器原子检查发放账本，当前时间必须晚于旧运行最长已发截止时间和时钟误差余量。原审批被撤销时保持关闭。A 的后续快照不再包含该沙箱的业务规则，A 上其他沙箱不受影响。
- **恢复 Guest** 时，建议用 [Firecracker 的快照加载选项](https://github.com/firecracker-microvm/firecracker/blob/main/docs/snapshotting/snapshot-support.md) `resume_vm=false`。需要运行 Guest 做信任修复或探测时先保持独立业务隔离。核对新宿主签发链、时钟、镜像与快照身份，清理旧 DNS、连接池和 TLS 会话。Guest 无法可靠清理时按平台策略干净启动。已发出的上游写操作不得自动重放。

## 4. 销毁

`destroy` 撤销该沙箱的全部网络授权并保留退役记录。平台负责删除快照和回收磁盘。删除单个沙箱无需吊销整机证书、重启 anf 或删除共享策略。

```mermaid
sequenceDiagram
    participant S as 调度系统
    participant P as anf-policy
    participant B as anf · 宿主 B
    S->>P: POST operations · destroy(当前代次)
    P->>P: 锁定销毁意图，拒绝后续恢复、扩权和续租
    P-->>S: 202 已受理
    alt 存在运行或候选
        S->>B: POST runs/run-b1/isolate
        B->>B: 拦截新流量，关闭旧流和监听，撤回入站
        B-->>S: 204 已隔离
        B->>P: POST receipts · isolated
        S->>S: 停止 VMM 并确认写权撤回
        S->>B: POST runs/run-b1/detach
        B-->>S: 204 已解绑
        B->>P: POST receipts · detached
        S->>P: POST proofs · stopped
    else 已暂停且无运行
        P->>P: 核对已有停机证据，无需唤醒沙箱
    end
    P->>P: 保存退役标识、最高代次及租约上限
    S->>P: GET operation
    P-->>S: destroyed
    S->>S: 按平台保留规则回收隔离资源和快照
```

若 B 失联，可信的外部隔离证据可替代上述本机步骤。外部隔离须持续有效，直到旧运行彻底清理。若平台能证明候选从未启动且未发过活动授权，可用可核验的 `stopped` 记录完结，不能凭一次 attach 超时推断进程不存在。`destroyed` 表示网络授权已终止，不代表平台已经删除所有数据。

## 报文示例

使用同一租户 `tenant-red` 和沙箱 `sb-001`。示例均为虚构标识。以下四个命令依次提交，前一步完成后再执行下一步。

```json
[
  {"operation_id":"op-create","action":"create","expected_epoch":0,"node_id":"node-a","run_id":"run-a1","policy_id":"policy-web"},
  {"operation_id":"op-pause","action":"pause","expected_epoch":1,"node_id":"node-a","run_id":"run-a1"},
  {"operation_id":"op-resume","action":"resume","expected_epoch":1,"node_id":"node-b","run_id":"run-b1","snapshot_id":"snap-001"},
  {"operation_id":"op-destroy","action":"destroy","expected_epoch":2,"node_id":"node-b","run_id":"run-b1"}
]
```

将数组中的每个对象单独 POST 到 `/v2/tenants/tenant-red/sandboxes/sb-001/operations`。若从暂停态直接销毁，使用 `expected_epoch=1` 并同时省略 `node_id` 和 `run_id`。暂停结束前，平台向 `…/operations/op-pause/proofs` 提交对应证据，控制器通过受信来源查证 `evidence_id`，不能按客户端提供的任意 URL 抓取。

```json
{
  "proof_id": "proof-stop-a1",
  "kind": "stopped",
  "node_id": "node-a",
  "run_id": "run-a1",
  "placement_epoch": 1,
  "evidence_id": "evidence-a1",
  "snapshot_id": "snap-001"
}
```

启用宿主侧策略模板或环境目录时，受信 Worker 在登记请求中指定相应的 `template` 或 `environment`，名称须在本地目录中存在。仅允许在线访问的运行可指定 `online_only: true`。这三个字段可省略，控制面快照无法覆盖本地约束。同一运行重试须保持登记内容一致。环境绑定或在线限定的运行在管理通道不可达时立即关流，恢复网络连接不会重新激活旧运行。

恢复时的平台 Worker 向本机 `PUT /v2/runs/run-b1` 提交实际启动记录。每次调用都校验同一宿主的当前 PID 视图、槽位独占及 VMM 存活情况。平台在 attach 前提供独立的默认隔离，防止新入口存在无保护时间窗。

```json
{
  "operation_id": "op-resume", "tenant_id": "tenant-red",
  "sandbox_id": "sb-001", "placement_epoch": 2,
  "runtime": "firecracker", "pid": 1254, "start_ticks": 81532,
  "boot_id": "8d99097f-6248-408e-b01b-9d7d45512a29",
  "slot": {
    "netns": "slot-b1", "tap": "tap0",
    "guest_ip": "10.250.1.2", "guest_mac": "02:00:00:00:01:02",
    "listen_port": 15001, "dns": "10.250.1.1"
  }
}
```

控制器在 `GET /v2/current` 返回给 B 的一次快照示例。假设签发时刻为 UTC 2030-01-01 00:00:00。未就绪的候选不得读取规则。`warm`、`paused`、`retired` 仅含必要身份、状态和到期时间，不携带策略内容、凭据别名或其他节点的标识。

```json
{
  "node_id": "node-b", "generation": 410, "deny": ["10.250.0.0/16"],
  "bindings": [{
    "tenant_id": "tenant-red", "sandbox_id": "sb-001",
    "operation_id": "op-resume", "run_id": "run-b1", "placement_epoch": 2,
    "state": "active", "expires_at": "2030-01-01T00:00:27Z",
    "policy_id": "policy-web", "policy_version": 35,
    "rules": {"tcp": [], "domains": ["api.example.test"], "internal_domains": []}
  }]
}
```

以下为节点独立提交的回执示例。`ready` 只证明本地入口已受保护，`applied` 需完成策略安装和回读，`isolated` 需确认入口封闭、旧流和排队任务归零、入站路由已撤销或从未配置，`detached` 需确认旧进程退出和本地解绑。任何一步失败都不能发送成功回执。

```json
[
  {"receipt_id":"ack-1","operation_id":"op-resume","tenant_id":"tenant-red","sandbox_id":"sb-001","run_id":"run-b1","placement_epoch":2,"event":"ready"},
  {"receipt_id":"ack-2","operation_id":"op-resume","tenant_id":"tenant-red","sandbox_id":"sb-001","run_id":"run-b1","placement_epoch":2,"event":"applied","generation":410,"policy_id":"policy-web","policy_version":35},
  {"receipt_id":"ack-3","operation_id":"op-destroy","tenant_id":"tenant-red","sandbox_id":"sb-001","run_id":"run-b1","placement_epoch":2,"event":"isolated","ingress_closed":true,"remaining_flows":0,"inbound_withdrawn":true},
  {"receipt_id":"ack-4","operation_id":"op-destroy","tenant_id":"tenant-red","sandbox_id":"sb-001","run_id":"run-b1","placement_epoch":2,"event":"detached"}
]
```

## 并发、超时与故障约定

1. **先认证、再去重、最后比较代次。** 在集群和租户范围内按操作、证明或回执 ID 去重，绑定原调用主体、目标和规范化内容。相同内容重试只返回该操作的进度，不再分配新代次或续租。同一操作的本地动作按 `run_id + placement_epoch + operation_id + 方法和路径` 区分。旧回执重传可确认已收到，绝不能重新执行。节点重启保留隔离标记、最高代次和未确认回执，重新核验前不得开放。
2. **串行化同一沙箱的变更。** 比较当前状态、旧运行和代次后，在同一事务中更新归属、封锁旧主续租并记录操作。两个节点同时请求恢复只接受一次。`destroy` 可抢占未完成的创建或恢复，必须匹配当前代次和候选。已进入销毁的沙箱拒绝恢复。所有控制器副本共享强一致归属和租约账本，发放前原子核对当前归属并记下最长截止时间。缓存、异步通知及旧主断线不能替代此检查。
3. **分开控制面授权和实际生效。** 节点提交 `ready` 后立即拉取，当前实现最长约 6 秒轮询，预热期间约 1 秒轮询，租约最多 30 秒。等待换主时可按 `blocked_until` 再拉取。节点以 `applied` 确认每次成功安装或续租的快照版本，控制器核对实际发放记录、当前操作、运行、策略版本和未到期租约。仅凭 `GET`、`installing`、`202` 或历史成功响应不可放行业务。操作被替代或回执过期，查询旧操作须返回 `failed` 及 `SUPERSEDED` 或 `LEASE_EXPIRED`，保留原完成记录供审计。本机封网标记优先于到达较晚的活动快照。
4. **限制失联授权。** 没有当前运行的有效就绪或安装回执时停止续发。首次 `ready` 开启最多 30 秒的准入窗口，控制器在待交接时仅保留无业务权限的候选，等待超过就绪窗口时，节点在确认进程和隔离仍有效后使用新回执 ID 再报同操作的 ready。已获活动授权的运行不能靠重复 ready 续租。节点进程退出立即关流并报告 `failed`。不可达时禁止扩权，在线限定项立即停用，普通项最晚在已签租约到期时关闭。隔离回执须来自持久化的可靠通道，不能用可能丢弃的审计队列代替。
5. **保护相邻运行。** 正常等待交接返回 `200` 和该项 `warm`，无待机授权时返回完整的其他绑定。其他沙箱照常续期。禁止将暂时待机表达为省略已安装的绑定。已安装后，完整快照中省略该运行代表终止。同一 `run_id` 不得重新激活。证书认证、响应完整性、全局版本或共享防护失效仍按节点级别关闭。
6. **超时后对账。** 调度器按原操作 ID 查询。示例退避间隔为 0.2、0.5、1、2 秒，之后封顶 2 秒并加入抖动。超出平台等待预算只返回待处理或失败，不自动放行。若已签发活动租约但未收到安装确认，按可能已生效处理，执行销毁或隔离并等待旧租约结束。快照保存失败且进程仍在时，在同一隔离操作下重试保存。无法保存则显式销毁并保留故障记录，不把未完成的快照标记为可恢复。
7. **最小审计字段。** 记录调用角色、证书对应的节点、租户、沙箱、运行、操作 ID、代次、快照版本、策略版本、事件、控制器接收时间、结果、错误码及剩余连接数。域名按[审计配置](../features/audit.md)处理。禁止记录私钥、原始证明、完整凭据或快照内容。

| HTTP | 示例错误码 | 应对 |
|---|---|---|
| 400 | `INVALID_REQUEST` | 拒绝未知字段、重复键、非法状态字段和缺项 |
| 403 | `SCOPE_DENIED` | 角色或授权范围不符。认证握手失败可能没有 HTTP 响应 |
| 404 | `NOT_FOUND` | 仅向已授权调度主体表明对象不存在，不向节点披露归属 |
| 409 | `STALE_EPOCH`、`IDEMPOTENCY_CONFLICT`、`INVALID_TRANSITION` | 重新查询当前操作，旧消息不能改变新状态 |
| 503 | `AUTHORITY_UNAVAILABLE` | 权威存储不可用，不签发新权限。调度写入按原编号重试 |

`409` 只用于已认证的写请求冲突。节点快照拉取过程中不会用整节点错误来表示某一沙箱正在交接。操作接口的重试规则不改变既有快照请求对明确拒绝的处理。

## 与现有实现的边界及验收

通过 [控制器](../../internal/authority)、[节点](../../internal/hostv2)和[调度客户端](../../e2e/lab/cluster/controller.go)提供动态槽位、可靠回执、归属代次、证据文件核验和按运行等待。下表覆盖目标验收范围。[实测记录](../development/testing.md#v2-双宿主生命周期验收)区分已执行的组合与后续工作。

| 联调场景 | 验收信号 |
|---|---|
| A 正常创建，B 持有自己的合法证书 | B 不能取得 A 的任何业务规则，伪造 ready 无效，附带查询参数被拒绝 |
| 暂停时有长连接和排队请求 | 先收到零剩余的隔离回执，之后才允许保存。相邻沙箱长连接不中断 |
| 暂停中撤掉域名，之后恢复到 B | B 使用新运行、代次和最新策略，被撤域名无上游拨号，旧 A 回执无效 |
| A 失联或租约未结束 | 无可信证据不迁移。有隔离证据但旧租期未到时 B 仅可预热 |
| 两节点同时恢复，客户端丢失响应后重试 | 仅一次代次递增，只有被选节点可读策略，不重复创建 |
| 运行态和暂停态分别销毁 | 原授权不复活，无需唤醒已暂停沙箱，旧回执不能删除新槽位 |
| 节点重启、收权回执乱序、控制器副本切换 | 拒绝旧版本和重复激活，不丢失旧租约上限及退役标识 |

部署前提是平台能提供可信的旧运行停止记录或外部隔离证据，并能在交付前维持独立的业务隔离。具体证据系统及保存周期由部署方指定。
