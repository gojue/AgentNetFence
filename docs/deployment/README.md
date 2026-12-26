# 部署与调度接入

[E2B 与 ANF 架构图](../architecture.md#e2b-调度与网络管控) · [八个接口与时序图](../api/README.md) · [OpenAPI 3.1](../api/openapi.yaml) · [双宿主部署与验收](../../e2e/lab/cluster/README.md)

控制器和宿主只支持当前的 `/v2` 网络生命周期 API。没有版本协商、旧协议回退或旧账本转换。控制器账本记录沙箱归属、已发租约和操作结果，宿主状态记录已接受的授权版本与待发回执。启动时只按当前结构校验，校验失败即停止。

升级测试环境前先排空业务，同步更新控制器、模拟器、节点和 Worker。模拟器配置不接受 `protocol`，远程节点启动文件不接受 `instances`。同一环境重启时使用该环境的账本和节点状态，防止已撤销的授权重新生效。新环境使用独立的身份和空目录。

首次接入先确认[运行身份与宿主网络条件](runtime.md)，再按[证书](issuer.md) → [控制面](policy-server.md) → [数据面](data-plane.md)的顺序部署。只用本地文件管理策略时，参阅[本地策略生命周期](../features/lifecycle.md)。

## 1. 准备控制器

1. 按[签发与信任](issuer.md)准备节点签发材料及镜像信任锚，另行签发管理服务、调度器与各宿主的 mTLS 身份。
2. 按[控制面部署](policy-server.md)登记证书指纹和调度范围。使用 `anf-policy init` 首次建账，`check` 核查，`serve` 启动。重启不执行 `init`。
3. 由审批方发布版本化策略。示例租户 `tenant-red` 引用 `policy-web`。发起调度的主体不能写入审批或证据目录。

## 2. 节点和本机 Worker

在每台 Linux 宿主按[数据面部署](data-plane.md)准备独立的启动文件与检查点。空节点运行 `anf fetch --remote FILE` 只应读到本节点的空绑定。启动 `anf serve --remote FILE --state STATE --takeover` 并核验私有 Worker socket。先准备默认隔离的网络资源，再由 Worker 动态登记进程。具体拉取与重试见[版本、续租与故障](data-plane.md#版本续租与故障)。

## 3. 调度与可信证据

依照[四个调度流程](../api/README.md)发送 `create`、`pause`、`resume`、`destroy`。只有当前操作的 `active`、正确的运行与代次、匹配的策略版本和未过期的安装回执才允许交付。`202` 只代表已受理。同一请求在超时后保留原编号。已被替代的操作返回 `failed/SUPERSEDED`。

平台证据源在 `evidence_dir/<evidence_id>.json` 提供事先核实的独立记录。以下为暂停后的停机证据示意。

```json
{
  "cluster_id":"demo","tenant_id":"tenant-red","sandbox_id":"sb-001",
  "operation_id":"op-pause","kind":"stopped","node_id":"node-a","run_id":"run-a1",
  "placement_epoch":1,"snapshot_id":"snap-001","evidence_id":"evidence-a1",
  "network_isolated":true,"storage_isolated":true
}
```

`proofs` 请求提交 `proof_id` 和对应证明的引用，控制器另行核对集群、沙箱、归属、快照和两项隔离事实。`stopped` 正常还需节点的 `isolated`、`detached`。仅对可证明从未就绪或发放许可且从未启动的候选可附 `never_started: true`。`fenced` 可替代失联节点回执，须由独立基础设施确认网络和存储都已隔离，不能缩短旧租期。暂停需要快照 ID，销毁省略该字段。

若暂停时无法保存快照，继续以原暂停操作完成 isolate、停机和 detach。待两个本机回执齐全，可提交带原节点和运行 ID 的 destroy，控制器保留两项隔离事实，要求新的销毁停机证明。不得将失败的快照标为可恢复。

实验中 Mac 上的测试代码扮演审批方及平台证据源，依据已核验的宿主停机和解绑结果写入专用目录。真实平台须将这两项写权限与日常调度凭据隔离，单靠客户端自报或一次超时无法证明安全移交。
