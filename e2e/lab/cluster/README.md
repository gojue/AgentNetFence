# macOS 调度与双 Ubuntu 宿主验收

本实验让一个 Firecracker 沙箱先在 A 运行，暂停并释放 A，再在 B 恢复，最后销毁。适合验证调度归属、租约、撤权和换主后的实际出站权限。目标均为合成站点，不需要 AI 模型、真实业务凭据或公网出站。

## 双宿主部署拓扑

[![macOS 调度两台独立的 UTM Ubuntu，节点通过 SSH 反向隧道访问策略服务，Firecracker 快照从 A 经 Mac 管道传给 B](../../../images/agentnetfence-utm-topology.png)](../../../images/agentnetfence-utm-topology.svg)

[拓扑图 SVG](../../../images/agentnetfence-utm-topology.svg) · [三方逻辑架构](../../../docs/architecture.md#e2b-调度与网络管控) · [跨宿主恢复时序](../../../docs/api/README.md#3-跨宿主机恢复) · [验收判据](#v2-验收判据)

左右两侧画的是**同一沙箱先后运行的两个位置**。实验期间两台宿主各有自己的 Worker、`anf` 和测试目标。A 停机解绑并完成证明核验后，调度器才向 B 移交沙箱。B 保留 `sandbox_id`，使用新的 `run_id`，归属代次 `placement_epoch` 从 1 增至 2。

| 位置 | 运行内容 |
|---|---|
| macOS | [Go 调度模拟器](main.go)通过私有 Unix socket 接收实验请求，使用[调度器证书](controller.go)向 `anf-policy` 提交归属操作并查询执行进度。控制器独占持久账本。 |
| 两台独立 Ubuntu ARM64 | [宿主 Worker](worker_v2.py)在 VMM 之前启动 `anf serve`。通过受限 Unix socket 动态登记、隔离和解绑。Worker 还负责真实 Firecracker、快照和合成目标。 |
| Firecracker guest | [实验探针](../agent)通过 vsock 接收请求。验证引导标识或持久标记、证书签发者、目标 SYN 和回执。 |

**蓝色虚线表示管理请求。** 调度器通过两条独立的 [SSH 会话](transport.go)启动 Worker，以标准输入和输出交换 JSON。每台宿主的 `anf` 通过[本地转发进程](worker.py)连接策略服务。节点网络命名空间内的 `127.0.0.1:8443` 转到 `relay/policy.sock`，SSH 反向隧道再转到 Mac 的 `127.0.0.1:18444`。节点与控制器完成端到端 mTLS，节点只拉取自己的策略并上报回执。

**绿色实线表示当前宿主内的业务流量。** Worker 通过 Firecracker API 控制 VMM，通过 vsock 指挥探针。探针的 HTTPS 请求从独占 `tap0` 进入 `anf`，获准后才连接本机隔离网络中的 `streamorigin`。

**橙色实线表示恢复文件的传输路径。** 调度器在 Mac 上用进程管道连接两条额外的 SSH 流，将文件从 A 转发给 B，两端校验 SHA-256，Mac 不保存快照副本。内存恢复传输 `vm.state` 和 `vm.mem`，磁盘冷启动传输 `data.img` 和 `initrd.cpio`。旧租约等待期内 B 可以预热，此时没有业务授权。新策略安装并确认后，探针验证 `alpha.test` 可达、暂停期间撤权的 `beta.test` 被拒。

**必须使用两台独立的宿主**，禁止在单台 Linux 上以进程、网络命名空间或不同证书模拟两个宿主。调度器核对 SSH 目标、启动 ID 和证书指纹。每台使用独立的 KVM 与内核。SSH 仅传送调度命令、快照流和端到端加密的管理流量。

本实验使用[网络生命周期 v2](../../../docs/deployment/README.md)。操作、证明、快照、回执和本机调用遵循[接口与时序](../../../docs/api/README.md)。`/v1/experiments` 只是模拟器本地实验 API 的版本，与控制面协议版本相互独立。调度模拟器不提供 E2B 产品 API。

## 已部署环境复跑

`scheduler.json` 只包含两台宿主的 `a`、`b` 配置与 `policy_port`。不再提供协议选择，含 `protocol` 的配置会被拒绝。升级已有动态调度环境时，等待调度器空闲并确认没有活动实验，再同步更新两侧的二进制和启动参数。Mac 使用 `anf-policy serve`，Ubuntu 使用 `anf serve` 和 `anf status`。[打包脚本](setup.py)从仓库的 `e2e/lab/` 读取文件。远端仍在节点目录的 `lab/` 下保留 `cluster/worker.py`、`cluster/worker_v2.py`、`handoff/probes.py`、`handoff/microvm.py` 和 `mkinitrd.py`。保持原证书、目录、审批、账本和节点水位。已有环境禁止再次运行全新部署脚本。

从仓库根目录执行。将 `ROOT` 指向现有的私有运行目录。检查两台宿主仍为部署时的启动实例，当前没有其他实验占用。以下命令会启动真实的双宿主实验。

```sh
ROOT="$HOME/anf-lab"
curl -fsS --unix-socket "$ROOT/sim.sock" http://localhost/healthz
python3 e2e/lab/cluster/accept.py --root "$ROOT"
```

[验收客户端](accept.py)为每组生成新 ID。依次执行统一根内存、单宿主中间 CA 内存、统一根磁盘和单宿主中间 CA 磁盘恢复。前三组自动执行，第四组通过 API 手动推进并验证越序拒绝和续租。第五组保存后从暂停态直接销毁，不在 B 唤醒沙箱。每组必须返回 `phase=destroyed` 和 `outcome=passed`。失败时先检查现场，重试相同 ID 不会重新执行。

### 单次调度

```sh
ID="demo-$(date +%s)"
BASE=http://localhost/v1/experiments
curl -fsS --unix-socket "$ROOT/sim.sock" "$BASE" -H 'Content-Type: application/json' \
  -d "{\"id\":\"$ID\",\"mode\":\"root\",\"storage\":\"memory\",\"manual\":true}"
curl -fsS --unix-socket "$ROOT/sim.sock" "$BASE/$ID"
```

将 `manual` 改为 `false` 可自动走完整个生命周期。手动时重复 GET 观察 `phase`，**仅在对应阶段执行下一条命令**。`generation` 是最近同步到的节点快照水位，安装成功须核对 `applied` 回执和操作的 `active` 状态。

| 等待阶段 | macOS 操作 |
|---|---|
| `running` | `curl -fsS --unix-socket "$ROOT/sim.sock" -X POST "$BASE/$ID/pause"` |
| `paused` | `curl -fsS --unix-socket "$ROOT/sim.sock" -X POST "$BASE/$ID/resume"` |
| `restored` | `curl -fsS --unix-socket "$ROOT/sim.sock" -X POST "$BASE/$ID/destroy"` |
| `destroyed` | 继续 GET 直至 `outcome` 离开 `pending`，确认宿主清理成功。 |

一次只受理一个实验。ID 为小写字母开头的 1 至 40 个小写字母、数字或连字符。`mode` 为 `root` 或 `intermediate`，`storage` 为 `memory` 或 `disk`。新作业返回 202，相同 ID 同参重试返回已有状态，参数冲突、占用或动作越序返回 409。每个手动阶段最多等待 2 分钟。总超时 10 分钟。节点自行拉取和续租，暂停后停止续租。可在自动请求中加入 `"destroy_paused":true` 验证从暂停直接销毁。

## v2 验收判据

1. **创建**。调度方提交 `create`，重复请求不增加代次，修改同一操作内容返回 409。A 就绪前读不到业务规则。Worker 按真实 VMM 调用 attach，等待 `ready`、安装检查点和控制器确认的 `applied`。A 可访问 `alpha.test`、`beta.test`，访问 `forbidden.test` 及直接通过 IP 连接均被拒绝。
2. **身份**。节点只能读到自己的绑定。冒充对端的请求头和查询参数返回 400。未登记证书、节点提交调度操作、非归属节点提交 ready 和调度器读取节点快照均返回 403。换主后旧 A 提交新的过期代次回执须返回 `409 STALE_EPOCH`。
3. **暂停**。HTTPS 长连接同连接续租。执行 pause 与 isolate 后检查原连接关闭、剩余连接为零、新请求入口丢弃。冻结并保存，停止 VMM 后 detach。缺少来源记录的外部隔离证明须被拒绝。平台以已确认的退出与回收结果生成停机证据，操作进入 paused。
4. **恢复**。暂停期间由实验审批夹具撤回 `beta.test`。带快照 ID 和旧代次申请 resume，新的归属代次为 2，另一份旧代次请求被拒绝。两条 SSH 流经 Mac 管道传输固定快照文件并在两端校验摘要。完整内存恢复保留引导 ID，加载后待入口核验才恢复 CPU。磁盘冷启动核对新引导 ID 和旧盘标记。自动验收要求旧租约等待期内 B 只得 `warm`，无规则和凭据，实际请求无上游 SYN。若手动暂停时间超过租期则可直接等待生效。
5. **最新授权**。统一根免换锚。单宿主模式先验证确切的未知 CA，再用临时 nftables 规则封闭唯一上游，切换预置的 B 公共证书。强制新握手，核对 B 签发链。`alpha.test` 必须成功，`beta.test` 必须记录 `DOMAIN_NOT_ALLOWED` 且目标端无 SYN 和业务回执。
6. **销毁**。活动态要封网、关闭长流、停机、解绑和确认销毁证据。暂停态复用已核验的停机事实。最终两端只得空绑定，复活请求必须被拒，所有脚本完成清理。实验账本保留历史代次和租期。

## 全新部署

仅在两个专用的隔离 Ubuntu ARM64 上使用。需要相容的 KVM、TUN、CPU、同版 Firecracker、相同内核、Python 3.12 以上、OpenSSL、nftables、iproute2、util-linux、`nobody` 账号和可用的 SSH Unix socket 反向转发。先分别核实 SSH 主机密钥并固定在 known_hosts 中，确认非交互 SSH 与 `sudo -n` 可用。克隆系统应重置重复的主机身份和 SSH 主机密钥。启动 ID 只能防止误连，无法代替独立的 SSH 身份。

Mac 需要 Go 1.26.x、Python 3、OpenSSL 3、curl、OpenSSH 和构建依赖。确保 Ubuntu 和 Mac 的时钟同步，Mac 不休眠。以下脚本要求 Mac 目录和两端 `/var/tmp/anf-v2-842d` **均不存在**。目录请选短路径以适应 Unix socket 的长度限制。示例中的主机名和文件路径需替换为实验环境实际值。

```sh
ROOT="$HOME/anf-lab"
python3 e2e/lab/cluster/setup.py --root "$ROOT" --a lab@host-a --b lab@host-b \
  --fc /opt/lab/firecracker --kernel /opt/lab/Image
```

[初始化工具](setup.py)创建独立实验目录，构建各端二进制，签发并拆分分发实验身份，登记独立的调度器和两个节点。它执行一次 `anf-policy init` 和 `check`，初始无运行。宿主只获得本站的管理及签发私钥、对方中间 CA 公共证书、本站目标材料以及专用的未登记负例凭据。根私钥不出临时签发目录，叶证书和中间 CA 有效期为 7 天。不要设置全局系统信任。此工具只用于新建，不能对已登记节点重跑或复制整个目录。

在 Mac 的两个终端中分别设置相同的 `ROOT` 并按顺序启动。保留控制器日志用于关联操作和回执。

```sh
umask 077
"$ROOT/bin/anf-policy" serve -config "$ROOT/policy/server.json" 2>>"$ROOT/anf-policy.log"
```

```sh
umask 077
"$ROOT/bin/anf-e2b-sim" -config "$ROOT/scheduler.json" 2>>"$ROOT/anf-e2b-sim.log"
```

默认控制器监听 `127.0.0.1:18444`。宿主独立网络命名空间内的 `127.0.0.1:8443` 通过 SSH 隧道连接控制器，TLS 在节点和控制器之间直接终止。生产部署应按实际域名和 PKI 配置。调度套接字为 `0600`，持有该用户权限即可触发宿主操作。勿向公网或 guest 转发。

## 证据与恢复

- Mac 的 `evidence/<id>.json` 是最终状态，`evidence/<id>.jsonl` 逐条记录阶段、发布、安装、越权读取、探针与回收。`info` 行给出 Ubuntu 上的私有日志目录。控制器拒绝原因见 `anf-policy.log`。不要向 Git 添加私有运行目录、证据、证书或密钥。
- 失败时模拟器按当前已知归属尝试销毁，不伪造隔离或停机回执。失联时不能假定宿主已清理。等待旧租约失效，逐台核对本次日志中的 PID、槽位、`node/archive` 和 `node/vm-*`，先隔离异常运行。未确认归属的文件不会自动删除。不要清空账本、节点状态或降低版本。重启宿主后应先重新核实 SSH 密钥、地址、启动 ID 和证书指纹，再在空闲时更新私有 `scheduler.json` 并重启模拟器。
- 实验结束并确认 `busy=false` 后可停止调度器再停止控制器。停止正在运行的进程、宿主宕机或时钟异常均需人工核对现场。原始日志保存在实验目录，长期使用应安排受控归档与清理。
- 仅覆盖可信实验宿主间的 A → B 受控移交。没有验证跨物理机故障隔离、真实 E2B、云存储写权限交接、生产信任分发、进程崩溃后的自动接管或大集群性能。
