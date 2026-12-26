# Firecracker ARM64 双沙箱功能实验

**适用范围**　两台 guest 只运行一个受限的网络测试 Agent，经 vsock 接受固定实验请求。未引入模型、业务身份或生产流量。Ubuntu 充当 Firecracker 宿主。只在获得授权的隔离环境中使用本实验目录。默认目标为真实 Firecracker，缺少 KVM 时直接停止。

跨宿主恢复使用[Mac 调度两台独立 Ubuntu](cluster/README.md)，验证快照传输、授权交接和越权拉取。该实验不依赖本页的双沙箱环境。

## 实验边界

| 部件 | 约束 |
|---|---|
| 宿主 | Ubuntu ARM64、systemd、可读写 /dev/kvm 且 KVM API 为 12、TUN、nftables、iproute2、util-linux、Python 3、OpenSSL。还需 ARM 虚拟化及中断控制器支持，KVM 设备存在仅为启动前检查 |
| 两个 Firecracker 实例 | 各 1 vCPU、256 MiB。共用只读内核与最小 initramfs 文件，各自使用独立内存和 TAP。只通过独立 Unix 套接字向 CID 3、4 的 vsock 9000 发送实验用例 |
| AgentNetFence | 在无公网默认路由的 ng-edge 网络空间运行，分别在 ng-slot-a 和 ng-slot-b 中接管 tap0。两个 guest 具有相同源 MAC 和 IPv4。只在槽位内加载专用规则 |
| 目标服务 | 独立的 ng-target，地址 10.77.0.2，响应 6379 和 6380 两个 TCP 回显端口，以及 80 和 443。两个测试域名共享该地址。网关使用独立挂载空间的 hosts 文件，不修改系统 hosts 或信任库 |
| 证书 | 此实验使用[单宿主信任模式](../../docs/deployment/issuer.md#选择客户端信任模式)。首次部署临时签发，guest 只得到本机二级 CA 和测试原站的信任锚，私钥不打包入 guest。该夹具不覆盖默认统一根的跨宿主恢复。测试原站证书仅 1 天有效，不用于长期运行 |
| 测试安全 | 不挂载宿主磁盘给 guest。Firecracker 以非 root 账户直接启动，未接入 jailer 和生产隔离编排。AgentNetFence 在实验中需有操作命名空间的特权 |

## 测试矩阵

- 基线共 34 条。A 可访问 6379 和 alpha.test，B 可访问 beta.test。双方均不能访问 6380、对方域名和未声明域名。验证 HTTP、HTTPS、DNS、直接访问 IP 和同站点多种方法及路径。
- 撤销 A 的域名授权共 7 条。保留 A 的 TCP 许可，验证 B 不受影响。
- 恢复共 2 条。为 B 追加共享 IP 的 443 权限后再测 6 条，确认四层可单独放行同 IP 的其他 HTTPS 站点，不连带放开 HTTP 或 DNS。
- 恢复初始配置后再测 4 条。每个业务请求携带唯一 ID，目标回执与对应沙箱、端口、方法和路径比对。业务拒绝还须有 AgentNetFence 的明确拒绝日志。DNS 拒绝需返回 REFUSED。超时、探针无回复、无证据不算通过。

**证据分层。** 内存测试使用真实 AgentNetFence 策略与代理、模拟拨号和解析器，只证明给定快照下的判定与数据转发。它不执行系统信号切换。Linux 结果必须另有两个运行实例、代理和目标记录。应用回执不等价于目标侧 SYN 抓包，验收首包时还需目标接口观测。

## 部署与回收

新版实验包使用 `anf`，在主模块目录用 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -buildvcs=false -o /指定的打包目录/anf ./cmd/anf` 构建。网关、探针、脚本与实验 CA 应配套更新。探针通过 `ANF_CA` 指定 CA 文件，切换策略前脚本会核对实际运行的二进制路径。现有实验的网络命名空间、服务名和回收标识保持不变，旧实例仍用对应版本的脚本管理。

交付包在目标上解压到全新、仅 root 可写的 /opt/nglab-arm64，先检查操作范围、摘要及宿主条件。在这个目录中以 root 运行以下入口。启动脚本只检查本机依赖，不安装系统包。

```bash
sha256sum -c SHA256SUMS
bash ubuntu.sh vsock
```

脚本拒绝覆盖既有实验槽位及同名服务。它创建 nglab-target、nglab-datagrams、nglab-guard、nglab-a、nglab-b 五个 systemd 临时服务。结果写入 results-vsock.json，配套 guard.log、origin.jsonl、a.log、b.log 和两套 nftables 回读记录。测试结束保留实例以供复核。重复验证时用 `python3 check.py "$PWD" --mode vsock`。失败先留证，检查服务和槽位状态。执行 `bash stop.sh` 只回收本目录记录的实例及命名空间，保留日志和证书材料。回收后再次实验应使用全新目录并重新签发证书。

如需分离诊断，有一个显式的 netns 模式，只可另行在独立环境验证网关。它用 veth 和进程替代 Firecracker，结果只写 results-netns.json，不能计入虚拟机实验。

## 撤权和协议复核

在已部署的独占实验目录中，确认两台虚拟机仍在运行、临时证书有效且策略已回到基线。以 root 串行执行 `ANF_CA="$PWD/ca.pem" python3 -B protocol_check.py`。测试会临时授予两个沙箱到合成目标的 TCP 443、6379 权限，切换时核对进程身份及新版本生效回执。完成或常规异常退出时尝试恢复初始绑定。检查 results-protocols.json 的 passed、restored 和 final_generation。强制中断后检查实际快照及 guard.log，必要时在该实验目录执行 `bash switch.sh restore`。

- groups 保存每次撤销与连接上的请求。每条控制连接只持有一条业务连接，禁止自动重拨。对 A 先读对端关闭，再试复用。B 在切换期间持续收发。四层转发还核对原站连接 ID 及回收前的关闭记录。域名代理逐请求新建上游连接，只要求 guest 端复用。
- live 在每个 guest 都收到响应内容后撤权。HTTPS 域名代理每条连接一条流，TCP 443 透传每条 HTTP/2 连接同时两条流。只向本地实验服务请求 /live，每条流正常结束时应返回 50 个数据块及结束标志。该路径仅用于构造流量。
- fresh 用严格 h2、双协议协商、重连和拒绝请求验证实际协议、目标 SYN 增量和审计事件。datagrams 对普通 UDP 8443、QUIC 握手和 HTTP/3 请求各自先跑 ng-edge 正对照，再对两个 guest 逐一比对 TAP 入包、实际丢弃及目标 UDP 和 TCP SYN 计数。计数仅在独占且无并行测试时有效。
- 流量目标使用 streamorigin，UDP 和 HTTP/3 使用独立的 datagrams 模块。它们仅用于实验。重新构建时用与 AgentNetFence 相同的 Linux ARM64 目标编译 e2e/lab/agent、e2e/lab/guestinit、e2e/lab/streamorigin，并在 e2e/lab/datagrams 目录执行 `GOWORK=off go build -mod=readonly -trimpath -buildvcs=false -o /指定的打包目录/datagrams .`。将所有程序、实验脚本、内核、Firecracker 及许可证装入新目录，重新生成 SHA256SUMS。不得把实验目录内的私钥放入分发包。

## 双运行暂停、恢复和全局禁区

仅在 UTM Ubuntu 的独占实验目录中以 root 执行 `python3 lifecycle_check.py`。先完成 `bash ubuntu.sh vsock` 并确认已恢复初始授权、两个 guest 和网关均在运行。将 [lifecycle_check.py](lifecycle_check.py) 与 [protocol_check.py](protocol_check.py)、[check.py](check.py) 和 [datagram_check.py](datagram_check.py) 随实验包一同部署。需要 Python 提供 `os.pidfd_open` 和 `signal.pidfd_send_signal`。不得与其他切换、流量或槽位复用实验并行。

- 脚本固定使用当前目录的 `anf` 与 `node.json`。先检查 guard.pid、systemd 主进程、可执行文件、参数及 ng-edge 网络命名空间，重载前再次比对并通过原进程的 pidfd 发送 SIGHUP。只向本实验的两个 vsock 及固定合成目标发探针。
- 用临时变更文件执行 `anf update` 暂停再恢复 B，各重放一次，要求旧版本被拒绝且快照字节未变。每次核对发布回执、guard.log 的激活事件和 `anf status -state node.json.state`。A 的 6379 原连接必须跨变更保持同一个目标连接 ID。B 暂停时要求旧 HTTP 连接关闭。新探针还须有该槽位透明接管链末尾丢包增量、目标 SYN 零增量且无回执，超时本身不构成阻断证据。
- 通过完整快照把合成目标加入全局禁区，再移除。核对两侧原连接撤权事件、客体连接关闭、目标连接关闭与新连的 SYN 和回执。DNS 另核对已授权名称的成功应答、跨运行查询的 REFUSED 和地址越界时的 SERVFAIL。
- 正常结束时共推进 5 个版本，最后一版恢复原配置内容。普通异常退出时也尝试用更高版本恢复。检查 `results-lifecycle.json` 的 `passed`、`restored`、`switches`、`flows`、`fresh` 和 `dns`。强制中断后先核对快照、进程、状态与日志，恢复前保持测试槽位隔离。此脚本不改变 TAP 或执行物理槽位复用。

## 同运行连续替换授权

沿用上一节的独占环境、初始策略和进程核验，单独执行 `python3 lifecycle_check.py --incremental`。该模式只运行连续替换，写入 `results-incremental.json`，不覆盖 `results-lifecycle.json`。它要求两个 guest 仍使用原运行身份，应在退出、复用槽位之前执行。

- 只对 A 的 `boot-a` 连续执行 16 次 `anf update` 的 `replace` 操作。前两次只增删回显端口 6380。A 的原 6379 连接须在两次变更后都有新业务回执、目标连接 ID 相同且没有新 SYN。B 的 HTTP 连接跨全部变更保持客体端口、网关连接 ID 和安装版本，每次请求分别核对目标 SYN 与回执。
- 第三次清空 A 的权限，要求原 6379 连接关闭并取得撤权记录和目标关闭回执。随后依次放行单个端口、换端口、同时放行、改用网段、仅域名及混合规则，再移除、清空、重新授权。网段用例对同一地址 `10.77.0.2` 分别核对 6379 落在 `10.77.0.2/31` 内、6380 落在 `10.77.0.0/31` 外。所有探针均指向实验目标。空规则应全部拒绝。
- 每次激活后重新探测两个回显端口、alpha.test 的 DNS 及 HTTP。核对 `switches` 的发布、激活和状态，`flows` 的 2 条原连接，`ports` 的 33 次新连（含初始 6380 拒绝），`dns` 和 `fresh` 各 16 次。拒绝须有明确结果、目标零新增 SYN，业务探针还须零目标回执。
- 第 16 次替换恢复初始内容，要求 `passed` 和 `restored` 均为真，`final_status` 的版本比初始版本高 16。中途失败时尝试用更高版本的完整快照恢复。强制中断按上一节处理。

## 满载和邻居隔离

在手工接管的 vsock 实验恢复初始授权后，串行运行 `python3 -B pressure_check.py`。每轮让 A 用满四条连接，验证超额拒绝、两条待撤 HTTP 和两条保留 TCP，并用 B 持续发请求。三轮后恢复配置。保留 `results-pressure.json`，按[满载实验说明](pressure.md)分别核对内部撤权时间和外部回执。协议实验使用 `ANF_CA="$PWD/ca.pem" python3 -B protocol_check.py`。完成后执行 `bash stop.sh`。

## 双地址与网关故障

从全新实验目录执行 `bash ubuntu.sh paired`。该模式保留手工接管和 53 项基线，在合成目标的 test0 上额外登记 `10.77.0.6/32`。只有实验出口有对应的专用路由。两个地址各有一个 SYN 计数器，均由本次构建的 streamorigin 监听 6379。guest 使用配套的新 agent。该模式可以串行运行上述手工模式的其他实验。

- 执行 `python3 -B paired_check.py`。它先核对第二地址的计数器，再为 A 连续替换 9 次许可。每步复查仍有权的原连接、失权连接的两端关闭及相邻 B。两地址各做 10 次新连，对照原始目的、实际对端、目标接收地址、连接 ID 和回执。检查 `results-paired.json` 的 `passed`、`restored`、20 条端口探针及 7 条流。
- **最后才执行** `python3 -B outage_check.py`。仅适用于可销毁的手工 vsock 或 paired 实验。脚本锁定配置，核对单元、工作目录、命名空间、进程集合和空闲状态，再经原 pidfd 向本实验的网关发送 SIGKILL。此时没有用户态监听。A 和 B 各自探测 HTTP，A 再探测 TCP 6379。每次必须出现内核丢弃、目标 SYN 零增量且无应用回执。
- 脚本等旧临时单元回收，保留原始状态文件，以更高版本重启同一实验网关。检查 `results-outage.json` 的 `passed` 和 `restored`，以及故障前、中、后共 9 次请求。该检查只针对上述三个阶段，不测切换瞬间的每个包。保存结果后立即执行 `bash stop.sh`。遇到异常先核对所属目录和实验单元，保持隔离并回收。

## 受管接管和槽位复用

在未启动过的独立实验目录部署同一套程序和脚本。还要从主模块构建 `CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -mod=readonly -trimpath -buildvcs=false -o /指定的打包目录/anf-exit ./cmd/anf-exit`。将可执行的 `anf-exit`、[managed_check.py](managed_check.py) 和 [exit_check.py](exit_check.py) 一并列入 SHA256SUMS。不要在已有实例目录运行。

1. 以 root 执行 `bash ubuntu.sh managed`。启动合成 guest 后先获取 VMM 身份，执行 `-takeover -inventory`。在自动接管和监听核验完成前不发业务请求。运行 53 项基线，随后通过已核验的 pidfd 终止 A，观察 B 的原连接和迟到版本。
2. 脚本确认 A 的原网络空间为空且身份仍匹配，销毁后重建同名槽位、TAP 和新 VMM。用新运行标识核对授权前后的 6379 请求、目标 SYN 及回执。检查 `results-vsock.json` 和 `results-managed.json`。这里只能使用一次性合成沙箱。
3. 上一步通过后可立即执行 `python3 -B exit_check.py`。它替换新运行的配置，临时启动本地代发服务，使用实验原站 CA。检查 `results-exits.json` 的 5 条记录。该实验结束时保持受限的临时授权，失效后不能继续沿用。
4. 保存结果和日志，执行 `bash stop.sh` 回收本目录的实验单元和网络空间。失败时也要核实进程、目录、命名空间归属和回收结果。不要分发生成的证书私钥。

## 在源码目录复核内存测试

在仓库根目录中使用已安装的 Python 3、Go 及 OpenSSL 3 执行。临时目录中生成的密钥用于本次本地测试，请勿与结果一起分发。

```bash
set -e
work=$(mktemp -d)
cp e2e/lab/configure.py "$work/"
bash e2e/lab/certs.sh "$work"
python3 "$work/configure.py" fixtures
python3 e2e/lab/check.py "$work" --mode plan
ANF_LAB_FIXTURES="$work" go test -count=1 -race -run '^TestLabMatrix$' ./internal/proxy
```

## 来源

[Firecracker 官方 v1.19.0](https://github.com/firecracker-microvm/firecracker/releases/tag/v1.19.0) ARM64 发行包已按 GitHub Release 元数据和包内 SHA256SUMS 核对。客体使用 [Firecracker CI Linux ARM64 6.18.65](https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/20261223-b7cee793f541-0/aarch64/vmlinux-6.18.65)，配置随包。已核对对象大小和分片 ETag，另记录本地 SHA-256。[官方启动说明](https://github.com/firecracker-microvm/firecracker/blob/v1.19.0/docs/getting-started.md) 列出 KVM 及启动条件。
