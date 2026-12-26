# 双沙箱交互登录

以下示例假设管理端已配置两个 OpenSSH 别名。在终端选择一个即可进入对应的 Debian 13 ARM64 沙箱，退出用 `exit`。每台沙箱以 root 登录，有独立的 3 GiB 可写 ext4 磁盘。保留原有 1 vCPU、256 MiB 内存和 vsock 9000 测试 Agent。

```sh
ssh sandbox-a
ssh sandbox-b
```

需要运行单条命令或传文件时，可直接复用别名。

```sh
ssh sandbox-a 'hostname && ip -br addr'
ssh sandbox-b 'hostname && node -v'
scp ./demo.py sandbox-a:/root/
```

## 管理通道

在管理端为两台沙箱分别配置 SSH 别名，每台使用独立的宿主转发密钥和 guest 登录密钥。私钥留在管理端。固定两台 guest 的主机公钥，重建后从已认证的宿主核实新主机公钥，再更新对应条目。

宿主账号的两条新增公钥均使用 `restrict` 及固定命令，只能调用 [bridge.py](bridge.py) 进入指定的 Firecracker Unix socket。桥接器发送 `CONNECT 2222` 后转发 SSH 数据。guest 内的 socat 将该 vsock 端口接到回环上的 sshd。只接受公钥认证，禁用 SSH 转发，未在宿主或 guest 的业务网卡新增 TCP 管理端口。

## 网络边界与复核

两个 guest 均使用 10.250.1.2，由宿主上独立的 netns 和 TAP 隔离。基线中 A 可访问 alpha.test 和合成目标的 TCP 6379，B 可访问 beta.test 和 TCP 6380。交叉 HTTPS、交叉 DNS 和交叉 TCP 均应拒绝，拒绝时没有目标 SYN。内外网出口继续受既有策略控制，未开放公网软件源。

```sh
ssh sandbox-a 'curl -fsS https://alpha.test/'
ssh sandbox-b 'curl -fsS https://beta.test/'
```

交互环境用 `bash e2e/lab/certs.sh <新目录> --interactive` 签发 30 天的实验原站和网关证书。普通 E2E 继续使用短期证书。复测前核对 Ubuntu 与两个 guest 的 UTC 时钟、原站和网关的证书有效期以及 guest 的 `/etc/ng-lab/ca.pem`。只分发公有信任材料。SSH 使用独立密钥，不受原站证书的影响。TLS 校验失败和 HTTP 502 不能证明策略拒绝。

[guest 时钟检查](rtc-sync.py)读取虚拟 RTC。交互镜像安装后每 30 秒检查一次，落后超过 2 秒时只向前校正。系统时间超前 3 秒以上或落后超过一天时停止校正，需核查宿主时钟。不能用关闭验签来处理证书或时钟故障。

## 用脚本验收远程变更

[双宿主验收](../cluster/README.md)通过调度接口验证策略变更。下文保留独立双沙箱的手动探测方法。

由可信平台调整实验审批。每次扩权和撤权后分别核对节点激活回执，再运行对应脚本。

[traffic.py](traffic.py) 只依赖 Python 标准库。把文件装入各自的 `/root/anf-traffic/traffic.py`。脚本按 guest 主机名选择**期望结果**，授权身份仍由宿主确定。脚本没有控制器权限，不修改授权。下列实验使用合成目标 `10.77.0.2` 和网关 DNS `10.250.1.1`，要求 A 有 `alpha.test` 与 TCP 6379，B 有 `beta.test` 与 TCP 6380。不要给共享地址的 80 或 443 添加四层许可。

从管理端串行调用已有 SSH 别名，分别记录放行和拒绝期间的目标 SYN 计数。脚本逐条输出 JSON，结果不符时以非零状态退出。

```sh
for group in allow deny
do
  for guest in sandbox-a sandbox-b
  do
    ssh -T "$guest" "python3 -B /root/anf-traffic/traffic.py --suite all --group $group" || exit 1
  done
done
```

- 默认 `--suite basic` 每台 10 项，覆盖 UDP 和 TCP 的 A 记录查询、两个 TCP 回显端口、HTTP GET 与 POST。单独的 `--suite https` 每台检查 2 个站名。客户端直接拨合成地址并独立设置 Host 和 SNI，避免 DNS 拒绝掩盖代理检查缺失。HTTPS 始终验签。
- `--suite all` 每台共 12 项。先测基线，再由可信发布方为 A 增加 `beta.test`，其余规则保持不变。确认 [anf-policy](../../../docs/deployment/policy-server.md) 已供给更高版本且节点完成激活后，在上述命令中添加 `--grant-beta` 重测，预期 A 放行 10 项、拒绝 2 项，B 仍各 6 项。收回 A 的临时许可后去掉该参数，复核基线。
- 用 `id` 比对 `origin.jsonl` 中的回显、HTTP 及 HTTPS 回执。普通 DNS 无原站业务回执。检查 [审计日志](../../../docs/features/audit.md) 的 VM、运行、决策、阶段与实际对端。guest 的测试 ID 与网关生成的请求编号彼此独立。授权拒绝组应无新增目标 SYN 和业务回执。不要将客户端观测单独当作验收结论。

### 撤权时保留其他原连接

在 A 已临时获准访问 `beta.test` 时，分别执行 `ssh -T sandbox-a 'python3 -Bu /root/anf-traffic/traffic.py --session'` 和对应的 B 命令。保持两个 SSH 会话，每次只发送一行 JSON，等两台均回复当前阶段的 `ok=true` 再继续。全程保证两侧租约持续有效，使用更高版本续租。

| 阶段 | 标准输入 | 预期观测 |
|---|---|---|
| open | 启动后自动输出 | 两台各创建一条 `beta.test` HTTP/1.1 连接和一条原有获准端口的 TCP 连接，取得首份回执 |
| before | `{"phase":"before"}` | 在原套接字上再次发送新的 ID，两个协议均取得回执。可重复此步 |
| after | `{"phase":"after"}` | 只收回 A 的 `beta.test`，确认新版本生效后再发送此命令。A 的 HTTP 套接字应主动收到 EOF 或重置，`id` 为空。A 的 TCP 和 B 的两条连接均应取得新回执 |
| close | `{"phase":"close"}` | 关闭控制会话，两个进程退出码均为 0 |

每次响应到下一次测量之间需少于 25 秒，防止把 HTTP 空闲关闭误认为撤权。必要时在撤权前重复 `before`。复核各阶段的 `local_port`、原站 TCP 连接编号、网关 HTTP 连接编号和被撤连接的 `event=revoked`。HTTP 代理每笔请求新建上游连接，因此核对 guest 到网关的 HTTP 连接连续性。完成或中断实验后，确认临时授权已撤销并按基线重测。

## 维护

远程实验使用独立的 `/opt/anf-lab-remote`。运行期间不要调用旧切换脚本，替换 VMM 必须重新核实进程、入口和运行身份。原实验底座工作目录为 `/opt/nglab-utm-live`。原始 Firecracker 配置与 initramfs 保留，新配置为 `interactive-a.json` 和 `interactive-b.json`，磁盘为 `ssh-a.ext4` 和 `ssh-b.ext4`。请勿在虚拟机运行时挂载或改写这些磁盘。启动和登录日志在 `a-interactive.log`、`b-interactive.log`。

宿主沿用原实验的临时 systemd 服务与专用网络命名空间。宿主重启会丢失运行中的网络和服务，需要先恢复实验底座。沙箱磁盘会保留。guest 使用 [精简启动脚本](guest-init.sh) 和 [tini](guest-services.sh)，未运行 systemd。

在宿主实验底座仍有效、对应沙箱已停止且磁盘未被其他实例使用时，可执行 `sudo bash /opt/nglab-utm-live/select-guest.sh a interactive` 启动 A，B 将参数换为 `b`。切换回原始极简镜像可用 `original` 代替 `interactive`，会停止对应虚拟机并失去交互入口。切换前先保存文件并执行 `sync`。构建脚本 [make-disk.sh](make-disk.sh) 面向已准备好的干净 Debian 根目录和新磁盘，仅用于首次制备。
