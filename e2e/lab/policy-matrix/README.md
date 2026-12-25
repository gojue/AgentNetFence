# 双沙箱内外网验证

适用于已安装的 `/opt/nglab-utm-live` 双 Firecracker 实验。两个 guest 都有 SSH over vsock、独占 TAP/netns，原有 9000 端口不受影响。程序会对两个公开示例域名发起少量普通读取请求。不要把公网 IP 移植到生产策略。

下文的 `/opt/anf-tests` 是新版 guest 探针的部署路径。本次改名未修改远端环境。在线复测前应确认两台 guest 已安装新版探针，并使用与宿主匹配的实验 CA。新实验要求代理签发者精确匹配 `AgentNetFence lab only host`，公网透传不接受新旧实验 CA。

## 离线打包

在仓库根目录执行。这个步骤不会连接宿主或修改运行中的策略。双宿主迁移验收使用[独立的调度实验](../cluster/README.md)，无需部署这套双沙箱矩阵。

```sh
set -e
matrix=e2e/lab/policy-matrix
out=$(mktemp -d)
pkg="$out/policy-matrix"
python3 -B "$matrix/plan.py" --package "$pkg"
(cd "$matrix/protocols" && GOWORK=off GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
  go build -trimpath -buildvcs=false -mod=readonly -o "$pkg/protocols-arm64" .)
printf '%s\n' "$pkg"
```

[plan.py](plan.py) 根据第 44 版基线生成两份用例、第 45 版策略和私有 hosts，逐项核对[已审核的 SHA-256](policy/matrix.sha256)。只有四项都匹配才创建打包目录。目标目录须不存在。省略 `--package` 可在脚本旁生成四个文件供查看，Git 会忽略它们。离线审计和 PR 测试都无需预先生成文件。

仅在另行准备的专用环境中分发。宿主使用包中的 `deploy.py`、`egress.py`、`verify.py`、两份观察规则、`policy/` 及两份用例，保持下表的目录结构。每台 guest 只安装 `guest.py`、`protocols-arm64`、`THIRD_PARTY_NOTICES.md` 和本槽位的用例文件。更新已有环境时保留运行状态和历史结果。对照宿主上的 `policy/matrix.sha256` 核实四个生成文件，联合复测还会比对 guest 实际读取的用例摘要。

## 文件

| 路径 | 用途 |
|---|---|
| `policy/node.json` | 第 45 版完整快照。A、B 通过 bindings 分开执行。宿主实际生效文件为 /opt/nglab-utm-live/node.json |
| [policy/baseline.json](policy/baseline.json) | 第 44 版备份。回退采用递增版本，不直接覆盖旧版本 |
| [policy/ingress.nft](policy/ingress.nft) | 两槽位共用的规则文件。每个槽位只在自己的网络命名空间初装一次，勿重复加载 |
| `policy/hosts` | 仅供网关私有挂载空间的固定解析。未改宿主系统 hosts |
| `cases-a.json`、`cases-b.json` | 每台各 43 项，来自 [plan.py](plan.py)。预期独立保存在用例里，[audit.py](audit.py) 依照当前两条绑定重新核算 |
| [guest.py](guest.py)、[探针源码](protocols/main.go) | Python 实际客户端与 Go HTTP/2、QUIC、HTTP/3 客户端。新部署目录为 guest 的 `/opt/anf-tests` |
| [deploy.py](deploy.py)、[egress.py](egress.py) | 实验策略与固定地址出口中继。Ubuntu 宿主部署目录为 /opt/nglab-utm-live/policy-matrix |
| [verify.py](verify.py)、[observe.nft](observe.nft)、[watch-tap.nft](watch-tap.nft) | 逐项取证，读取网关判定、合成原站回执、TCP 中继记录、出口 SYN 与 TAP 丢包。额外 TAP 计数器仅在联合测试期间存在 |

## 单台复测

在 Mac 上执行，结果保存在对应 guest 的 `/opt/anf-tests/results/*.jsonl`。这些命令不修改策略。UDP 无响应仅为客户端现象，需要联合测试才能证明入口丢弃。

```sh
ssh sandbox-a 'cd /opt/anf-tests && python3 -B guest.py'
ssh sandbox-b 'cd /opt/anf-tests && python3 -B guest.py'
ssh sandbox-a 'cd /opt/anf-tests && python3 -B guest.py --case W22'
```

## 联合复测

先核对宿主和 guest 的 UTC 时间、证书有效期、目标解析和策略。要求实验独占，避免其他请求影响计数。请勿同时运行旧实验的 check.py、protocol_check.py 和 switch.sh，它们会改写白名单。分别在两个终端启动一次性等待程序。

```sh
ssh sandbox-a 'cd /opt/anf-tests && python3 -B guest.py --paired'
```

```sh
ssh sandbox-b 'cd /opt/anf-tests && python3 -B guest.py --paired'
```

两个终端均显示 waiting 后，在 240 秒内到 Ubuntu 宿主执行以下命令。程序只通过 vsock 9011 对照本机计划顺序触发指定的用例编号，不接收远程命令或目标。

```sh
cd /opt/nglab-utm-live/policy-matrix
sudo python3 -B verify.py
```

宿主会输出新的 results 子目录。查看 report.json 的 ok、passed、total 与每项 issues。只要计划、策略、审计、连接证据或计数不一致，就不能确认通过。对 DNS 的允许和拒绝分别检查 A 记录与 REFUSED；对 UDP 要求入口确有发包、对应末条 drop 等量增加、出口 UDP 与 TCP SYN 均未增加。

## 复核与维护

从项目根目录执行 `python3 -B e2e/lab/policy-matrix/audit.py "$work"` 可离线复核新实验。将包含 `evidence/` 副本的临时目录传给脚本，脚本会在该目录重新生成 CSV。复核第 45 版时，除宿主结果外，还需提供该轮私有 `hosts` 和两台 guest 的 `guest-a.jsonl`、`guest-b.jsonl`。脚本在内存中生成参考文件并核对摘要，再逐字节比对策略与 hosts，复核两组用例顺序及预期判定。

复核改名前的历史结果时，从已核验的独立证书生成脚本取得原品牌并通过 `--lab-brand` 指定。请勿从待验证的报告推断签发者。

探针只接受源码中写明的地址与协议。公网地址变化时先核验归属，再同步检查 `plan.py`、`egress.py`、`deploy.py`、`watch-tap.nft` 和 `protocols/`。如需更新矩阵，在临时目录用 `plan.render()` 检查四份新内容及差异，独立核验用例和策略后再更新 `policy/matrix.sha256`。复核历史证据时使用对应版本的生成脚本、基线和摘要。

**回退会关闭两个绑定的已有业务连接。** 先停止复测并确认没有待保留的新策略，再在宿主的 policy-matrix 目录执行 `sudo python3 -B deploy.py rollback`。它检查当前快照和挂载状态，按更高版本恢复第 44 版规则与原始私有 hosts，撤销测试公网路由、四个地址、ngmatrix 观察表和 nglab-policy-egress 服务。恢复后通过 guard.log 的 snapshot active 核对版本。要停止整个旧实验，先完成这一回退。只有确认基线未变、地址仍有效且证书未过期，才可使用 `sudo python3 -B deploy.py apply` 再次启用。
