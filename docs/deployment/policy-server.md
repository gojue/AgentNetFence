# anf-policy 控制面部署

[部署顺序](README.md) · [管理与站点证书](issuer.md) · [节点接入](data-plane.md) · [调度接口](../api/README.md)

`anf-policy` 按租户、沙箱、运行与归属代次发放短租约。调度器只能提交授权范围内的操作和策略引用。服务从管理证书确定角色与节点，拒绝另选宿主，按当前审批生成完整快照。业务流量不经过控制器。

## 准备管理面双向 TLS

先准备独立的服务身份、调度身份和节点身份。服务端信任客户端根，节点和调度器信任服务根并校验服务器 SAN。叶证书须有对应的 serverAuth 或 clientAuth 用途，证书指纹取叶证书 DER 的 SHA-256。节点管理私钥与 HTTPS 代理签发私钥分开保存。

仅在隔离实验使用下列命令生成临时材料。在仓库根目录用 Bash 执行，安装 OpenSSL 3、Python 3、Go 1.26 和 sha256sum。此步骤不启动沙箱。[完整双宿主脚本](../../e2e/lab/cluster/README.md#全新部署)已包含签发和分发，无需重复操作。

```bash
set -eu
umask 077
demo=$(mktemp -d)
bash e2e/lab/cluster/pki.sh "$demo"
for role in node-a node-b scheduler; do
  printf '%s ' "$role"
  openssl x509 -in "$demo/$role/$role.crt" -outform DER | openssl dgst -sha256 -r
done
```

- 在控制器主机，将 `policy/` 内的 `service.crt`、`service.key` 和 `node-root.crt` 安装到 `/etc/anf-policy/`。
- 调度器单独持有 `scheduler/` 的叶证书、私钥和服务根。各节点只领取本站材料。不得部署负例身份 `foreign`。
- [控制器示例](../../examples/policy-server.json)使用回环地址和演示指纹。替换 `nodes` 和 `schedulers` 三个指纹，核对 `tenants`、`nodes`、`policies` 范围。跨机直连须使用管理网地址、对应服务端 SAN 和匹配的节点 URL。双 UTM 环境由 SSH 隧道转发回环端口。

## 建账与启动

控制器以专用账号运行。由平台将改好的配置安装为 `/etc/anf-policy/server.json`，创建 `/var/lib/anf-policy/proofs/` 并放置审批文件 `/var/lib/anf-policy/catalog.json`。文件由服务账户持有，权限 `0600`，专用目录 `0700`。初始化时可使用空审批 `{"policies":[]}`。由受信平台管理文件发布权限，目录和账本不可交给调度 API 调用方。

```sh
anf-policy init --config /etc/anf-policy/server.json
anf-policy check --config /etc/anf-policy/server.json
anf-policy serve --config /etc/anf-policy/server.json
```

`init` 只在首次建账使用。重启时检查并打开原账本。现有实现为单活写入者，独占文件锁，每次签发前原子保存归属、请求去重信息、版本和最长租期。状态文件上限 8 MiB，每次运行最多保留 256 个未确认的发放记录。容量耗尽或持久化失败时停止发放，保留现场。上线大集群前需另行设计强一致存储、容量及退役记录归档，不能用多份独立账本并行发放。

全新环境中 `init` 返回 `generation=1`，重复初始化应失败。`check` 只读核对配置、账本和审批，不证明监听已就绪。服务启动后，用未分配的[节点身份验证空授权](data-plane.md#启动与核对)。每次拉取都会推进账本版本。如果刚建账且没有其他请求，首次拉取应得到 `generation=2`、`bindings=0`。身份、账本或目录异常时保持隔离，修复原文件后复查。请勿新建空账本绕过检查。

## 发布、续租和撤权

审批方原子发布 `catalog.json`。审批范围以租户和策略 ID 区分，内容变化需提高 `policy_version`。删除条目即撤销，重新审批也要更高版本。受信管理方控制条目和证据目录的写入。调度请求没有提交规则、凭据或本机网络参数的字段。审批目录的 `rules.api` 可携带[方法和路径限制](../features/policy.md#按方法和路径限制-api)，仍受宿主登记的租户和模板上限约束。宿主单独管控密钥文件、注入方式和响应契约。

[审批样例](../../examples/catalog.json)在版本 1 放行合成站点 `alpha.test` 和 `beta.test`。示例 `lease_seconds=24`，`skew_seconds=1`。先核对节点空绑定，再按[创建流程](../api/README.md#1-创建)登记 `sb-001`、`node-a` 和 `run-a1`。等价续租可保留现有连接。撤回 `beta.test` 时将策略版本提高至 2、从 `internal_domains` 移除该站名，原子替换目录文件。核对节点实际版本、拒绝审计与目标回执。清空审批会影响引用该策略的所有运行，暂停单个沙箱请走生命周期操作。

换主时先核对[停机证明和租约上限](README.md#3-调度与可信证据)。控制器保留旧代次及退役记录，不将另一节点的活动许可分配给新运行。验证参考[控制器回环测试](../../internal/authority/server_test.go)与[双宿主验收](../../e2e/lab/cluster/README.md)。
