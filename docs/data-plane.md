# anf 宿主数据面部署

[部署顺序](deployment.md) · [策略控制器](policy-server.md) · [证书与信任](issuer.md) · [Linux 接管条件](../CLI.md#自动接管)

每台受信 Linux 宿主运行自己的 `anf`。平台 Worker 负责创建运行、分配独占网络、保存快照和验证存储写权。`anf` 核验运行、控制出站、处理撤权并上报回执。下例使用 `node-a`，另一台替换为 `node-b` 并使用自己的证书与状态。

## 准备节点

1. 将[管理证书](policy-server.md#准备管理面双向-tls)中的 `service-root.crt`、`node-a.crt`、`node-a.key` 安装至 `/etc/anf/control/`。按[平台签发授权](issuer.md#四平台发布宿主签发授权)部署本机的 `intermediate.pem`、`intermediate.key` 和 `authorization.json` 到 `/etc/anf/proxy/`。私钥仅服务账户可读。镜像只预置信任锚。
2. 以[启动文件示例](../examples/bootstrap.json)创建 `/etc/anf/bootstrap.json`。核对 `node`、证书、服务地址和 `min_generation`。示例 URL 用于回环联调。跨机直连改为与管理证书 SAN 匹配的 HTTPS 地址，双 UTM 实验由 Worker 设置隧道。路径固定为 `/v2/current`。
3. 启动文件不接受 `instances` 字段，实例由本机 Worker 登记。Worker 和 `anf` 使用同一 PID 视图，动态挂载的命名空间对节点进程可见。平台为每个沙箱提供独占的 netns 和 TAP，预先隔离业务，禁止旁路。检查 `/usr/sbin/ip`、`/usr/sbin/nft` 以及 pidfd、setns、透明监听所需权限。

## 启动与核对

仅在未分配运行的新节点上执行首次连通性检查。

```sh
anf fetch --remote /etc/anf/bootstrap.json
```

预期 `bindings=0`、`policy_valid=true`、`processes_verified=false`、`applied=false`。摘要成功只说明快照校验通过。随后以 root 启动服务。已有宿主沿用原来的持久状态路径。

```sh
install -d -m 0700 /run/anf /var/lib/anf/remote
anf serve --remote /etc/anf/bootstrap.json --state /var/lib/anf/remote/node.json \
  --worker-socket /run/anf/worker.sock --takeover --audit-domain off
```

用 `anf status --state /var/lib/anf/remote/node.json` 读取最近的持久检查点。`generation` 是已消费的快照水位，各运行的 `installed` 标识执行规则的版本。等价续租可以保留旧连接及规则版本。`pending` 统计待提交回执，`rejected` 记录明确被拒且需对账的隔离或解绑回执数量，`audit_lost` 单独表示审计丢失。状态文件仅供核查，交付时还应检查实际进程、入口和控制器的有效确认。

- 本机接口只接受 Unix socket。使用 `SO_PEERCRED` 核验 UID 0，套接字 `0600`。Worker 通过 PUT 登记 VMM，ANF 检查宿主启动 ID、PID、启动时刻、pidfd、网络空间和 TAP。Worker 要先保证独占、默认隔离和无旁路。
- 登记后持久记录并发送 `ready`，立即拉取。活动运行按剩余租期约三分之一、最长 6 秒轮询，预热或等待确认时最多约 1 秒。SIGHUP 触发重新同步。每次节点拉取仅获取本机完整快照。普通授权不会在管理连接中断后无限续期。
- 暂停或销毁时先 POST `isolate`。本机先关闭连接和等待任务，保留入口拒绝，发送零剩余连接回执。VMM 退出后才可 POST `detach`。本机隔离标识优先于迟到的活动快照。重启时读取日志并重新核验现存入口，旧授权不会直接重开。
- 管理回执使用持久队列，重试使用相同编号。业务审计与管理回执分离。控制器日志按角色、租户、节点、运行、代次、操作、版本、动作、决定和时间核查。实验仅对合成域名启用明文审计。

## 验证与恢复

按[接口时序](api/README.md)依次执行创建、暂停、跨机恢复和销毁。以测试目标的握手与回执验证获准站点，以[拒绝审计](audit.md)和[入口计数](ingress-audit.md)核对被拒站点。应用到网关的 TCP 握手成功不能证明上游已收到请求。

发生异常时保持入口隔离，先保存检查点和日志，核对进程身份、网络规则、证书、控制器账本及待发回执。重启时重新核验原有入口，原授权不会自动生效。不能确认旧主停机时，走[可信隔离证明流程](deployment.md#3-调度与可信证据)。只需要本地文件部署时，使用[独立的本地模式](lifecycle.md)，不要用它绕过远端失效或撤权。
