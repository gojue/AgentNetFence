# 固定出口与受控代发

[运行生命周期](lifecycle.md) · [域名与 TCP](policy.md) · [关联审计](audit.md)

## 选择出口

未配置 `exits` 时保持原有宿主直拨。启用后，每个活动绑定都必须有同一 `node`、`vm`、`run` 的唯一出口。出口自身有独立到期时间和四层、站名许可上限。直连出口可用[子域通配符](policy.md#域名规则和-dns)，代发出口必须逐个登记精确站名和 URL。运行必须有期限，不能晚于出口到期。填入本地配置或远程模式的宿主引导文件，远端不能选择出口。若启用过，后续不能省略整个目录。

```json
{
  "node": "edge-a",
  "exits": [{
    "name": "direct-a", "node": "edge-a", "vm": "vm-a", "run": "run-101",
    "mode": "direct", "source": "10.77.0.1", "expires_at": "2030-01-01T00:00:00Z",
    "rules": {"internal_domains": ["alpha.test"], "tcp": [{"cidr": "10.77.0.2", "port": 6379}]}
  }]
}
```

`source` 是出口网络空间内真实的本地 IPv4。直拨绑定该源地址，核对连接两端。路径和接口隔离由宿主路由负责。四层申请必须单独获批，可以承载任意字节。站名检查无法约束此类透传内容。不要把通用代理、共享 IP 或二次转发服务作为不受限的字节中继。已知未验证中转地址放入 `relays` 禁区，管理网段放入 `deny`。

## 受控 HTTPS 读请求

```sh
go build -o anf-exit ./cmd/anf-exit
./anf-exit serve --config /etc/anf/exit.json
```

下例为出口进程的独立配置。将同一条 `routes` 记录放到节点的 `exits` 中，同时在节点登记相应内网范围并为运行申请同一精确站名。两端分别验证，业务连接仍须符合节点禁区、环境和整组解析结果。

```json
{
  "node": "edge-a",
  "socket": "/run/anf-exit/read.sock",
  "internal": ["10.77.0.2/32"],
  "deny": ["10.250.0.0/16"],
  "routes": [{
    "node": "edge-a", "vm": "vm-a", "run": "run-101", "name": "read-a",
    "mode": "delegate", "source": "10.77.0.1", "socket": "/run/anf-exit/read.sock",
    "expires_at": "2030-01-01T00:00:00Z",
    "rules": {"internal_domains": ["alpha.test"]},
    "targets": [{"url": "https://alpha.test/read", "ip": "10.77.0.2"}]
  }]
}
```

- 仅在同一可信宿主使用。两个进程共用专属 UID 和受保护的 0700 套接字目录，套接字 0600，部署者保证受信父目录及网络路径。该 UID 下的其他进程也可能使用此接口。禁止向 guest 暴露 Unix 套接字。真实目标的根证书由出口进程的系统信任库提供。
- 代发只接受 HTTPS 443 的 HTTP/1.1 GET 或 HEAD，无请求体、查询串、凭据或尾字段。两端逐跳核对目标 URL 和获准地址。最多五次访问，跳转限制在相同站名和同一选定 IP，每个路径都须登记。每次重新建立 TLS，核对套接字对端及原站证书。只交付 200 的有界纯文本结果，最多 256 KiB，不透传原始响应头、Cookie 或重定向。其他方法、站点和响应形式拒绝。
- `anf decide` 遇到代发目标只会给出 `await_exit_check`。必须完成在线 URL、运行、时限与对端核验。出口进程使用独立静态授权，更新时先关闭相应运行和原出口进程，再切换到新授权。原始出口不可用、核验失败或响应不完整时没有直连后备路径。
- 变更出口或运行会排空关联旧流。持有资格的相邻运行继续服务。核对日志中的 `exit`、`installed`、`original`、`peer` 和目标回执。目的地址由宿主和末跳能看到的套接字界定，无法证明任意外部 NAT 或第三方服务内部的再次转发。
