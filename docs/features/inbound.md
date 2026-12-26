# 独立入站发布

`anf serve` 不监听入站业务端口。只有显式运行 [`anf-ingress`](../../cmd/anf-ingress/main.go) 后，受管客户端才可以经双向 TLS 访问已登记的服务。入站清单、客户端根证书、服务证书、私钥和版本文件均与出站代理、策略服务分开。

## 发布条件

由可信调度器维护一份[本地清单](../../internal/publication/config.go)。每台 VM 在同一清单中只有一条有效归属。服务 IP 和端口必须在入口所在网络内唯一指向该运行，不能依靠重复使用的来宾地址区分不同槽位。使用独立应用端点，禁止把可以按 Host、CONNECT 或任意字节转往管理网的通用代理登记为应用。

下例展示一条路由。替换文件路径、地址、站名、指纹和有效期。服务端叶证书的 DNS SAN 须覆盖发布名称。访客指纹为经平台核验的客户端叶证书完整 DER 的小写 SHA-256 十六进制值。

```json
{
  "generation": 1,
  "listen": "192.0.2.10:8443",
  "tls": {
    "root": "/etc/anf/inbound/clients.pem",
    "cert": "/etc/anf/inbound/server.pem",
    "key": "/etc/anf/inbound/server.key"
  },
  "ledger": "/var/lib/anf-inbound/state.json",
  "management_ports": [15001, 17001],
  "visitors": [
    {
      "tenant": "project-a",
      "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ],
  "services": [
    {
      "node": "host-1",
      "tenant": "project-a",
      "vm": "vm-a",
      "run": "run-7",
      "ip": "10.41.2.7",
      "ports": [8080],
      "expires_at": "2027-01-01T09:05:00Z"
    }
  ],
  "routes": [
    {
      "name": "editor.example",
      "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "node": "host-1",
      "tenant": "project-a",
      "vm": "vm-a",
      "run": "run-7",
      "port": 8080,
      "expires_at": "2027-01-01T09:03:00Z"
    }
  ]
}
```

- `visitors` 中每张证书只能登记到一个租户。TLS 1.3 握手需经客户端根验证，叶证书显式具备客户端认证用途。凭证书指纹和精确 SNI 选择唯一授权。仅同名证书、请求头或客户端提供的目标地址均不能选路。
- `routes` 的租户须匹配访客。节点、租户、VM、运行标识均须与 `services` 的归属一致。仅可选择所列端口，路由截止时间不得晚于该服务授权。后端为专属私网 IPv4 地址。仅回环监听允许使用回环后端，便于本地测试。
- 宿主须在 `management_ports` 列出全部实际管理端口。程序还固定排除低于 1024 的端口及 2375、2376、2379、2380、3389、5900、6443、10250 和 10255。内置表无法辨认部署方自定义协议，管理网仍需与业务网隔离。
- 入口终止外侧 TLS，向固定后端透传应用字节，可承载 WebSocket 升级。入口至目标这段 TCP 依赖隔离网络。业务鉴权、路径校验和管理接口隔离由目标服务负责。并发握手与活动连接合计上限为 128。

## 启动、换主和撤权

清单由 root 或入口服务账户持有，须为唯一链接的普通文件，不能向组或其他用户开放写权限。配置与状态目录由平台单独管理。私钥权限为 `0400` 或 `0600`。准备好专用的持久状态目录，首次部署才执行 `init`。

```sh
go build -o anf-ingress ./cmd/anf-ingress
./anf-ingress init --config /etc/anf/inbound/routes.json
./anf-ingress check --config /etc/anf/inbound/routes.json
./anf-ingress serve --config /etc/anf/inbound/routes.json
```

`init` 建立独立的[版本文件](../../internal/statefile/state.go)并记录最低版本，不覆盖已有状态。`check` 只核对下一次可发布的候选版本。`serve` 独占写锁，在绑定监听器前占用版本。绑定失败、进程退出或重启后也必须使用更高版本，保留原状态文件和锁文件。

1. 以新版本完整清单原子替换原文件，向入口进程发送 SIGHUP。监听地址和版本文件路径在进程存续期间固定。迁移前确保目标归属已核实，原端点保持隔离直到旧连接排空。更换地址或重复使用端点前，编排器须等待相应的版本生效事件。
2. [入口服务](../../internal/publication/server.go)在新版本启用前关闭撤销、换主、改变目标或期限的存量 TCP 和 WebSocket，包括尚在拨号的会话。完全未变的邻居连接继续服务。更换服务端证书或访客信任根会关闭全部旧连接。重载失败时关闭所有发布并退出，不继续使用旧版本。
3. 无需重载，路由、服务端证书和已验证的访客证书链中最早的截止时间也会关闭存量连接。撤销单个访客时，同时删除对应授权。撤销全部发布可使用显式空数组 `"routes": []`，此时没有业务路由。停止独立进程以完全关闭监听器。

入口依赖调度器及时发布变更，不主动探测 VMM。独立状态文件提供单个入口实例的版本保护。多个入口实例之间的旧主隔离、后端归属核实与网络交接仍由部署方负责。

## 回环验证

```sh
go test -race -count=3 ./internal/publication ./cmd/anf-ingress
```

[集成测试](../../internal/publication/server_test.go)在回环接口生成临时根和两个同名客户端证书，使用真实 mTLS、两个 WebSocket 应用和一个 TCP 对照服务。按目标返回的标识核对换主，分别检查旧连接关闭、未变连接仍可用、错误租户无目标连接、到期、撤权和重启防重放。该测试不涉及真实跨机调度或公网监听。
