# 出站策略如何判定

[项目首页](../../README-zh_hans.md) · [接管位置](../architecture.md) · [配置字段](../../CLI.md#配置契约) · [策略下发](../deployment/data-plane.md#策略服务契约)

**默认拒绝，禁区优先。** 每个运行可独立获得两种权限。一种允许访问指定地址和 TCP 端口上的任意应用，另一种允许代理访问指定站点。两者取并集。要求按站点隔离时，不要同时放开共享 IP 上的 80 或 443。

## 目录

- **判断一条连接**　[判定顺序](#判定顺序) · [运行与环境限制](#运行与环境限制) · [冲突示例](#冲突示例) · [离线复现](#离线复现)
- **限制站点和接口**　[域名规则和 DNS](#域名规则和-dns) · [按方法和路径限制 API](#按方法和路径限制-api) · [HTTP、TLS 与凭据边界](#httptls-与凭据边界)
- **配置解析器**　[DNS 分区与故障切换](#dns-分区与故障切换) · [网关事件](#从网关事件定位结果) · [回环测试](#回环测试)
- **管理权限上限**　[模板与权限预览](#模板与权限预览) · [共享模板目录](#共享模板目录) · [从内联目录迁移](#从内联目录迁移) · [回读与退出](#回读与退出)

## 判定顺序

[节点配置](../../internal/node/config.go)把平台边界和运行规则编译为策略。判断业务连接前，先确认[绑定仍有效](#运行与环境限制)。到本槽 DNS 网关的 53 端口是本地查询服务，单独处理。

| 顺序 | 检查内容 | 命中时的行为 |
|---|---|---|
| 1 | 原目标无效，或属于内置拒绝范围、平台 `deny` 或 `relays`、当前 guest 或网关地址、运行时收集的宿主地址 | 终止连接。域名许可不能覆盖禁区 |
| 2 | `rules.tcp` 中的 IPv4 或规范 CIDR 与目标端口同时匹配 | 按原目标中继 TCP，不检查应用内容。80 和 443 同样遵守这一规则 |
| 3 | 尚未命中四层许可，运行具备域名规则，目标端口为 80 或 443 | 进入 HTTP 或 HTTPS 检查。只允许 HTTPS 的运行拒绝 80 端口 |
| 4 | 请求站名和适用的 API 规则通过，宿主解析结果全部合规，且至少有一个 IPv4 地址可用 | 普通代理选定第一个合规 IPv4，用原端口拨号并核对真实对端。HTTPS 还须验证上游证书。[受控代发和受管服务](#httptls-与凭据边界)另有准入要求 |
| 5 | 没有匹配项，或所选路径任一步失败 | 停止处理。禁止转到另一条路径重试 |

实现入口为 [Policy.Route 和 Policy.Select](../../internal/policy/policy.go)、[Gateway.Handle](../../internal/proxy/gateway.go) 和 [HTTP 转发器](../../internal/proxy/http.go)。显式拒绝与未命中许可不同。原目标未命中 `rules.tcp` 时仍可检查域名，命中 `deny` 时则直接拒绝。

## 运行与环境限制

`active` 或省略状态才可能启用。`warm`、`paused` 和 `retired` 必须清空申请，已过期的运行没有有效权限。未解析的凭据引用阻止该运行转发。[运行生命周期](lifecycle.md)介绍暂停、恢复与回收。

[环境示例](../../examples/environment.json)在宿主内网范围之内进一步限制站名和网络。只有 `vm-a` 的 `run-101` 可申请 `10.60.1.10:6379`，仍须明确申请，运行租期不得超过该项批准的到期时间。改成邻近地址、换端口、换运行或改成整段网段均不能沿用审批。即便明确申请，中转禁区 `93.184.216.34:443` 仍不可直连。`vm-b` 预热期间没有业务许可。普通四层模式没有数据库账户权限控制，目标服务仍需鉴权。

## 冲突示例

假设 `abc.test` 在精确域名许可中，应用请求 HTTPS。下表中的解析结果均为合成输入。

| 原目标和规则 | 宿主解析结果 | 结论 |
|---|---|---|
| 原目标为 `1.1.1.1:443`，`deny` 包含 `1.1.1.1` | 无需解析 | 原目标已被拒绝 |
| 原目标不在禁区，未获四层许可，`deny` 包含 `1.1.1.1` | `1.1.1.1` 和另一个合规地址 | 整组拒绝，不能跳过被禁地址 |
| 原目标不在禁区，未获四层许可 | 全部地址符合该域名的网络范围 | 代理可按核准地址拨号，无需另一条 TCP 许可 |
| 原目标已获得四层许可，且不在禁区 | 不参与判定 | 直接中继。即使另一站点没有域名许可，同一端点上的流量仍然可以通过 |
| 原目标已获得四层许可，又命中 `deny` | 不参与判定 | 禁区优先，拒绝 |

`deny` 是地址或网段列表。四层白名单的最小单位是地址加 TCP 端口。当前没有独立的域名拒绝列表，也不把拒绝某次解析解释成全局封禁一个 IP。

## 离线复现

在仓库根目录用[示例配置](../../examples/slots.json)执行。首次构建可能需要下载依赖。`anf decide` 只使用命令中的目标和模拟解析结果，不发起网络请求。

```sh
go build -mod=readonly -o ./anf ./cmd/anf
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-b --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.20:443 --domain docs.example.test --answers 10.60.1.21
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.20:443 --domain docs.example.test --answers 10.60.1.21,10.200.1.1
./anf decide --config examples/slots.json --vm vm-a --dst 10.200.1.1:443 --domain docs.example.test --answers 10.60.1.21
```

| 序号 | 预期 decision | 原因 |
|---|---|---|
| 1 | `allow_tcp` | A 有原目标的 TCP 许可 |
| 2 | `deny` | B 无相应许可 |
| 3 | `allow_domain` | 域名获准，选中 `10.60.1.21` |
| 4 | `deny` | 候选包含被禁地址 |
| 5 | `deny` | 原目标已在禁区 |

`await_domain`、`await_api_check` 和 `await_resolution` 分别表示还需站名、方法与路径或解析结果。`inspect_query` 表示网关须检查 DNS 查询。`await_service_check` 和 `await_exit_check` 还需在线核验受管服务或代发出口。以上结果都不能视为放行。

离线演算不核验宿主接口、运行进程、凭据、TLS 握手或目标回执。参见 [API 调用演算](../../CLI.md#api-调用演算)和[测试说明](../development/testing.md)。

## 域名规则和 DNS

```json
{
  "domains": ["example.com", "*.example.com"],
  "internal_domains": ["*.svc.corp.test"]
}
```

| 规则 | 允许 | 不包含 |
|---|---|---|
| `example.com` | `example.com` | `api.example.com` |
| `*.example.com` | `api.example.com`、`v2.api.example.com` | `example.com`、`badexample.com` |
| `*.svc.corp.test` | `db.svc.corp.test`，还须通过内网地址校验 | `svc.corp.test`、`db.corp.test` |

通配符会覆盖未来新增的子域。系统不判断域名所有权，也不检查公共后缀列表，请只授权自己控制的域名。只允许最左侧一个完整的 `*.`，后面至少两段。站名按 ASCII 校验，忽略大小写，接受单个末尾点。裸 `*`、`*.com`、`api.*.test`、URL、IP 和带端口的值均无效。

- **申请上限**　租户、模板、内网环境和直连出口按相同的覆盖规则核准申请。上限 `*.example.com` 可批准 `api.example.com` 或更窄的 `*.eu.example.com`。单个站点不能反向批准通配符。内外网授权范围重叠会拒绝配置。
- **请求边界**　DNS、SNI、Host 和 HTTP/2 `:authority` 只能用具体站名。即使两个子域都获准，也不能在同一条 TLS 连接上切换站名。[受管凭据](credentials.md)与[受控代发](exits.md)仍要求精确站名。
- **预览与收窄**　观测只接受具体站名。通配符这一行的 `resolution` 保持 `unknown`，单个子域命中禁区时会报告带站名的 `dns_denied`，与 TCP 的重叠也会提示。将通配符收窄到单个子域时，按连接的实际站名、分区和已知地址重新核验，仍获准的连接保留。

**升级与回退**　旧版本会拒绝含通配符的策略。先升级读取策略的 `anf-policy` 和各节点 `anf`，再发布通配符。回退前先用更高版本的策略将规则和上限恢复成精确名，确认各节点已生效。

### DNS 解析边界

| 规则 | 解析区 | 地址约束 |
|---|---|---|
| `rules.domains` | `public` | 全部地址符合公网范围，不能落进 `internal` |
| `rules.internal_domains` | `internal` | 全部地址落在 `internal` 登记的网段内。如配置了运行环境，还必须符合该环境的网络范围 |

`internal` 本身不开放端口。[槽位网关](../../internal/proxy/dns.go)和业务代理分别核对解析结果。即使 guest 已拿到地址，代理仍从宿主重新解析绝对域名，核验整组 IPv4 和 IPv6 候选，固定一个合规 IPv4 拨号。**DNS 应答不会增加四层权限。**

- 配置 `slot.dns` 后，网关在 TCP 和 UDP 53 端口处理有限长度的单问题查询。获准站名的 A 查询成功时只返回一个 IPv4，TTL 为 0。获准站名的 AAAA 查询直接返回空答案。未授权站名或不支持的类型返回 REFUSED。具体原因见[网关事件](#从网关事件定位结果)。
- 启用网关 DNS 时，其他目标的 TCP 53 也会被阻止。未启用时，显式放行某个 TCP 53 端点即可传递任意字节。普通 UDP、QUIC 和 IPv6 业务流量不走此路径。
- 仅开启 `slot.dns` 不会隔离上游解析器。要分别使用公网和内网递归服务，请配置[DNS 分区与故障切换](#dns-分区与故障切换)。

## 按方法和路径限制 API

可在运行的 `rules` 中给已有公网或内网站点加白名单。[示例](../../examples/api.json)的沙箱 A 获准读取商品目录。

```json
{
  "domains": ["catalog.example.test"],
  "api": [{
    "host": "catalog.example.test",
    "allow": [{"method": "GET", "path_prefix": "/v1/products"}]
  }]
}
```

| 请求 | 判定 |
|---|---|
| `GET /v1/products/42?lang=zh` | 允许通过方法和路径检查 |
| `GET /v1/products-old` | 拒绝，前缀须在路径段边界结束 |
| `DELETE /v1/products/42` | 拒绝，未授权该方法 |

- **作用范围**　每个 `host` 对应一条同名域名规则，也可引用 `*.example.com`。受限规则不能与另一条域名授权重叠。未列出的已授权站点保持原有域名检查。显式空 `api` 或空 `allow` 拒绝安装。启用后同一组规则不得放行原始 TCP 80 或 443。受控代发继续使用独立的精确 URL 清单，不接受 `api`。
- **匹配方式**　每站 1 至 256 条。每条选 `GET`、`HEAD`、`POST`、`PUT`、`PATCH`、`DELETE`、`OPTIONS` 之一，搭配 `path` 精确路径或 `path_prefix` 前缀。方法和路径区分大小写。`/v1` 前缀包含自身和下级，`/v1/` 不含 `/v1`，`/` 覆盖本站所有合规路径。
- **请求边界**　HTTP/1.1 每个请求和 HTTP/2 每个流都先检查，失败时返回 `403`，不为该请求解析或拨号。路径须以 `/` 开始，最多 2048 字节，只接受 ASCII 字母、数字及 `/ - . _ ~ : @`。拒绝百分号编码、点段、重复斜杠及常见的路径、方法改写头。查询参数和正文不参与授权。上游应禁用从这些字段重写方法或路径的机制。
- **授权上限**　租户、模板和直连出口可设置同样的限制。申请须逐项被覆盖，不能通过省略 `api` 获得整站权限。受管请求还须符合宿主服务的独立白名单。修改运行规则后按实际方法和路径复核旧连接及子流，仍合法的保留，失权或无法核实的关闭。仅在内存保存必要的方法和路径，不保留查询串，不把路径写入请求审计。

旧版本不识别新增字段。先升级读取配置的控制面和节点，再发布规则。回退时先暂停或撤销依赖新限制的授权，确认旧连接已关闭。直接删掉 `api` 会使该站点恢复整站授权。

[离线演算](../../CLI.md#api-调用演算) · [API 白名单实现](../../internal/policy/api.go) · [受管服务](credentials.md)

## HTTP、TLS 与凭据边界

明文 HTTP 逐请求核对 Host，显式端口须与原端口一致。HTTPS 在宿主终止客户端 TLS，核准 SNI 及逐请求的站名。默认使用 HTTP/1.1，`http2: true` 可启用 [HTTP/2 与 gRPC 逐流核验](protocols.md)。代理拒绝 CONNECT、明文 h2c、绝对形式的代理请求、协议升级和已声明的请求尾字段。四层中继不终止 TLS，无法识别其中的站名或流。

普通代理为每个请求独立选择目标，连接与上游证书校验使用同一授权站名。代理不自动跟随重定向，客户端跟随时重新检查。可选 API 规则在宿主执行。资源归属、账户权限和请求正文仍由目标服务核验。需要客户端证书或证书固定的应用应先验证兼容性。签发材料按[宿主授权与撤销流程](../deployment/issuer.md)管理。

- 选择[受控出口](exits.md)后，直连受到独立的来源地址和规则上限约束。代发只允许核准的 HTTPS 读取，逐跳复核目标，不回退到普通直连。
- [凭据注入](credentials.md)按运行、精确站名、凭据引用和作用域绑定。受管运行只能访问已绑定的 HTTPS 站点，不能同时授予裸 TCP 或受托代发权限。每个受管站点单独限制响应类型。普通代理不会替业务自动清理所有 Cookie 或正文。
- [候选试运行](rollout.md)不执行托管检查或代发。缺少这些结果时不能据站名和地址推断业务成功。`decide` 可[离线核对](#离线复现)路由、域名和 API 规则。

## DNS 分区与故障切换

在本地快照或[远程模式的宿主启动文件](../deployment/data-plane.md#宿主启动文件)中配置 `resolvers`。以下示例将公网、内网查询交给两组独立的递归解析器。请将示例地址替换为宿主可达的受信服务器。

```json
{
  "resolvers": {
    "public": ["192.0.2.10:53", "192.0.2.11:53"],
    "internal": ["192.0.2.20:53", "192.0.2.21:53"],
    "timeout_ms": 1000
  }
}
```

[解析器](../../internal/resolver/resolver.go)按配置顺序使用同区端点。须至少配置一个区，每区最多 4 个端点。端点为 IPv4 或方括号包围的 IPv6 地址加非零端口，允许宿主回环地址。同一个端点不得重复登记或跨区复用。单台服务器的总时限为 10 至 2000 毫秒，省略或填 0 使用 1000 毫秒，还受请求总时限和运行撤权约束。

### 名称如何选区

1. **按站名选区**　用请求中的具体站名匹配[域名规则](#dns-解析边界)。未授权或缺少对应区时拒绝，不查询其他区、操作系统解析器或搜索后缀。若整体省略 `resolvers`，则沿用宿主解析，无法提供分区保证。
2. **核验全部候选**　[宿主](../../internal/resolver/wire.go)自行构造绝对名称的 A 查询，核验通过后再向同一端点查询 AAAA。任意候选越界即拒绝整组结果，不返回业务 IP、不拨号。只接受应答中完整的 CNAME 链，最多 8 跳。不另行查询别名，也不把附加记录当成业务地址。
3. **处理截断与故障**　默认使用 UDP，合法的截断应答仅在同一端点改用 TCP。核验应答标识、问题、类型、地址归属和记录数量。UDP 应答上限为 4096 字节，TCP 为 16 KiB，资源记录合计最多 64 条。只有服务故障或超时才会尝试同区下一台服务器，重新查询完整地址集，不拼接两台服务器的结果。撤权会关闭查询连接。

### 从网关事件定位结果

| 最终结果 | A 查询应答 | 宿主事件 | 同区切换 |
| --- | --- | --- | --- |
| 可用 IPv4 | NOERROR | `dns_answer` | 否 |
| 未授权、缺区或上游拒绝 | REFUSED | `dns_refused` | 否 |
| 域名不存在或无 A 记录 | NXDOMAIN 或 NOERROR 空答 | `dns_no_records` | 否 |
| 地址越界 | SERVFAIL | `dns_boundary` | 否 |
| 应答格式或归属异常 | SERVFAIL | `dns_invalid` | 否 |
| 超时 | SERVFAIL | `dns_timeout` | 时限内可以 |
| 上游 SERVFAIL 或网络故障 | SERVFAIL | `dns_failure` | 时限内可以 |

`dns_refused` 可能表示本地拒绝，也可能表示缺区或上游拒绝。后两种情况在[审计](audit.md)中使用 `DNS_UPSTREAM_REFUSED`，本地拒绝使用 `DNS_NOT_ALLOWED`。

解析链路为普通 DNS，部署方须保证宿主到递归服务的网络可信，并在服务端限制递归转发范围。程序无法约束上游如何转发，也不提供 DNSSEC 验证或加密 DNS。来宾若另获任意字节的 TCP 例外，仍须按[四层权限](#判定顺序)评估加密 DNS 和中转风险。

### 回环测试

```sh
go test -race -count=3 -run '^TestResolver(Config|E2E|GatewayE2E)$' ./internal/resolver ./internal/proxy
```

[上游测试](../../internal/resolver/resolver_test.go)在两个回环端点计数，先核实各区仅访问对应服务器，再将两个端点配置到同区验证切换。覆盖截断、异常应答、混合地址、取消以及备用服务重新查询 A 和 AAAA。[网关测试](../../internal/proxy/resolver_test.go)检查来宾应答、审计分类和业务拨号次数，模拟首次获准后解析地址变化。业务拨号使用测试替身，不接触外部服务。

## 模板与权限预览

[示例](../../examples/templates.json)里，租户 `engineering` 允许 `10.60.0.0/16` 的 TCP 443，`reader` 模板进一步限制到 `10.60.2.0/24`。运行 A 只申请 `10.60.2.0/29` 的 TCP 443 和内网站点 `docs.example.test`。排除禁区 `10.60.2.3` 后，原始 TCP 许可覆盖其余 7 个地址。运行 B 选择同一模板但没有提交申请，业务权限为空。

```sh
./anf preview --config examples/templates.json --hints examples/hints.json
./anf decide --config examples/templates.json --vm vm-a --dst 10.60.2.2:443
./anf decide --config examples/templates.json --vm vm-a --dst 10.60.2.3:443
```

- **核准申请**　[目录](../../internal/policy/catalog.go)同时按租户和模板核准每一项。相同端口下相邻 CIDR 可以合并覆盖，缺一个地址就拒绝整份申请。域名申请须在同一网络分区内被两层上限完整覆盖。越界时 `check` 和 `preview` 均失败，标准错误标出绑定、申请字段和上限来源。即使加了 `--vm`，其他绑定的无效申请也不能跳过。
- **核对结果**　`coverage` 标示两层上限，`source` 指向绑定中从 0 起算的申请项。四层规则的 `effective` 和 `excluded` 列出可用和被阻止的网段。`arbitrary_bytes` 表示允许任意 TCP 字节。到期绑定输出 `expired: true` 和空授权。离线结果未检查宿主接口、进程、证书或实际连通性。
- **解释风险**　[观测文件](../../examples/hints.json)按名称提供完整候选地址，还可列出解析器与中转服务的 IPv4。缺少观测时域名解析为 `unknown`。提供后沿用全部候选校验，输出 `allow` 或 `deny` 及选址或原因。宽网段、重叠、共享 IP、原始 Web 端口、DNS 端口、已知解析器与中转地址都有对应告警。观测只解释风险，不增加权限。示例中的共享地址返回 `allow_tcp`，禁区地址返回 `deny`。
- **安全发布**　可信编排方管理上限，远端申请不能修改目录。未启用目录时兼容原有显式规则，`tenants: []` 无可用租户。启用后重载不能省略目录。收紧上限时在同一更高版本完整快照中同步缩小申请，[失权连接会关闭](../architecture.md#更新与故障范围)。仍含越界申请的快照无效，在线重载失败将关闭整组。扩大上限不会补发权限，必须显式重新申请。本地也可用[共享模板目录](#共享模板目录)固定来源、版本和摘要。使用[发布工具](rollout.md)复核各运行的生效差异、到期例外、待关闭连接及分批顺序。
- **预览规模**　快照和观测文件分别最多 8 MiB。单次输出最多 65536 项，含绑定、规则、展开网段和告警。DNS 候选与网段比较的估算预算为 2²⁴。含通配符的绑定还会按观测名称数量扣减预算。超限时整体失败，可按 `--vm` 分别预览。

## 共享模板目录

同一宿主上的多个运行可共用一份只读的[租户和模板上限](#模板与权限预览)。每次显式刷新只读取一次目录，并重新核对文件和摘要。缓存只复用已编译的上限索引。各运行仍须独立申请权限，分别核验归属、租期、环境、禁区和槽位。

### 从内联目录迁移

按[离线复现](#离线复现)构建 `./anf` 后，在仓库根目录运行以下命令。示例把 [templates.json](../../examples/templates.json) 拆成快照和目录，仅写入私有临时目录，无需真实沙箱、网络或证书。

```sh
work="$(mktemp -d)"
python3 - "$work" <<'PY'
import hashlib, json, pathlib, sys
work = pathlib.Path(sys.argv[1]).resolve()
cfg = json.loads(pathlib.Path('examples/templates.json').read_text())
cfg['node'] = 'edge-a'
doc = dict(node=cfg['node'], scope='build', version=1, tenants=cfg.pop('tenants'))
data = json.dumps(doc).encode()
catalog = work / 'catalog-1.json'
catalog.write_bytes(data)
catalog.chmod(0o600)
cfg['template_source'] = dict(path=str(catalog), scope=doc['scope'],
                              version=doc['version'], sha256=hashlib.sha256(data).hexdigest())
(work / 'snapshot.json').write_text(json.dumps(cfg))
PY
./anf check --config "$work/snapshot.json"
./anf preview --config "$work/snapshot.json" --hints examples/hints.json
```

预期与内联示例一致。A 只获准明确申请且未命中禁区的部分，B 仍无许可。启用后按以下要求维护文件。

- 快照必须有 `node` 和 `template_source`，不得再含 `tenants`。目录文件包含 `node`、`scope`、`version` 和非空值的 `tenants` 数组。空数组代表没有可用租户。目录和快照分别最多 8 MiB。远端响应不能指定路径或模板来源。
- `path` 为规范绝对路径，父目录不能允许组或其他用户写入。文件限当前服务用户所有的普通文件，权限 0600，拒绝符号链接和多重硬链接。摘要为文件全部原始字节的 SHA-256 小写十六进制，末尾换行也计入。
- `node`、`scope`、`version` 必须和目录一致。作用域由可信发布者分配，目录中不同租户的同名模板独立核验。相同节点、路径、版本、作用域、摘要和内部网段才会复用上限。新禁区和宿主接口地址在本次安装重新应用。
- 更新时先写入新的不可变目录文件，再发布更高 `generation` 的完整快照。修改路径、作用域或内容须同时提高目录的正整数 `version`。只修改运行申请可沿用同一目录版本。更改目录时应整体发布，并把已经越界的申请一并收紧。SIGHUP 触发读取，单独替换目录文件不会自动刷新。
- 节点持久保存模板版本和来源摘要。重启后仍拒绝降版、同版替换或删除已固定的来源。校验错误、文件不可用或申请越界会使本次快照失败，服务不能据缓存扩权。恢复时同时核对快照和模板版本，参见[运行生命周期](lifecycle.md)。

### 回读与退出

`anf status --state FILE` 的 `templates` 返回当前模板版本、`reads` 读取次数、`compilations` 公共上限编译次数、`reuses` 编译缓存复用次数及 `subscribers` 活动订阅数。计数从本次进程启动开始，仅统计服务内的模板刷新。单独运行的离线命令各自读取。两个运行共用一次初装，随后保留订阅且按原来源成功刷新一次，预期读取 2 次、编译 1 次、复用 1 次。

订阅直接关联运行的工作进程与监听生命周期。删除、隔离、租期结束或进程退出后，该运行不再计入活动订阅。最后一个运行退出后，节点在采样或下一次刷新前释放已编译目录，保留版本记录。刷新和激活串行执行，没有可在撤权后重新安装旧权限的后台回调。实现和用例见[目录读取](../../internal/node/shared_catalog.go)、[上限索引](../../internal/policy/catalog.go)与[缓存、回放和退出测试](../../internal/node/shared_catalog_test.go)。
