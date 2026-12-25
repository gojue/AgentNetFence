# DNS 分区与故障切换

在本地快照或[远程模式的宿主启动文件](remote-policy.md#宿主启动文件)中配置 `resolvers`。平台提供相互独立的公网和内网递归解析服务。以下是配置片段，文档保留地址须替换为宿主可达的受信服务器。

```json
{
  "resolvers": {
    "public": ["192.0.2.10:53", "192.0.2.11:53"],
    "internal": ["192.0.2.20:53", "192.0.2.21:53"],
    "timeout_ms": 1000
  }
}
```

[配置](../internal/resolver/resolver.go)每区最多 4 个端点，按顺序使用。须至少配置一个区。端点为 IPv4 或方括号包围的 IPv6 地址加非零端口，允许宿主回环地址。同一个端点不得重复登记或跨区复用。单台服务器的总时限为 10 至 2000 毫秒，省略或填 0 使用 1000 毫秒，还受请求总时限和运行撤权约束。

## 名称如何选区

1. 在查询前用请求的具体站名匹配运行的域名规则。仅 `rules.domains` 使用 `public`，仅 `rules.internal_domains` 使用 `internal`。未授权或未配置对应区时拒绝，不查询其他区、操作系统解析器或搜索后缀。旧配置整体省略 `resolvers` 时沿用宿主解析，无法提供分区保证。
2. [宿主](../internal/resolver/wire.go)自行构造绝对名称的 A 查询。先核验 A，再向同一端点查询 AAAA，按[网络边界](policy.md#域名规则和-dns)复核全部候选。任意候选越界都不会向来宾返回业务 IP 或拨号。仅从递归服务的应答接受完整 CNAME 链，最多 8 跳，不另行查询别名，也不将附加记录当成业务地址。
3. 默认使用 UDP，合法的截断应答仅在同一端点改用 TCP。检查应答标识、问题、类型、地址归属和记录数量。UDP 应答上限为 4096 字节，TCP 为 16 KiB，资源记录合计最多 64 条。仅服务故障或超时会改用同区下一台服务器。从头查询完整地址集，不拼接两台服务器的结果。撤权会关闭查询连接。
4. [槽位网关](../internal/proxy/dns.go)的 TCP 和 UDP 查询共用这一流程。获准的 AAAA 问题直接得到空答。A 成功时只返回一个 TTL 为 0 的 IPv4。业务代理重新解析并在拨号前复核当前策略。DNS 应答不会增加任何四层授权。

## 从网关事件定位结果

| 最终结果 | A 查询应答 | 宿主事件 | 同区切换 |
| --- | --- | --- | --- |
| 可用 IPv4 | NOERROR | `dns_answer` | 否 |
| 未授权、缺区或上游拒绝 | REFUSED | `dns_refused` | 否 |
| 域名不存在或无 A 记录 | NXDOMAIN 或 NOERROR 空答 | `dns_no_records` | 否 |
| 地址越界 | SERVFAIL | `dns_boundary` | 否 |
| 应答格式或归属异常 | SERVFAIL | `dns_invalid` | 否 |
| 超时 | SERVFAIL | `dns_timeout` | 时限内可以 |
| 上游 SERVFAIL 或网络故障 | SERVFAIL | `dns_failure` | 时限内可以 |

解析链路为普通 DNS，部署方须保证宿主到递归服务的网络可信，并在服务端限制递归转发范围。程序无法约束上游如何转发，也不提供 DNSSEC 验证或加密 DNS。来宾若另获任意字节的 TCP 例外，仍须按[四层权限](policy.md)评估加密 DNS 和中转风险。

## 回环测试

```sh
go test -race -count=3 -run '^TestResolver(Config|E2E|GatewayE2E)$' ./internal/resolver ./internal/proxy
```

[上游测试](../internal/resolver/resolver_test.go)在两个回环端点计数，先核实各区仅访问对应服务器，再将两个端点配置到同区验证切换。覆盖截断、异常应答、混合地址、取消以及备用服务重新查询 A 和 AAAA。[网关测试](../internal/proxy/resolver_test.go)检查来宾应答、审计分类和业务拨号次数，模拟首次获准后解析地址变化。业务拨号使用测试替身，不接触外部服务。
