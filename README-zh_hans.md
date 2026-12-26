<p align="center">
  <img src="./images/agentnetfence-logo.svg" alt="AgentNetFence" width="136" height="136">
</p>

<h1 align="center">AgentNetFence</h1>

<p align="center"><strong>面向 Agent 沙箱的网络防火墙与凭据保护服务</strong></p>

<p align="center">
  <a href="./README.md">English</a> · <strong>汉字</strong>
</p>

<p align="center">
  <a href="https://github.com/gojue/AgentNetFence/actions/workflows/e2e.yml"><img alt="持续集成" src="https://github.com/gojue/AgentNetFence/actions/workflows/e2e.yml/badge.svg?branch=master&amp;event=push" /></a>
  <a href="https://github.com/gojue/AgentNetFence/releases/latest"><img alt="最新正式版本" src="https://img.shields.io/github/v/release/gojue/AgentNetFence?display_name=tag&amp;sort=semver" /></a>
  <a href="go.mod"><img alt="Go 版本" src="https://img.shields.io/github/go-mod/go-version/gojue/AgentNetFence" /></a>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/github/license/gojue/AgentNetFence" /></a>
</p>

<p align="center">
  <a href="#同类沙箱防火墙对比">方案对比</a> · <a href="#快速开始">快速开始</a> · <a href="docs/guide-zh_hans.md">技术指南</a>
</p>

你可以为每次沙箱运行指定允许访问的目标和 API。AI Agent、脚本或命令行工具调用受管 HTTPS 服务时，宿主先核对请求权限和上游证书，再注入对应站点的凭据。密钥无需交给沙箱。

## 为什么选择 AgentNetFence

即使 Agent 在沙箱内有 root 权限，可信 Linux 宿主仍能按每次运行独立执行出站策略。默认拒绝，平台禁区优先。无需修改 Firecracker，应用也无需配置代理地址。

[![两个沙箱共用相同的 IP 和 MAC。沙箱 A 可访问数据库和文档站，B 可访问 fetch 站点，平台禁区对两者都生效。](images/agentnetfence-product.png)](images/agentnetfence-product.svg)

图中展示了[示例策略](examples/slots.json)的部分规则。即使两个沙箱使用相同的 IP 和 MAC，宿主也能分别授权。在一次 [Linux 撤权实验](docs/development/testing.md#linux-接管与撤权验证记录)中，撤销 A 对一个数据库端口的访问后，**8 条失权连接关闭，A 的另外 6 条和 B 的 12 条连接无需重连**。

## 应用场景

| 你的需求 | 可执行的策略 |
|---|---|
| AI 编程助手要下载依赖 | 仅放行指定代码仓库和软件源的域名，拒绝访问内部管理网 |
| 研发 Agent 读取 Issue 并创建工单 | 为代码仓库 API 注入只读令牌，为工单 API 注入独立的 API Key，两个站点分别授权 |
| 模型调用需要流式输出 | 只允许 `POST /v1/chat/completions`，宿主注入密钥并逐事件检查 SSE 响应 |
| 客服 Agent 只读商品目录 | 对同一商品接口允许 `GET` 读取，拒绝 `DELETE` 删除 |
| 多租户沙箱暂停后换机恢复 | 先确认旧运行失权，新宿主按最新策略重新授权，暂停期间撤销的权限不随快照恢复 |

## 核心能力

**凭据注入与密钥回显防护**　[多站点示例](examples/credentials.json)展示了一个沙箱如何使用三套独立凭据。宿主逐请求核对运行、目标域名和 API 权限，验证上游 HTTPS 证书后才把对应凭据写入请求头。

```mermaid
flowchart LR
    A["Agent"] --> F["AgentNetFence"]
    S["脚本"] --> F
    C["命令行工具"] --> F
    F -->|Bearer| Code["代码仓库 · 读取 Issue"]
    F -->|X-API-Key| Ticket["工单系统 · 创建工单"]
    F -->|Api-Key| Model["模型服务 · 流式生成"]
    F -. 未授权 .-> Stop["拒绝请求，不注入凭据"]
    classDef block fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class Stop block
```

上游响应也会检查本次注入的密钥是否被回显。[JSON 和文本](docs/features/credentials.md#检查-api-响应)最多 1 MiB，完整检查后交付。[SSE](docs/features/credentials.md#sse-流式响应) 逐事件返回，可能拼出密钥的片段会暂存，确认回显后中断该流。

- **网络与 API 访问控制**　可限定 IPv4 网段和 TCP 端口，也可按域名、通配符、HTTP 方法和路径授权。业务权限仍由目标服务校验。
- **动态撤权与审计**　按新策略复核已有连接，关闭失权或无法确认的连接。可按运行和请求追查拒绝原因。

<details>
<summary>查看 Linux 宿主如何接管流量并执行策略</summary>

[![宿主按 VM 和运行标识绑定策略，在独占 TAP 校验流量，再按目标地址、端口和站名决定是否转发。](images/agentnetfence-architecture.png)](images/agentnetfence-architecture.svg)

平台禁区优先。目标已获 TCP 直连许可时，流量直接中继。未命中直连许可时，宿主才对 HTTP（80）和 HTTPS（443）请求检查域名和 API 权限。[详细判定流程](docs/guide-zh_hans.md#从沙箱到目标服务)

</details>

> **选型前提**　需控制 Linux 宿主和沙箱网络。检查 HTTPS 需客户端信任代理 CA。凭据由外部系统签发和轮换。启用凭据注入后，**该运行只允许访问已绑定的 HTTPS 站点，不能同时直连 Redis**。已在 Firecracker 实验环境验证，生产规模待测。[适用范围与限制](docs/guide-zh_hans.md#适用范围与限制)

## 同类沙箱防火墙对比

✅ 支持　⚠️ 有条件或未核实　❌ 已确认不满足该场景

| 能力 | **[AgentNetFence](docs/features/policy.md)** | [E2B](https://docs.e2b.dev/network/internet-access) | [OpenSandbox](https://open-sandbox.ai/architecture/fast-sandbox/networking) | [CubeSandbox](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md) |
|:---|:---:|:---:|:---:|:---:|
| 撤权时关闭存量 TCP 连接 | ✅ [含空闲连接](docs/architecture.md#更新与故障范围) | ⚠️ [未核实](docs/comparisons/e2b.md#更新策略时哪些连接仍可能存活) | ⚠️ [旧连接可能保留](docs/comparisons/opensandbox.md#撤权故障和业务连续性) | ❌ [下次发包才复核](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md#what-happens-to-connections-that-are-already-open) |
| 跨宿主恢复时重新授权 | ✅ [4 次换主通过](docs/development/testing.md#v2-双宿主生命周期验收) | ⚠️ [仅核实暂停前更新](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L424) | ⚠️ [沿用快照策略](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L311-L321) | ⚠️ [仅核实更新后克隆](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L344-L366) |
| 逐请求校验 HTTPS 主机名 | ✅ [含 HTTP/2](docs/features/protocols.md) | ⚠️ [常规白名单只查 SNI](https://docs.e2b.dev/network/internet-access#domain-based-filtering) | ⚠️ [默认仅凭据站点解密](https://open-sandbox.ai/architecture/fast-sandbox/networking) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| API 访问控制 | ✅ [方法和路径](docs/features/policy.md#按方法和路径限制-api) | ⚠️ [仅核实按主机改写](https://docs.e2b.dev/network/internet-access#per-host-request-transforms) | ⚠️ [已核实凭据范围](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2748-L2761) | ✅ [方法和路径](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| 凭据注入 | ✅ [Bearer、API Key](docs/features/credentials.md#凭据注入) | ✅ [Secret.fill](https://docs.e2b.dev/secrets) | ✅ [Vault](https://open-sandbox.ai/guides/credential-vault) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md#credential-injection) |
| 拦截响应正文中的密钥回显 | ✅ [文本、JSON、SSE](docs/features/credentials.md#检查-api-响应) | ❌ [可能回传](https://docs.e2b.dev/secrets) | ⚠️ [仅核实响应头脱敏](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3303-L3387) | ❌ [该用例可见回显](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194) |

OpenSandbox 指 Fast Sandbox。第三方结论限于 2026-12-25 核对的公开文档、源码和测试用例，未运行第三方实例。点击表内链接查看依据。

## 快速开始

在 Linux 上运行 `uname -m` 查看架构。打开[最新发布页](https://github.com/gojue/AgentNetFence/releases/latest)，从 **Assets** 中下载对应的二进制包和 [SHA256SUMS](https://github.com/gojue/AgentNetFence/releases/latest/download/SHA256SUMS)，放在同一个空目录。包内自带示例，离线试用无需 Go、root 权限或真实密钥。

| `uname -m` | 压缩包文件名后缀 |
|---|---|
| `x86_64` | `-linux-amd64.tar.gz` |
| `aarch64` 或 `arm64` | `-linux-arm64.tar.gz` |

<details>
<summary>用 curl 自动识别架构并下载最新正式版</summary>

```sh
(
  set -eu
  case "$(uname -m)" in
    x86_64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "Unsupported CPU: $(uname -m)" >&2; exit 1 ;;
  esac
  releases=https://github.com/gojue/AgentNetFence/releases
  page=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$releases/latest")
  tag=${page##*/}
  url="$releases/download/$tag"
  curl -fSLO "$url/agentnetfence-$tag-linux-$arch.tar.gz"
  curl -fSLO "$url/SHA256SUMS"
)
```

</details>

在下载目录中校验并解压，然后预览[三个站点的凭据注入配置](examples/credentials.json)。

```sh
sha256sum --check --ignore-missing SHA256SUMS &&
tar -xzf agentnetfence-*-linux-*.tar.gz &&
cd agentnetfence-*-linux-*/ &&
./anf preview --config examples/credentials.json
```

输出中的 `managed` 列出各站点的 API 权限、注入方式和响应模式。接着在解压后的目录中，换用[商品接口示例](examples/api.json)，对比同一路径的两种请求。

```sh
for method in GET DELETE
do
  ./anf decide --config examples/api.json --vm vm-a \
    --dst 8.8.8.8:443 --domain catalog.example.test --answers 8.8.8.8 \
    --method "$method" --path /v1/products/42
done
```

`GET` 返回 `allow_domain`，`DELETE` 返回 `deny`。以上演算不连接目标服务，也不修改宿主网络。

[从源码构建](docs/guide-zh_hans.md#从源码构建) · [多站点凭据配置](docs/features/credentials.md#同一沙箱访问多个服务) · [部署步骤](docs/guide-zh_hans.md#架构与部署) · [验证结果](docs/guide-zh_hans.md#验证结果) · [开发指南](docs/guide-zh_hans.md#文档与开发指南) · [E2E 测试](e2e/README.md)

## 许可证

Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.

AgentNetFence 采用 [Apache License 2.0](LICENSE)（`Apache-2.0`）。第三方组件沿用各自的许可证，相关声明见 [datagrams](e2e/lab/datagrams/THIRD_PARTY_NOTICES.md) 和 [protocols](e2e/lab/policy-matrix/protocols/THIRD_PARTY_NOTICES.md)。
