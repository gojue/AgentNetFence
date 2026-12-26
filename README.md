<h1 align="center">AgentNetFence</h1>

<p align="center"><strong>Network Firewall and Credential Protection for Agent Sandboxes</strong></p>

<p align="center">
  <strong>English</strong> · <a href="./README-zh_hans.md">汉字</a>
</p>

<p align="center">
  <a href="https://github.com/gojue/AgentNetFence/actions/workflows/e2e.yml"><img alt="AgentNetFence CI" src="https://github.com/gojue/AgentNetFence/actions/workflows/e2e.yml/badge.svg?branch=master&amp;event=push" /></a>
  <a href="https://github.com/gojue/AgentNetFence/releases"><img alt="Latest stable release" src="https://badgen.net/github/release/gojue/AgentNetFence/stable" /></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/gojue/AgentNetFence" /></a>
  <a href="LICENSE"><img alt="Apache-2.0" src="https://img.shields.io/github/license/gojue/AgentNetFence" /></a>
</p>

<p align="center">
  <a href="#sandbox-firewall-comparison">Compare</a> · <a href="#quick-start">Quick start</a> · <a href="docs/guide.md">Technical guide</a>
</p>

Control which destinations and APIs each sandbox run can access. When an AI agent, script or CLI tool calls a managed HTTPS service, the host injects the credential only after approving the request and verifying the upstream certificate. The key stays outside the sandbox.

## Why AgentNetFence

Even an agent with root access inside a sandbox is subject to the egress policy on the trusted Linux host. Access is denied by default. Platform deny rules take priority. Firecracker runs unmodified. Applications need no proxy settings.

```mermaid
flowchart LR
    A["Sandbox A · 10.250.1.2"] --> PA["Host · Policy A"]
    B["Sandbox B · 10.250.1.2"] --> PB["Host · Policy B"]
    PA --> DB["Database and documentation site"]
    PB --> Web["Only fetch.example.test"]
    PA -. Deny .-> Deny["Restricted networks"]
    PB -. Deny .-> Deny
    classDef allow fill:#dcfce7,stroke:#15803d,color:#14532d
    classDef block fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class DB,Web allow
    class Deny block
```

[Two sandboxes can share an IP](examples/slots.json) and still have different permissions. In a [Linux test](docs/development/testing.md#linux-接管与撤权验证记录), revoking one database port in A **closed 8 connections while 6 others in A and all 12 in B stayed open**.

## Use cases

| What you need | Policy you can enforce |
|---|---|
| A coding agent needs dependencies | Allow only approved repository and package registry domains. Block access to internal management networks. |
| An engineering agent reads issues and opens tickets | Inject a read-only token for the repository API and a separate API key for the ticketing service. Authorize each site independently. |
| An agent needs streaming model output | Allow only `POST /v1/chat/completions`. Inject the key on the host and check each SSE event. |
| A support agent needs a read-only product catalog | Allow `GET` and deny `DELETE` on the same product endpoint. |
| A tenant resumes a sandbox on a different host | Confirm the old run has lost access. Reauthorize the new run under current policy so a snapshot cannot restore revoked permissions. |

## Core features

**Credential injection and key echo protection.** [One sandbox can use several credentials](examples/credentials.json). For each request, the host checks the run, destination and API permissions. It verifies the upstream HTTPS certificate before adding that site's credential to the request headers.

```mermaid
flowchart LR
    A["Agent"] --> F["AgentNetFence"]
    S["Script"] --> F
    C["CLI tool"] --> F
    F -->|Bearer| Code["Repository · Read issue"]
    F -->|X-API-Key| Ticket["Help desk · Open ticket"]
    F -->|Api-Key| Model["Model · Stream output"]
    F -. Unauthorized .-> Stop["Deny without injection"]
    classDef block fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class Stop block
```

The proxy checks responses for the key it injected. It checks [JSON and text](docs/features/credentials.md#检查-api-响应) in full, up to 1 MiB. For [SSE](docs/features/credentials.md#sse-流式响应), it streams each cleared event, buffers possible key fragments and stops the stream on a match.

- **Network and API access control.** Allow TCP ports on specific IPv4 networks, or specify domains, wildcards, HTTP methods and paths. The destination still checks business permissions.
- **Revocation and auditing.** Recheck open connections on policy changes and close those that lose access or cannot be verified. Trace denials by run and request.

> **Deployment requirements.** You need control of the Linux host and sandbox network. HTTPS inspection requires clients to trust the proxy CA. An external system issues and rotates credentials. **A run with credential injection can reach only its bound HTTPS sites and cannot connect directly to Redis.** Lab tests cover Firecracker. Production capacity remains unverified. [Scope and limits](docs/guide.md#scope-and-limits)

## Sandbox firewall comparison

✅ Supported · ⚠️ Conditional or unverified · ❌ Confirmed gap in this scenario

| Capability | **[AgentNetFence](docs/features/policy.md)** | [E2B](https://docs.e2b.dev/network/internet-access) | [OpenSandbox](https://open-sandbox.ai/architecture/fast-sandbox/networking) | [CubeSandbox](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md) |
|:---|:---:|:---:|:---:|:---:|
| Close existing TCP connections on revocation | ✅ [Includes idle TCP](docs/architecture.md#更新与故障范围) | ⚠️ [Unverified](docs/comparisons/e2b.md#更新策略时哪些连接仍可能存活) | ⚠️ [Connections may persist](docs/comparisons/opensandbox.md#撤权故障和业务连续性) | ❌ [On next packet only](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md#what-happens-to-connections-that-are-already-open) |
| Reauthorize on cross-host restore | ✅ [4 restores passed](docs/development/testing.md#v2-双宿主生命周期验收) | ⚠️ [Pre-pause updates verified](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L424) | ⚠️ [Saved policy reused](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L311-L321) | ⚠️ [Post-update clones verified](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L344-L366) |
| Check HTTPS host per request | ✅ [Includes HTTP/2](docs/features/protocols.md) | ⚠️ [Standard list checks SNI only](https://docs.e2b.dev/network/internet-access#domain-based-filtering) | ⚠️ [Credential sites by default](https://open-sandbox.ai/architecture/fast-sandbox/networking) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| API access control | ✅ [Method and path](docs/features/policy.md#按方法和路径限制-api) | ⚠️ [Host rewrites verified](https://docs.e2b.dev/network/internet-access#per-host-request-transforms) | ⚠️ [Credential scope verified](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2748-L2761) | ✅ [Method and path](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| Credential injection | ✅ [Bearer and API keys](docs/features/credentials.md#凭据注入) | ✅ [Secret.fill](https://docs.e2b.dev/secrets) | ✅ [Vault](https://open-sandbox.ai/guides/credential-vault) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md#credential-injection) |
| Block key echoes in response bodies | ✅ [Text, JSON, SSE](docs/features/credentials.md#检查-api-响应) | ❌ [Keys may be returned](https://docs.e2b.dev/secrets) | ⚠️ [Header redaction verified](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3303-L3387) | ❌ [Echo visible in test](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194) |

OpenSandbox refers to Fast Sandbox. Third-party entries reflect public documentation, source code and test cases reviewed on December 25, 2026. We did not run those products. Each cell links to its evidence.

## Quick start

From the repository root, use Go 1.26 or later to preview credential injection for three sites. Then compare read and delete permissions in a [separate product API example](examples/api.json). These offline checks leave networking unchanged and need no target connection or secret.

```sh
go build -mod=readonly -o ./anf ./cmd/anf
./anf preview --config examples/credentials.json
for method in GET DELETE
do
  ./anf decide --config examples/api.json --vm vm-a \
    --dst 8.8.8.8:443 --domain catalog.example.test --answers 8.8.8.8 \
    --method "$method" --path /v1/products/42
done
```

The `managed` list shows each site’s API permissions, injection method and response mode. For the product API, `GET` returns `allow_domain` and `DELETE` returns `deny`.

[Multi-site credentials](docs/guide.md#credential-injection) · [Deployment](docs/guide.md#architecture-and-deployment) · [Test results](docs/guide.md#verification) · [Developer guide](docs/guide.md#documentation-and-development) · [E2E tests](e2e/README.md)

## License

Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.

AgentNetFence is licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`). Third-party components retain their own licenses. See the notices for [datagrams](e2e/lab/datagrams/THIRD_PARTY_NOTICES.md) and [protocols](e2e/lab/policy-matrix/protocols/THIRD_PARTY_NOTICES.md).
