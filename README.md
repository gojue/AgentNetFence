# AgentNetFence · Egress firewall for AI agent sandboxes

**English** · [汉字](README-zh_hans.md)

AgentNetFence (`anf`) enforces a separate outbound network policy for each microVM run on a trusted Linux host. The policy applies even when the agent has root access inside the guest. Applications need no proxy settings. AgentNetFence works with an unmodified Firecracker virtual machine monitor (VMM).

[Compare firewalls](#sandbox-firewall-comparison) · [Features](#core-features) · [E2B integration](#e2b-scheduling-and-network-policy) · [Setup](#from-certificates-to-policy-enforcement) · [Quick start](#quick-start) · [Traffic path](#where-the-host-intercepts-traffic) · [Policy sources](#policy-sources) · [Testing](#pull-requests-and-tests) · [Documentation](#documentation) · [Development](#development) · [License](#license)

```mermaid
flowchart LR
    A["Sandbox A · 10.250.1.2"] --> PA["Policy A"]
    B["Sandbox B · 10.250.1.2"] --> PB["Policy B"]
    PA --> DB["10.60.1.10:6379"]
    PA --> Docs["docs.example.test"]
    PB --> Fetch["fetch.example.test"]
    PA -. Block .-> Deny["Restricted networks"]
    PB -. Block .-> Deny
    classDef blocked fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class Deny blocked
```

Two sandboxes can use the same guest IP and still have different permissions. In the [three-sandbox example](examples/slots.json), A can reach the database and the documentation site. B can only reach `fetch.example.test` through the proxy. C has an empty allowlist, so the host denies all application traffic. Each application still has to authenticate with its destination. [Original diagram in Chinese](images/agentnetfence-product.png) · [SVG](images/agentnetfence-product.svg)

## Sandbox firewall comparison

**What happens to open connections when you revoke access to one database port?** In a [Linux revocation test](docs/testing.md#linux-接管与撤权验证记录), AgentNetFence closed only the eight connections that lost access in sandbox A. The other six connections in A and all twelve in B kept transferring data without reconnecting.

✅ Supported · ❌ Confirmed to fall short in this scenario · ⚠️ Conditional or unverified

| Capability | **[AgentNetFence](docs/policy.md)** | [E2B](https://docs.e2b.dev/network/internet-access) | [OpenSandbox](https://open-sandbox.ai/architecture/fast-sandbox/networking) | [CubeSandbox](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md) |
|:---|:---:|:---:|:---:|:---:|
| **TCP teardown on revocation** | ✅ [Includes idle connections](docs/architecture.md#更新与故障范围) | ⚠️ [Unverified](docs/comparisons/e2b.md#更新策略时哪些连接仍可能存活) | ⚠️ [Connections may persist](docs/comparisons/opensandbox.md#撤权故障和业务连续性) | ❌ [Rechecks on next packet](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/network-policy.md#what-happens-to-connections-that-are-already-open) |
| **Reauthorization on cross-host restore** | ✅ [Revocation during pause (4/4 passed)](docs/testing.md#v2-双宿主生命周期验收) | ⚠️ [Only pre-pause updates verified](https://github.com/e2b-dev/runtime/blob/d3dc195eefe49b7a2adff96baebe9099d4299399/packages/api/integration/internal/tests/api/sandboxes/sandbox_network_update_test.go#L361-L424) | ⚠️ [Uses saved policy](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/scripts/fast-sandbox-env/verify/snapshot.sh#L311-L321) | ⚠️ [Only cloning after updates verified](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_policy_update.py#L344-L366) |
| **Per-request HTTPS hostname checks** | ✅ [Shared IPs and HTTP/2](docs/http2.md) | ⚠️ [Standard allowlist checks SNI only](https://docs.e2b.dev/network/internet-access#domain-based-filtering) | ⚠️ [Default TLS inspection for credential-bound hosts only](https://open-sandbox.ai/architecture/fast-sandbox/networking) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| API access control | ✅ [Method, path, and path prefix](docs/policy.md#按方法和路径限制-api) | ⚠️ [Host-based rewrites verified](https://docs.e2b.dev/network/internet-access#per-host-request-transforms) | ⚠️ [Vault scopes credentials](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L2748-L2761) | ✅ [Method and path rules](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md) |
| Credential injection | ✅ [Bearer and API keys](docs/managed-requests.md#凭据注入) | ✅ [Secret.fill](https://docs.e2b.dev/secrets) | ✅ [Vault](https://open-sandbox.ai/guides/credential-vault) | ✅ [CubeEgress](https://github.com/TencentCloud/CubeSandbox/blob/master/docs/guide/security-proxy.md#credential-injection) |
| **Response body filtering (key echoes)** | ✅ [Text, JSON, and SSE](docs/managed-requests.md#sse-流式响应) | ❌ [Upstream may echo keys](https://docs.e2b.dev/secrets) | ⚠️ [Only header redaction verified](https://github.com/opensandbox-group/OpenSandbox/blob/ed8ad962402ccd741ca5f2050742c902ccaba7cf/components/egress/mitmscripts/system.py#L3303-L3387) | ❌ [Key visible in test response](https://github.com/TencentCloud/CubeSandbox/blob/bdba5535bc397a8a46521450d732bd4036ab7f6c/tests/e2e/sdk_compat/cases/network/test_l7_egress.py#L169-L194) |

The OpenSandbox column covers Fast Sandbox. The comparison draws on public documentation, source code, and test cases reviewed on December 25, 2026. We did not run the third-party products.

In the [API example](examples/api.json), sandbox A can only read products and B can only submit orders. The proxy verifies the upstream TLS certificate before injecting B's API key into the request header. The key stays outside the sandbox. For JSON and text, the proxy checks the entire response (up to 1 MiB) and blocks it if it contains the key used for that request.

**Stream model output as it arrives.** Set `"response": "sse-v1"` on the managed service and send `"stream": true` in the client request, as in the [SSE example](examples/sse.json). The proxy forwards each safe event immediately. If a key might span network reads or successive `delta.content` values, the proxy holds the affected events until it can rule out a match. If the key matches, the proxy discards the buffered events and stops that stream. [Detection scope and limits](docs/managed-requests.md#sse-流式响应)

Per-request HTTPS inspection requires clients to trust the proxy CA. API rules cannot coexist with raw TCP passthrough on ports 80 or 443.

## Core features

| Feature | How it works |
|---|---|
| Per-run isolation | Each run has its own network slot. Reusing an IP address, MAC address, or image does not transfer permissions. Both remote mode and automatic local interception bind the run to the VMM process using its start time and a `pidfd`. |
| Destination controls | Platform deny rules take precedence. TCP rules match an IPv4 address or CIDR and a destination port. HTTP and HTTPS support [exact and wildcard domains](docs/policy.md#域名规则和-dns). `*.example.com` covers subdomains at any depth. The apex requires a separate rule. |
| Templates and previews | Tenant and template limits both apply. [`anf preview`](docs/policy.md#模板与权限预览) shows effective permissions, exclusions, policy sources, and risks such as shared IPs. |
| Fault isolation | A failing listener can back off independently. Set [concurrency, buffer, and bandwidth limits](CLI.md#资源保护) per run, tenant, and node. |
| DNS controls | The gateway provides [separate public and private DNS resolution](docs/resolvers.md). A DNS answer grants no direct IP access. The host proxy resolves the name again and checks every candidate address. |
| Policy updates | Load local snapshots, update one run, or fetch full snapshots over mutual TLS. The host rechecks each connection against the type of rule that originally authorized it. Connections stay open only while the host can confirm access. |
| Verification | Use the CLI to [compare versions, run a dry run, and stage rollouts](docs/rollout.md). JSON events link runs, connections, requests, and response sources. PR tests check proxy decisions against what the destination received. |

**Deployment status.** AgentNetFence is undergoing integration testing. It provides a common interface for mapping VMM processes to runs. The deployment platform manages cloud storage, rescheduling, and trust distribution to guest images. [Two-host Firecracker tests](docs/testing.md#v2-双宿主生命周期验收) covered restoring memory snapshots and cold boots from data disks. Cross-host recovery on a cloud platform still needs validation. Other VMMs need tests for exclusive network interfaces, placement, and cleanup. The hardware tests to date cover Firecracker only and do not establish production capacity.

## E2B scheduling and network policy

**E2B selects the host. `anf-policy` determines which destinations the assigned run may reach. `anf` enforces that policy on the host.** Each host fetches its own policy using a distinct certificate. Sandbox traffic goes through the local data plane and bypasses the scheduler and controller.

```mermaid
flowchart TB
    Scheduler["E2B scheduler"] -. Assign run .-> Worker["E2B Worker"]
    Scheduler -. Submit operation .-> Controller["anf-policy"]
    Worker -. Register run .-> Host["anf on the Linux host"]
    Host -. Fetch policy and report status .-> Controller
    Guest["Sandbox"] -->|Dedicated TAP| Host
    Host -->|Allowed traffic| Target["Destination"]
```

A restore on another host requires a new run and fresh authorization. The dashed arrows show management traffic.

[Original diagram in Chinese](images/agentnetfence-v2-architecture.png) · [SVG](images/agentnetfence-v2-architecture.svg) · [Component responsibilities and readiness](docs/architecture.md#e2b-调度与网络管控) · [v2 integration](docs/deployment.md) · [Lifecycle sequences and APIs](docs/api/README.md) · [Two-host topology](e2e/lab/cluster/README.md#双宿主部署拓扑) · [Migration and authorization tests](e2e/lab/cluster/README.md#v2-验收判据)

## From certificates to policy enforcement

A remote deployment uses three components. **The default trust model lets a guest image move between hosts in the same trust domain.** The image contains a dedicated root CA certificate. Each host uses its own intermediate CA and private key to issue short-lived site certificates. Private keys stay on their hosts. The new run must obtain fresh network permissions.

| Setup order | Where it runs | Responsibilities |
|---|---|---|
| 1 · [TLS interception certificates](docs/issuer.md) | External PKI, image builder, and hosts | Manage the dedicated root, approve node certificates, and configure clients to trust the shared root or a single host. |
| 2 · [Policy control plane](docs/policy-server.md) | `anf-policy` on the management network | Authenticate node certificates, issue full snapshots based on placement, and record the latest lease expiry granted. |
| 3 · [Host data plane](docs/data-plane.md) | `anf` on every Linux host | Bind each VMM process to a run and TAP interface, enforce DNS, TCP, HTTP, and HTTPS rules, revoke access, and record audit events. |

We recommend a shared root. If clients must trust only the current host, install that host's intermediate CA and update the trust store when moving the guest. The platform provisions trust stores in both modes. `anf` leaves the guest image unchanged. Check the trust anchors when [upgrading existing images](docs/issuer.md#存量镜像如何升级).

Control-plane mTLS uses separate credentials. Local snapshots work without the remote control plane. A pure Layer 4 relay needs no TLS interception CA.

[How the components interact](docs/architecture.md#三项核心服务) · [Restoring on another host](docs/architecture.md#从云端恢复到另一台宿主) · [Testing both trust models](docs/requirements.md#证书与跨宿主恢复验收)

## Quick start

Run these commands from the repository root with Go 1.26 or later. They evaluate the examples offline and leave the host's network configuration unchanged.

```sh
go build -mod=readonly -o ./anf ./cmd/anf
./anf --help
./anf decide --help
./anf check --config examples/slots.json
./anf preview --config examples/templates.json --hints examples/hints.json
./anf decide --config examples/slots.json --vm vm-a --dst 10.60.1.10:6379
./anf decide --config examples/slots.json --vm vm-b --dst 10.60.1.10:6379
```

In the preview, A requests a subnet that contains a shared address. Look for `shared_ip` and the excluded address `10.60.2.3/32`. B requests no permissions.

The last two commands use a separate three-slot configuration. Expect `allow_tcp` for A and `deny` for B. See the [CLI guide](CLI.md) for all configuration options, or try the [conflict example](docs/policy.md#冲突示例) to see what happens when an allowed domain resolves to a blocked IP.

## Where the host intercepts traffic

```mermaid
flowchart TD
    TAP["Dedicated TAP for this run"] --> Filter["nftables ingress checks"]
    Filter -->|Gateway DNS| DNS["DNS resolver"]
    Filter -->|TCP via TPROXY| Host["anf checks the original destination"]
    Host -->|Platform deny rule| Stop["Deny"]
    Host -->|IP and port allowed| Relay["Layer 4 relay"]
    Host -->|No TCP grant on port 80 or 443| Site["Check hostname and request rules"]
    Site -->|Allowed| Proxy["HTTP or HTTPS proxy"]
    Site -->|Denied| Stop
    classDef blocked fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class Stop blocked
```

1. **TAP ingress.** Each run has a dedicated network namespace. At `netdev ingress`, nftables checks the source and protocol. The ordinary `FORWARD` path drops traffic by default.
2. **Transparent interception.** TPROXY in `PREROUTING` and policy routing send TCP traffic to the slot's listener while preserving the original destination. Only gateway DNS gets a UDP exception. In local file mode, the orchestrator installs and reads back rules and routes by default. Dynamic mode requires `--takeover`. Local mode can opt in as well. With this flag, AgentNetFence can install rules in a fresh, exclusive slot and check for drift.
3. **Authorization and dialing.** The host checks platform deny rules first, then the destination address and TCP port. A Layer 4 grant allows arbitrary bytes and covers all sites sharing that address and port. Only HTTP on port 80 and HTTPS on port 443 without a matching TCP grant proceed to hostname checks. A failed check stops the request.

[Architecture and failure isolation](docs/architecture.md) · [Original diagram in Chinese](images/agentnetfence-architecture.png) · [SVG](images/agentnetfence-architecture.svg) · [Linux integration requirements](CLI.md#linux-接入边界)

## Policy sources

| Command | Purpose |
|---|---|
| `anf serve --config FILE` | Serve a local snapshot. The orchestrator assigns runs to hosts. Send `SIGHUP` to load a newer version. |
| `anf update --config FILE --delta CHANGE` | Verify the base version, node, and run, then write a new snapshot atomically. Reload and verify it after publication. |
| `anf status --state FILE` | Read the last persisted version, phase, runs, and isolation state. This snapshot alone cannot establish service health. |
| `anf-policy init --config FILE` | Initialize the [controller ledger](docs/policy-server.md). The command refuses to overwrite existing state. |
| `anf-policy check --config FILE` | Check the configuration, approval catalog, and ledger without modifying them. |
| `anf-policy serve --config FILE` | Accept scheduler operations over management mTLS and issue short leases according to node assignments. |
| `anf fetch --remote FILE` | Fetch the full snapshot for this node and print a validation summary without intercepting traffic. |
| `anf serve --remote FILE --state STATE --takeover` | Accept registration, isolation, and unbinding requests from the local Worker. Install remote grants for each run and report status. |

Automatic interception in local file mode requires `--takeover --inventory INVENTORY` and a [run inventory](examples/inventory.json). In remote mode, the Worker registers each run through a private Unix socket instead of supplying a static inventory at startup. In both modes the VMM must already own its TAP exclusively, and application traffic must still be isolated.

The local state file defaults to the configuration path with `.state` appended. Remote mode requires an explicit persistent state path. Keep the two state files separate and inspect either with `anf status --state FILE`. Before moving or reusing a slot, verify that the previous run has lost access. Preserve the highest accepted version and records of retired runs. [Process binding](docs/runtime.md) · [Failures and recovery](docs/remote-policy.md#版本续租与故障)

## Pull requests and tests

Every feature needs automated tests. Each new commit on a pull request must pass [AgentNetFence E2E](.github/workflows/e2e.yml). Follow the [integration test guide](docs/testing.md#本地执行) to prepare dependencies for all three Go modules. Then run the suite from the repository root.

```sh
python3 e2e/run.py
```

The suite covers CLI decisions, signal-based reloads, simulated ingress state and drift, loopback mTLS, listener failures, revocation under load, template previews, and 53 proxy scenarios. On Linux it also tests the `pidfd` lifecycle. Validate KVM, TAP, and live traffic separately on isolated hosts.

## Documentation

The detailed guides and original diagrams are in Simplified Chinese.

| Task | Resources |
|---|---|
| Set up the three components | [Certificates and trust](docs/issuer.md) · [Policy control plane](docs/policy-server.md) · [Host data plane](docs/data-plane.md) |
| Understand host interception or integrate another VMM | [Host network architecture](docs/architecture.md) · [Runtime identity](docs/runtime.md) |
| Predict how DNS, TCP, and domain rules interact | [Policy decisions and offline examples](docs/policy.md) · [CLI and configuration](CLI.md) |
| Deliver remote policy and revoke access | [Policy server](docs/policy-server.md) · [Node fetches and leases](docs/remote-policy.md) · [Run lifecycle](docs/lifecycle.md) |
| Reuse templates and plan a rollout | [Shared catalog](docs/shared-catalog.md) · [Diffs and dry runs](docs/rollout.md) |
| Configure proxies, identities, and egress | [Node certificate issuance](docs/issuer.md) · [HTTP/2 and gRPC](docs/http2.md) · [Managed requests](docs/managed-requests.md) · [Egress restrictions](docs/exits.md) |
| Publish an inbound service | [Dedicated ingress](docs/inbound.md) |
| Check destination receipts, rule drift, and drops | [Audit correlation](docs/audit.md) · [Kernel checks and counters](docs/ingress-audit.md) |
| Track implementation status | [32 requirements and 17 acceptance scenarios](docs/requirements.md) · [Roadmap](docs/roadmap.md) |
| Reproduce tests and contribute | [Test index](e2e/README.md) · [Integration tests](docs/testing.md) · [Contributor instructions](AGENTS.md) · [PR template](.github/pull_request_template.md) |
| Compare egress policies | [E2B](docs/comparisons/e2b.md) · [OpenSandbox](docs/comparisons/opensandbox.md) |
| Compare network test coverage across sandboxes | [CubeSandbox, OpenSandbox, and E2B test cases](docs/comparisons/network-e2e.md) · [Case-by-case CSV](docs/comparisons/network-e2e.csv) |

## Development

| Task | Starting point |
|---|---|
| Review requirements and implementation | [Requirements and scenarios](docs/requirements.md) · [Implementation status](docs/roadmap.md) · [Test methods and results](docs/testing.md) |
| Inspect test cases | [Two-sandbox case generator](e2e/lab/policy-matrix/plan.py) · [Hardware test procedure](e2e/lab/policy-matrix/README.md) |
| Check host policies | [Generate policies and domain mappings for two sandboxes](e2e/lab/policy-matrix/plan.py) · [Per-slot nftables ingress rules](e2e/lab/policy-matrix/policy/ingress.nft) |
| Maintain the lab | [Two sandboxes](e2e/lab/README.md) · [SSH over vsock](e2e/lab/interactive/README.md) · [Two-host acceptance tests](e2e/lab/cluster/README.md) |

## License

Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.

AgentNetFence is licensed under the [Apache License 2.0](LICENSE) (`Apache-2.0`). Third-party components retain their own licenses. See the notices for [datagrams](e2e/lab/datagrams/THIRD_PARTY_NOTICES.md) and [protocols](e2e/lab/policy-matrix/protocols/THIRD_PARTY_NOTICES.md).
