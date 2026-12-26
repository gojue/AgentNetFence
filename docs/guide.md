# AgentNetFence technical guide

**Network Firewall and Credential Protection for Agent Sandboxes**

[Home](../README.md) · [汉字](guide-zh_hans.md) · [Architecture and deployment](#architecture-and-deployment) · [Scope and limits](#scope-and-limits) · [Verification](#verification) · [Build from source](#build-from-source) · [Documentation and development](#documentation-and-development)

## Architecture and deployment

### From sandbox to destination

The platform gives each microVM run a dedicated network namespace and TAP interface. The host identifies a run by the VMM process and its dedicated TAP interface. Reusing an IP, MAC address or image does not transfer permissions. [Example policy](../examples/slots.json) · [Two sandboxes with the same IP](../images/agentnetfence-product-en.svg)

```mermaid
flowchart TD
    TAP["Dedicated TAP for this run"] --> Filter["nftables ingress checks"]
    Filter -->|Gateway DNS| DNS["DNS resolver"]
    Filter -->|TCP via TPROXY| Host["Check original destination"]
    Host -->|Platform deny rule| Stop["Deny"]
    Host -->|Allowed IP and port| Relay["TCP relay"]
    Host -->|No TCP grant on port 80 or 443| Site["Check hostname and API rules"]
    Site -->|Allowed| Proxy["HTTP or HTTPS proxy"]
    Site -->|Denied| Stop
    classDef blocked fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    class Stop blocked
```

1. **Isolate ingress.** The platform disables ordinary forwarding and closes alternate paths through additional interfaces, bridges or NAT. TPROXY and policy routing preserve the original destination when delivering TCP to the listener for this run.
2. **Check the destination.** Platform deny rules take priority. A matching IPv4 and TCP port grant allows arbitrary application traffic, including other sites sharing that address and port.
3. **Check individual requests.** HTTP on port 80 and HTTPS on port 443 without a matching TCP grant can proceed to domain checks. The host resolves the name independently, verifies every candidate address and checks the hostname and any API rules per request. Failed checks stop the request.

[Architecture and failures](architecture.md) · [Runtime identity](deployment/runtime.md) · [Linux prerequisites](../CLI.md#linux-接入边界) · [Network diagram](../images/agentnetfence-architecture-en.svg)

### Choose a deployment model

| Model | Platform responsibilities | Entry point |
|---|---|---|
| Local snapshots | A trusted orchestrator binds the run, installs rules and checks them. For automatic interception, provide a fresh dedicated slot and a [run inventory](../examples/inventory.json). | `anf serve --config FILE`. Add `--takeover --inventory INVENTORY` for automatic interception. No remote controller required. |
| Remote policy | A scheduler selects the host. A worker registers the VMM dynamically. Each host uses its own certificate to fetch short leases and report installation status. | [Control plane](deployment/policy-server.md) → [Host data plane](deployment/data-plane.md) → [Scheduler integration](deployment/README.md) |

A TCP relay needs no interception CA. For HTTPS inspection, [configure client trust](deployment/issuer.md) first. By default, images trust a dedicated root and each host keeps its own intermediate CA and private key. If clients trust only the current host, update their trust stores on migration. The platform handles [existing images](deployment/issuer.md#存量镜像如何升级). Management mTLS has separate identities.

### E2B integration design

This diagram shows the scheduler and worker interfaces an E2B deployment would need. **The lab used a Go scheduler simulator and real Firecracker instances. Integration with E2B itself remains unverified.** Dashed arrows show management traffic. Application traffic stays off the scheduler and controller.

```mermaid
flowchart TB
    Scheduler["Scheduler"] -. Assign run .-> Worker["Worker"]
    Scheduler -. Submit operation .-> Controller["anf-policy"]
    Worker -. Register run .-> Host["anf on the Linux host"]
    Host -. Fetch policy and report status .-> Controller
    Guest["Sandbox"] -->|Dedicated TAP| Host
    Host -->|Allowed traffic| Target["Destination"]
```

Keep the sandbox isolated during registration. Release it only after the controller reports `active` and the run, placement epoch, policy version and lease all match. On restore, confirm the old run has lost access. The new host can warm up in isolation and must obtain fresh authorization for the new run. The platform manages snapshot storage, placement and image trust distribution.

[Architecture diagram](../images/agentnetfence-v2-architecture.png) · [SVG](../images/agentnetfence-v2-architecture.svg) · [Responsibilities](architecture.md#e2b-调度与网络管控) · [Trust and traffic paths](architecture.md#三项核心服务) · [Cross-host restore](architecture.md#从云端恢复到另一台宿主) · [Lifecycle API](api/README.md) · [OpenAPI](api/openapi.yaml)

### Credential injection

The proxy applies the same policy to HTTPS requests from the agent, scripts and command-line tools in one sandbox run. Any process in that run can use the approved operations without seeing the keys. Use separate sandboxes for tools that need different permissions. Plain HTTP, raw TCP, UDP and gRPC do not support credential injection.

In the [multi-site example](../examples/credentials.json), each exact hostname has its own credential file, scope, API allowlist and response mode.

| Destination | Allowed request | Injected header | Response mode |
|---|---|---|---|
| `code.example.test` | `GET /v1/repos/demo/issues/42` | `Authorization: Bearer …` | `api-v1` |
| `tickets.example.test` | `POST /v1/tickets` | `X-API-Key` | `api-v1` |
| `llm.example.test` | `POST /v1/chat/completions` | `Api-Key` | `sse-v1` |

Try `POST /v1/tickets` with [both hosts](features/credentials.md#同一沙箱访问多个服务). The ticket service returns `await_service_check` in the offline preview. Live forwarding still requires authorization, verified TLS and a valid credential. The repository site returns `deny`. It cannot receive the ticket service's key. [Offline CLI examples](../CLI.md#api-调用演算)

### Publish and verify policy

| Command | Purpose |
|---|---|
| `anf serve --config FILE` | Serve a local snapshot. The orchestrator assigns runs to hosts. Send `SIGHUP` to load a newer version. |
| `anf update --config FILE --delta CHANGE` | Verify the base version, node, and run, then write a new snapshot atomically. Reload and verify it after publication. |
| `anf status --state FILE` | Read the last persisted version, phase, runs, and isolation state. This snapshot alone cannot establish service health. |
| `anf-policy init --config FILE` | Initialize the [controller ledger](deployment/policy-server.md). The command refuses to overwrite existing state. |
| `anf-policy check --config FILE` | Check the configuration, approval catalog, and ledger without modifying them. |
| `anf-policy serve --config FILE` | Accept scheduler operations over management mTLS and issue short leases according to node assignments. |
| `anf fetch --remote FILE` | Fetch the full snapshot for this node and print a validation summary without intercepting traffic. |
| `anf serve --remote FILE --state STATE --takeover` | Accept registration, isolation, and unbinding requests from the local Worker. Install remote grants for each run and report status. |

Local state defaults to the configuration path with `.state` appended. Remote mode requires a separate persistent state path and `--takeover`. The worker registers each run through a private Unix socket. Verify exclusive VMM ownership of the TAP before deployment. Keep local and remote state separate and retain the highest accepted version. [Installation receipts](deployment/data-plane.md#如何判断是否生效) · [Restart and recovery](deployment/data-plane.md#版本续租与故障)

## Scope and limits

| Selection question | Current behavior |
|---|---|
| Can I install this with application access to a hosted sandbox? | You need control of the trusted Linux host, a dedicated network ingress and cooperation from the orchestrator. Live VMM tests cover Firecracker. Other VMMs and containers need separate integration and testing. |
| Which traffic is covered? | Transparent interception covers IPv4 TCP. The gateway has a UDP exception for DNS. General UDP, QUIC and IPv6 application traffic are outside this scope. `*.example.com` covers subdomains at any depth. Allow the apex separately. |
| Can I restrict business operations? | [API rules](features/policy.md#按方法和路径限制-api) match methods and paths or path prefixes. They ignore query parameters and bodies. The same ruleset cannot allow raw TCP on 80 or 443. The upstream service must check account and resource permissions, model choice and quotas. |
| Who manages keys? | A trusted provider issues, stores and rotates credentials in private host files. After verifying upstream HTTPS, the proxy reads the file per request, checks the run, audience, scope and expiry, then injects a bearer token, `X-API-Key` or `Api-Key`. The proxy checks each response against the key used for that request. |
| Can one agent use an injected key and connect directly to a database? | **No.** [Managed runs](features/credentials.md#宿主配置) require exact HTTPS host bindings, `online_only` and an expiry. They exclude raw TCP, wildcard sites and delegated egress. A separate unmanaged run can have a database port grant. |
| Can one site switch between JSON and SSE? | Each managed site has one response type per run. `api-v1` checks up to 1 MiB of JSON or text in full. `sse-v1` accepts only uncompressed HTTP 200 event streams, with a 256 KiB event limit and a 15-minute connection limit. `ack-v1` accepts fixed acknowledgments. |
| What can key filtering detect? | The injected key, JSON escapes and [supported contiguous stream fragments](features/credentials.md#sse-流式响应). Arbitrary encodings, cross-channel reconstruction and newly issued tokens may evade detection. Delivered events cannot be recalled. A write may have succeeded before a stream stopped, so avoid automatic retries. |
| Does revocation always affect just one connection? | Rule changes within a run trigger per-connection checks. Identity, ingress or service changes can close every connection in that run. Shared CA or resolver changes may affect several runs. Remote enforcement also depends on synchronization and leases. [Failure scope](architecture.md#更新与故障范围) |

## Verification

Use these results to plan your own acceptance tests. Each row describes a different environment.

| Question | Evidence |
|---|---|
| Do unrelated connections survive revocation? | [Real Linux TCP with simulated VMMs](development/testing.md#linux-接管与撤权验证记录). Revoking A's access to TCP 6379 closed 8 connections. The other 6 in A and all 12 in B retained their original connection IDs. |
| Does streaming work with injected keys? | [HTTP/1.1 and HTTP/2 loopback tests](development/testing.md#验收范围) used synthetic credentials to verify early delivery, rotation, echoes split across reads and events, and concurrent stream isolation. [API tests](../internal/proxy/api_tls_test.go) · [SSE tests](../internal/proxy/sse_tls_test.go) |
| Has traffic crossed a real sandbox boundary? | [Two-sandbox tests](development/testing.md#utm-ubuntu-双沙箱回归) checked Firecracker destination receipts, pause, resume, policy updates and slot reuse. A separate [TAP test](development/testing.md#隔离宿主接管测试) exercised kernel interception. |
| Can a paused sandbox change hosts? | [Two-host tests on December 25, 2026](development/testing.md#v2-双宿主生命周期验收) used two UTM Ubuntu ARM64 hosts and Firecracker. Both CA trust models passed memory restore and disk cold boot. A fifth test destroyed a paused sandbox. All 5 passed, including 4 actual host changes. |

**Still to validate.** Real E2B integration, [cloud image migration](development/requirements.md#证书与跨宿主恢复验收) and production capacity remain open. The [load tests](../e2e/lab/pressure.md) exercise isolation when a run exhausts its budget. Measure throughput, concurrency, HTTPS overhead, time to first SSE event and revocation latency under your own workload.

## Build from source

On Linux, you can [download a prebuilt binary](../README.md#quick-start). To modify the code or preview policies offline on macOS, install Git and Go 1.26 or later.

```sh
git clone https://github.com/gojue/AgentNetFence.git
cd AgentNetFence
go build -mod=readonly -o ./anf ./cmd/anf
./anf preview --config examples/credentials.json
```

Run the [API access checks](../README.md#quick-start) from the repository root. To build Linux binaries on macOS, see the [cross-compilation commands](../CLI.md#复核与构建). Intercepting sandbox traffic requires a Linux host.

## Documentation and development

Most linked reference material is in Simplified Chinese.

| Task | References |
|---|---|
| Try a policy | [CLI](../CLI.md) · [Decision rules](features/policy.md) · [Preview](features/policy.md#模板与权限预览) · [Conflicts](features/policy.md#冲突示例) · [Templates](../examples/templates.json) · [Observations](../examples/hints.json) |
| Use managed HTTPS services | [API example](../examples/api.json) · [SSE example](../examples/sse.json) · [Credential injection](features/credentials.md#凭据注入) · [Response checks](features/credentials.md#检查-api-响应) · [HTTP/2 and gRPC](features/protocols.md) |
| Manage policies | [Remote policy](deployment/data-plane.md#策略服务契约) · [Run lifecycle](features/lifecycle.md) · [Shared catalog](features/policy.md#共享模板目录) · [Diffs, dry runs and staged rollout](features/rollout.md) |
| Configure and troubleshoot | [DNS](features/policy.md#dns-分区与故障切换) · [Egress](features/exits.md) · [Ingress](features/inbound.md) · [Resource limits](../CLI.md#资源保护) · [Audit events](features/audit.md) · [Ingress counters](features/audit.md#自动接管的入口复核与丢包计数) |
| Compare implementations | [E2B](comparisons/e2b.md) · [OpenSandbox](comparisons/opensandbox.md) · [Sampling method](../e2e/comparisons/network-e2e.md#取样方法) · [Sample data](../e2e/comparisons/network-e2e.json) · [Test mapping](../e2e/comparisons/coverage.json) · [Follow-up review](../e2e/comparisons/roadmap-e2e.md) |
| Reproduce lab tests | [Test index](../e2e/README.md) · [Two sandboxes](../e2e/lab/README.md) · [SSH over vsock](../e2e/lab/interactive/README.md) · [Case generator](../e2e/lab/policy-matrix/plan.py) · [Procedure](../e2e/lab/policy-matrix/README.md) · [Ingress rules](../e2e/lab/policy-matrix/policy/ingress.nft) |
| Test cross-host restore | [Setup and acceptance](../e2e/lab/cluster/README.md) · [Topology](../e2e/lab/cluster/README.md#双宿主部署拓扑) · [Pass criteria](../e2e/lab/cluster/README.md#v2-验收判据) |
| Contribute | [Requirements](development/requirements.md) · [Roadmap](development/roadmap.md) · [Contributor instructions](../AGENTS.md) · [PR template](../.github/pull_request_template.md) · [CI workflow](../.github/workflows/e2e.yml) · [Release packages](development/testing.md#版本发布) |

Add automated tests for every feature. AgentNetFence E2E runs on every push to `master` and on pull requests. The latest pull request revision must pass before merging. [Prepare dependencies](development/testing.md#本地执行) for all three Go modules, then run the suite from the repository root.

```sh
python3 e2e/run.py
```

The regular suite covers CLI behavior, signal handling, loopback mTLS, simulated interception and 53 in-memory proxy scenarios. Linux also exercises process exit monitoring. Run live TAP, KVM and cross-host tests separately on authorized isolated hosts. [Test records](development/testing.md)
