# HTTPS 凭据注入与响应检查

[域名授权](policy.md) · [HTTP/2](protocols.md) · [关联审计](audit.md)

## 使用范围

受管模式适用于无需向沙箱交付会话的 HTTPS API。支持 Bearer、`X-API-Key` 和 `Api-Key`，可以返回固定确认、限定大小的 JSON 或文本，也可单独启用 [SSE 流式响应](#sse-流式响应)。每项服务由宿主绑定一个 VM、一次运行、一个精确站名、一项凭据范围和一份响应契约。同一运行不能用通配符替代精确站名，也不能省略引用后用通配符覆盖受管站点。目标服务必须独立核验凭据、授权范围及业务操作。只有已验证的请求才能信任随凭据发送的身份头。身份头本身没有签名，不能单独用作认证。

未配置宿主服务目录时，携带 `credential_refs` 的运行保持 `credential_blocked`。已有目录但引用、运行、站名或响应契约不一致时，整个快照被拒绝。宿主可以提前登记尚未领取的服务。普通站点的请求不会因此获得凭据或启用响应过滤。首次安装过目录后，省略整个 `services` 字段的候选会被拒绝，重启后仍会核验。清空目录时由宿主显式发布 `services: []`，同时移除相应的站名权限和引用。

## 同一沙箱访问多个服务

凭据注入在宿主的 HTTPS 出口执行。Agent 本身、它启动的脚本和命令行工具共享本次沙箱运行的权限。只要请求经受管出口并符合该站点的规则，宿主就可以为它注入凭据，无需依赖特定 SDK。**同一运行内的进程共享调用权限**，即使拿不到密钥，也能调用获准的接口。需要不同权限的工具应分开运行在独立沙箱中。

[多站点示例](../../examples/credentials.json)把三个服务绑定到 `vm-a` 的 `run-101`。每个站点独立配置 `ref`、`token_file`、`scope`、请求白名单和响应模式。

| 目标站点 | 授权请求 | 宿主注入的请求头 | 响应模式 |
|---|---|---|---|
| `code.example.test` | `GET /v1/repos/demo/issues/42` | `Authorization: Bearer …` | `api-v1` |
| `tickets.example.test` | `POST /v1/tickets` | `X-API-Key` | `api-v1` |
| `llm.example.test` | `POST /v1/chat/completions` | `Api-Key` | `sse-v1` |

在仓库根目录编译 `anf` 后，比较同一路径在两个站点上的判定。示例使用合成地址，不读取凭据或访问网络。

```sh
./anf preview --config examples/credentials.json
for site in tickets.example.test code.example.test
do
  ./anf decide --config examples/credentials.json --vm vm-a \
    --dst 8.8.8.8:443 --domain "$site" --answers 8.8.8.8 \
    --method POST --path /v1/tickets
done
```

工单站点返回 `await_service_check`，实际转发前还需通过在线检查。代码站点返回 `deny`，不会使用工单站点的密钥。只有已绑定的 HTTPS 443 请求可使用上述注入方式，明文 HTTP、裸 TCP、UDP 和 gRPC 均不注入。实际部署还需[配置客户端信任](../deployment/issuer.md#选择客户端信任模式)和[宿主凭据文件](#宿主配置)。

## 凭据注入

[示例配置](../../examples/api.json)中的沙箱 B 只可提交订单。宿主在 `services` 中登记服务，沙箱仅使用普通 HTTPS 客户端。

```json
{
  "vm": "vm-b", "run": "run-102", "ref": "orders",
  "host": "orders.example.test", "scope": "order-create",
  "token_file": "/run/anf/credentials/orders.json",
  "check": "allow", "injection": "x-api-key", "response": "api-v1",
  "api": [{"method": "POST", "path": "/v1/orders"}]
}
```

- `injection` 省略或填 `bearer` 时写入 `Authorization: Bearer …`，`x-api-key` 和 `api-key` 分别写入 `X-API-Key` 和 `Api-Key`。三者均读取私有文件中的 `bearer` 值，配置文件不含真实密钥。
- `api-v1` 和 `sse-v1` 必须配置非空 `api`，语法与[站点白名单](policy.md#按方法和路径限制-api)的 `allow` 相同。运行的 `rules.api` 与宿主服务规则同时存在时取交集。未通过的请求在读取密钥或访问目标前被拒绝。`ack-v1` 保留旧行为，也可以增加 `api`。
- 同一站点的每个请求重新读取凭据文件。轮换时，已发出的请求仍按当时实际使用的值检查响应，新请求使用新值。请求不因响应被拦截而自动重试。

## 检查 API 响应

`api-v1` 在交付任何上游响应头或正文前完成[整段检查](../../internal/proxy/api_response.go)。以下约束在 HTTP/1.1 和 HTTP/2 上相同。

| 上游结果 | 代理处理 |
|---|---|
| 200 至 203 的 UTF-8 JSON 或纯文本 | 接受 `application/json`、`application/*+json` 和 `text/plain`，最多 1 MiB。普通分块传输也须完整读完。清除原响应头并重建类型、长度及禁止缓存等安全头 |
| 204、205 或 HEAD | 只交付空正文 |
| 响应头、正文或 JSON 解码后的键与值包含本次密钥 | 拦截整个响应，返回 `502`。即使回显跨越多个读块，也不交付前缀 |
| 常见凭据字段、Cookie、重定向、错误、压缩、尾字段、分片响应、未知类型或超限 | 拒绝交付上游结果 |

代理请求未压缩内容。每个 `api-v1` 请求在普通请求预算上额外预留 4 MiB 用于正文和解析，额度不足时在拨号前返回 `503`。`api-v1` 拒绝 SSE 和 gRPC。检查覆盖本次密钥原值和 JSON 字符转义，不能识别任意编码、跨字段拆分或所有新签发的凭据。只接入可信服务，涉及未知会话材料的接口应使用固定确认或另行评审。

## SSE 流式响应

[大模型示例](../../examples/sse.json)只允许向 `llm.example.test` 发起 `POST /v1/chat/completions`。宿主把对应服务的 `response` 设为 `sse-v1`，准备[私有凭据文件](#宿主配置)和[代理证书](../deployment/issuer.md)。沙箱客户端信任代理 CA，照常发送带 `"stream": true` 的请求，无需持有上游密钥。[离线演算](../../CLI.md#api-调用演算)可以检查权限和响应契约。

一个受管站点对应一种响应契约。`sse-v1` 只接受 HTTP 200、未压缩的 `text/event-stream`，字符集省略或为 UTF-8。若上游返回普通 JSON、错误、重定向、Cookie、敏感头或已声明的尾字段，代理在交付前返回 `502`。代理重建响应头，禁止缓存并提示下游关闭缓冲。原有 `api-v1` 和 `ack-v1` 不会自动切换。变更服务契约会关闭该绑定的旧连接，升级时先更新节点，再发布配置。

[流式检查](../../internal/proxy/sse.go)对 HTTP/1.1 和 HTTP/2 分别按请求维护状态。

1. 代理按 [SSE 事件格式](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation)读取至空行，识别 LF、CRLF 和 CR，输出统一使用 LF。通过检查的事件立即刷新，保留注释心跳、事件类型、多行 `data` 和 `[DONE]`，无需等上游关闭。
2. 每个事件都检查本次注入的密钥原值。跨事件连续检查字段值、`data` 内容和 JSON 解码后的字符串。常见的模型文本（如 `delta.content`、`delta.text` 和 `delta`）、工具参数（`arguments`、`partial_json`）和推理文本（`reasoning_content`、`thinking`）分别拼接检查。夹在文本增量之间的模型名、ID 和心跳不会打断文本匹配。
3. 如果增量末尾与密钥前缀相同，暂存该事件及其后的事件，直到后续内容排除匹配或上游正常结束，再按顺序放行。如果拼出完整密钥，丢弃暂存内容并中断响应。已经送达的安全事件无法撤回。此时客户端看到 HTTP/1.1 响应异常结束或 HTTP/2 单流重置，其他流继续。审计记录 `managed_response_denied`，不写入响应内容。调用方应检查完成标志与读取错误，避免自动重放写操作。
4. 单事件最多 256 KiB，待交付事件最多 512 KiB 且不超过 2048 个。超限、非法 UTF-8、NUL、未以空行结束的事件、以 `{` 或 `[` 开头的损坏 JSON（`[DONE]` 除外）、可疑凭据字段和迟到的尾字段都会中断交付。每个请求额外预留 4 MiB，额度不足时在拨号前返回 `503`。整条流不受 1 MiB 上限约束。解析和建连共用 8 秒，等待上游响应头限 60 秒，仍受连接最长 15 分钟、客户端取消及撤权约束。

只接入可信模型接口。跨事件检测针对连续片段，不能保证识别任意编码、跨不同通道重组、多个并行候选交错输出或新签发的其他凭据。详细用例见[逐字节与边界测试](../../internal/proxy/sse_test.go)和[双协议回环测试](../../internal/proxy/sse_tls_test.go)。

## 宿主配置

以下是仅需确认结果的 `ack-v1` 配置，可写入宿主配置或远程模式本地引导文件。远程授权只能返回引用，不能提供文件路径、令牌或清理规则。

```json
{
  "services": [
    {
      "vm": "vm-a",
      "run": "run-101",
      "ref": "acknowledger",
      "host": "ack.example.test",
      "scope": "submit-ack",
      "token_file": "/run/anf/credentials/ack-vm-a-101.json",
      "response": "ack-v1",
      "check": "allow"
    }
  ]
}
```

对应绑定仅允许 `ack.example.test`，使用 `"credential_refs": ["acknowledger"]`，必须设置 `online_only` 和有限的 `expires_at`。远程模式下由受信 Worker 在登记运行时设置 `online_only: true`。受管运行不得包含裸 TCP 授权或委托出口。新增站点需要独立引用和文件。撤掉受管站点权限时同步撤掉相应引用。替换绑定的服务、引用或响应处理决定会重新建立该运行的监听，原连接和子流随之关闭。

令牌由可信宿主供应端存放在独立私有目录。文件使用绝对路径、单一硬链接、普通文件、0400 或 0600 权限，所有者为服务进程有效用户或 root。拒绝末级符号链接，宿主须防止其他主体改写父目录。不得与管理认证、代理签发或其他运行复用私有材料。文件最多 8192 字节。可用同目录新建私有文件并原子改名的方式轮换。已发送的请求无法被追回。

| 文件字段 | 约束 |
|---|---|
| `vm`、`run` | 必须与可信运行一致 |
| `audience`、`scope` | 分别等于服务的规范站名和宿主批准的范围 |
| `not_before`、`expires_at` | RFC 3339 时间，有效期含起始时刻、排除结束时刻 |
| `bearer` | 由可信供应端签发的专用不透明令牌，使用 16 至 1000 个字母、数字或 `._~+/-` 字符，可另带至多两个末尾等号 |

[服务绑定](../../internal/node/services.go)和离线预览不读取凭据文件。文件中的主体、受众和范围来自可信供应端，代理不会解析第三方令牌内部声明。目标服务仍需独立检查令牌真伪及业务授权。受管站点仅开放 HTTPS 443。即使离线站名和地址均匹配，`anf decide` 也只返回 `await_service_check`，仍须在线检查服务和凭据。

## 一次受管请求

1. 域名权限和 SNI 核准后，每个请求或 HTTP/2 流先检查方法和路径，再执行一次服务检查。`allow` 允许进入解析和 TLS 核验，`deny` 拒绝，`reply_204` 特批网关直接返回经过同一响应契约处理的空 204。后两项均不访问上游。直接应答不能证明目标服务执行了操作。
2. 仅在直连对端地址和上游 TLS 证书通过核验后读取当前文件并复核权限。清除客户端自报的 `X-Anf-*`、代理认证和身份标记，禁止请求尾字段代入证明。受管模式还清除原有 Cookie、认证值和 API 密钥头，重建选定的凭据头、`X-Anf-Vm`、`X-Anf-Run`、`X-Anf-Time` 和 `X-Anf-Scope`。明文、gRPC 和无法核准的请求不交付凭据。
3. `sse-v1` 按[流式约定](#sse-流式响应)逐事件检查。`api-v1` 按上表处理。`ack-v1` 只允许空 204 或正文恰为两个字节 `ok` 的定长 200。只接受长度、类型和日期响应头，向客户端重新生成允许的响应。拒绝原始 Cookie、认证和自定义令牌头、重定向、错误、回显、压缩、流式传输、尾字段及其他正文。代理不存储会话，不转发上游临时响应。`ack-v1` 与 `api-v1` 获准转发后，解析、连接和完整响应校验共用 8 秒期限。超时或清理失败不得交付原响应。
4. 审计用 `api_denied` 标识方法或路径被拒绝，使用 `managed_allowed`、`managed_denied`、`managed_reply`、`credential_denied`、`managed_response_denied` 记录阶段性结果。通过 `request_id` 关联随后真实的上游转发和响应。服务可能已经完成操作但响应未通过清理，调用方不能依据 502 自动重放写操作。

[检查接口](../../internal/proxy/services.go)允许可信集成用 `Services.WithChecker` 替换内建执行方。回调只接收身份、站名、范围和方法的值拷贝，无权修改目标、头、正文或返回任意业务数据。结果只能拒绝或执行宿主批准的动作。外部回调限时 250 毫秒，进程同时最多执行 32 次。异常、超时、缺失或结果不明均拒绝。未响应取消的回调在退出前仍占用名额。受管服务不能叠加旧的可变请求扩展。

[API 回环用例](../../internal/proxy/api_tls_test.go)验证 HTTP/1.1 和 HTTP/2 的正常业务响应、轮换与分块回显拦截。[代理用例](../../internal/proxy/services_test.go)使用合成令牌和两套临时 TLS 信任链，覆盖同一连接内的轮换、失效、冒用、响应拦截以及单次检查约束。[节点用例](../../internal/node/services_test.go)覆盖引用作用域、未配置依赖、离线约束、策略更新和相邻运行隔离。接入真实服务前须单独核对受众、范围、会话归属、返回字段和失败后的业务重试约定。
