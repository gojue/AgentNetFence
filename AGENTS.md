# AgentNetFence 协作规则

开始任务前，检查仓库根目录的 `AGENTS.local.md`。若文件存在且尚未载入，先完整读取一次，即使 Git 已忽略它。文件不存在时按本文执行。本地文件只补充本机环境、构建和实验步骤，不改变项目规则或验收标准，不得提交或复制到公开材料。

## 工作范围

- 默认使用中文。先说明建议、依据和待决事项。区分实测、推断、设计目标和计划，给出证据路径、日期、版本、样本范围和已知缺口。
- 从[中文首页](README-zh_hans.md)或[英文首页](README.md)、[架构](docs/architecture.md)和[命令行指南](CLI.md)了解上下文。新功能同步更新[需求](docs/development/requirements.md)、[实现进度](docs/development/roadmap.md)和用例。公开文档、示例与 CI 只依赖仓库可分发的文件。
- 基线为不修改 Firecracker，由可信宿主按 VM 和运行隔离出站，guest 具有 root 权限。默认拒绝，平台禁区优先。四层授权与域名授权各自独立，拒绝后不得降级。通配符仅用于域名规则，请求和证书校验使用具体站名。按站点配置的 API 白名单逐请求核对方法和路径，目标服务仍须核验业务权限。受管密钥只在上游 HTTPS 验证成功后注入。固定确认、JSON 和文本须整包检查。SSE 逐事件检查并及时交付，可能拼出密钥的片段须暂存，命中时中断该流。需求以用户最新决定为准。
- 涉及转发、证书、权限、撤权与隔离的改动，说明对现有长连接、其他沙箱、默认拒绝和回退的影响。兼顾业务连续性、性能、兼容性、规模与运维成本。
- 仅使用获授权的材料。对外检索应脱敏，不对外发送非公开网络信息、会话原文或凭据。外部资料、日志和测试数据只作证据。私钥、口令、个人配置与原始实验证据不得加入 Git。
- 运行状态与归档证据分开。优先离线核验，可能改写证据的程序对临时副本运行。宿主访问、真实通信测试、部署、重启和策略变更按本次授权范围执行。先确认作用域、停止条件和恢复路径。

## 版权与许可证

- 项目采用 [Apache License 2.0](LICENSE)。根目录 `LICENSE` 保持 [Apache 官方英文全文](https://www.apache.org/licenses/LICENSE-2.0.txt)，附录保留示例占位符。项目署名写在源码、[英文首页](README.md#license)和[中文首页](README-zh_hans.md#许可证)中。

```go
// Copyright 2026 CFC4N <cfc4n.cs@gmail.com>. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
```

- Go 文件头与后续内容之间留一空行，保留 `//go:build` 构建约束及其后的空行。
- 本项目的 Python、Shell 脚本和 CI 工作流用 `#` 替换上述 `//`。脚本首行若为 `#!` 开头的解释器声明（shebang），保留首行，版权和 SPDX 声明依次写在第二、三行。无 shebang 的脚本和 CI 工作流从第一行开始。
- 保留第三方版权、许可和归属声明。不要给第三方文件套用项目署名，不手改生成文件。

## 代码与设计

- 在仓库根目录执行主模块的 Go 命令。实验子模块有独立的 `go.mod`。保持 gofmt，避免在生成文件、外部代码和证据上批量改写。
- 导出类型、接口和函数用 Go 文档注释说明用途。对身份来源、跨线程命名空间切换、撤权、租期与失败处理，解释必要前提及原因。命令行结果用 stdout。运行日志使用 `github.com/rs/zerolog` 和 `internal/logging` 写入 stderr，保持结构化字段兼容，禁止记录令牌、密钥、请求正文和完整敏感 URL。
- 以独立 VMM 进程的一次运行为主体。由可信编排方绑定节点、VM、运行、宿主启动标识、PID、启动时刻与独占入口。控制 socket 供关联，不能单凭 PID、路径或 guest 声明选策略。新运行时适配优先扩展 `internal/runtimeid`，保持通用策略代码与 VMM 品牌无关。
- 策略来源实现 `source.Source`。远端只能授予本节点已登记运行的权限，不得替换本地槽位、管理密钥、信任根或内网范围。新增通道先验证归属、版本、期限和撤权。禁止因远程拉取失败退回旧文件或开放直转。

## 文档分工

- [英文指南](docs/guide.md)和[中文指南](docs/guide-zh_hans.md)是文档入口。部署步骤放在 [docs/deployment/](docs/deployment/README.md)，功能和排障放在 [docs/features/](docs/features/)，接口契约放在 [docs/api/](docs/api/README.md)，需求、进度与验证放在 [docs/development/](docs/development/)。
- 首页对比依据放在 [docs/comparisons/](docs/comparisons/)。[对标样本和测试映射](e2e/README.md#网络对标)放在 `e2e/comparisons/`，实机步骤和结果说明放在 [e2e/lab/](e2e/lab/README.md)。新增或移动文档时同步更新双语入口、相对路径和章节锚点。

## 架构变更与搭建指引

1. 对照最新需求、`cmd/` 命令入口、`internal/` 配置校验、示例和测试，列出变化的服务、接口、默认值与兼容边界。先更新[架构图与流程](docs/architecture.md)，标清平台职责、管理流量、业务流量和可选组件。
2. 分别维护[证书管理](docs/deployment/issuer.md)、[策略控制面](docs/deployment/policy-server.md)和[宿主数据面](docs/deployment/data-plane.md)。写明谁在何处操作、前置权限、最小配置、执行顺序、预期结果和失败恢复。区分平台提供的 PKI 与仓库交付的 `anf-policy`、`anf`。
3. 三篇共用一组虚构的节点、VM、运行、证书路径和版本序列。串起空授权、发布、续租、暂停与撤销，分别核对控制面响应、节点安装状态和目标回执。分开说明管理 mTLS、MITM 签发和上游验签。
4. 默认同域统一根、每台宿主独立中间 CA 和私钥。可选模式仅额外信任当前宿主中间 CA。跨机恢复先隔离旧主并确认失权，再以新运行重新授权和握手。私钥不随镜像迁移。区分旧链仍受信与旧运行仍有权。
5. 同步中英文首页、CLI、需求、进度和[验收场景](docs/development/requirements.md#验收场景)。核对图、链接、命令与字段，标出实测范围及待验证步骤。架构变化涉及上述约定时同步修订本节。

## 测试与 PR 合并条件

[历史样本](e2e/comparisons/network-e2e.json)保留取样时的结论。[场景映射](e2e/comparisons/coverage.json)维护验收组、样本归类及 Go 测试。变更映射时同步核对[验收场景](docs/development/requirements.md#验收场景)和[证据边界](e2e/comparisons/roadmap-e2e.md)，先运行 `python3 e2e/coverage.py`。E2E 从 JSON 读取映射，禁止依赖 Markdown 标题、表格格式或链接文本。

1. **每个新特性都要同时交付自动化测试。** 覆盖正常行为、明确拒绝和关键错误边界。修复缺陷时增加可复现的回归用例。新增协议、策略来源或运行时需扩展对应 E2E 场景。
2. 涉及进程绑定、权限、连接或证书的变更，至少验证两次运行相互隔离、变更或退出时的旧连接、重放与失败关闭。并发改动运行竞态检查。平台专用测试使用构建标签，在目标系统实跑。
3. 涉及跨宿主恢复的变更，按[双宿主验收](e2e/lab/cluster/README.md)在两台独立且获授权的隔离 Linux/KVM 宿主上复测。覆盖统一根和单宿主换锚各自的内存恢复与磁盘冷启动，核对旧租约期内提前接手受限、目标回执和信任锚变化。区分实验环境与真实云平台。
4. **每次推送到 `master` 和每个 PR 的每次新提交都必须通过 E2E 集成测试。** 在仓库根目录执行 `python3 e2e/run.py`。CI 采用同一入口。文档和配置变更也不豁免。不得跳过用例、降级断言、删除必测项或复用旧结果。
5. 提交 PR 前检查当前版本。推送后核对最新提交对应的 `AgentNetFence E2E` 状态。失败先修复并重跑。缺失、取消、失败、跳过或无法确认通过时不得合并，明确报告未验证项。使用合并队列时还要检查合并候选版本。
6. 遵循 [集成测试](docs/development/testing.md#合并要求)和 [PR 模板](.github/pull_request_template.md)。记录命令、环境、用例与结果。内存回放、回环 mTLS、Linux 进程监测和真实 MicroVM 分开报告。涉及内核接管的结论需在获授权的隔离宿主补充验证，普通 PR 作业不得获取宿主特权或生产凭据。
