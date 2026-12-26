# 发布前差异、分批变更与候选试运行

`anf diff` 和 `anf trial` 只读两份本地完整快照。`anf batch` 另外生成一份待复核的完整快照。三者要求节点一致，候选版本严格递增。它们不通知正在服务的进程，也不申请网络权限。

## 可复现示例

在仓库根目录运行。示例从[槽位配置](../../examples/slots.json)派生候选版本，移除 A 的数据库许可并给 C 新增同一端点。观测是合成输入。

```sh
work="$(mktemp -d)"
python3 - "$work" <<'PY'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
cfg = json.loads(pathlib.Path('examples/slots.json').read_text())
cfg['generation'] = 3
grant = cfg['bindings'][0]['rules']['tcp'].pop(0)
cfg['bindings'][2]['rules']['tcp'] = [grant]
(work / 'candidate.json').write_text(json.dumps(cfg))
PY
cat > "$work/events.json" <<'JSON'
{
  "generation": 1,
  "events": [
    {"vm":"vm-a","run":"run-101","connection_id":7,"original":"10.60.1.10:6379","actual":"allow","open":true},
    {"vm":"vm-c","run":"run-103","connection_id":8,"original":"10.60.1.10:6379","actual":"deny"}
  ]
}
JSON
anf diff --config examples/slots.json --candidate "$work/candidate.json" \
  --hints examples/hints.json --observations "$work/events.json"
anf trial --config examples/slots.json --candidate "$work/candidate.json" \
  --observations "$work/events.json"
anf batch --config examples/slots.json --candidate "$work/candidate.json" \
  --vms vm-a --out "$work/wave-2.json"
anf check --config "$work/wave-2.json"
anf batch --config "$work/wave-2.json" --candidate "$work/candidate.json" \
  --vms vm-c --out "$work/wave-3.json"
```

预期 A 列为首批撤权，连接 7 标有 `would_deny` 和 `would_close: true`。C 的连接 8 保留实际拒绝记录，候选判定允许。第 2 版只有 A 改变，第 3 版才加入 C。若先选 C，工具拒绝推迟 A 的撤权。

## 看差异

- `as_of` 给出两次计算共用的时间。`shared_changes` 列出宿主共享设置的变化字段。每个受影响的 VM 和运行有各自的 `before`、`after`，换运行分开列出旧运行的删除和新运行的新增。
- `added`、`removed` 依照[预览](policy.md)的有效权限计算。TCP 先扣除禁区与受控 DNS 占用的端口，再按端口比较重叠网段的并集。`first` 到 `last` 两端都包含在内。域名在公网、内网分别比较覆盖范围。将 `api.example.com` 扩大为 `*.example.com` 只记录新增通配符，反向收窄只记录移除通配符。仍保留哪些子域可对照 `before` 和 `after`。观测只解释当前可用性，永远不会把 DNS 答案转换成 TCP 许可。
- `fields`、`coverage`、`source` 和 `conflicts` 供核对修改字段、授权上限、规则下标与风险。缺失或超出上限的授权使整份输入失败。`current_exceptions` 和 `candidate_exceptions` 逐条列出环境、主体、目标、端口、到期时刻及是否已过期。运行本身的到期时间可能更早。`credential_refs` 列出运行所引用的别名，`credential_scopes` 记录匹配到的服务受众与作用域，不包含令牌路径。出口只列名称与模式。`api` 和 `managed` 分别列出运行的 API 规则及宿主服务约束。方法和路径的变化可对照 `before` 与 `after`。收紧现有站点的 API 权限须进首批。
- `connections` 为 `none`、`retain`、`recheck` 或 `close_all`。等价续期可保留旧流，替换运行、缩短租期、变化的信任或传输配置会要求重新建立连接。规则变化时保持原来的授权方式，新增 TCP 权限不能延续已失去站名许可的域名连接。带 `--observations` 可按已知输入列出待关连接。
- 两份快照都按离线模式校验。结果无法确认宿主当前地址、进程存活、入口状态、同一路径下替换的证书或未提供的连接。正式激活仍需执行完整检查。报告包含授权目标和运行标识，应保留在可信管理域内。

## 只用已有观测

`trial` 必须传 `--observations`，`diff` 可选。文件与快照一样使用严格 JSON，最多 8 MiB。它记录同一节点、同一版本的 1 至 4096 条判定输入。有 `node` 的快照要求输入带同值 `node`。同一文件内 `vm`、`connection_id`、`request_id` 组合唯一。连接号必须大于零，单次请求可省略请求号，复用连接要逐请求区分。错误运行、重复事件、额外字段和无效观测会使整次比较失败。

- `original` 填原始 IPv4 地址及端口。`transport` 默认为 `tcp`，`udp` 只按槽位受控 DNS 入口处理。仅当已有对应证据时提供 `host` 和 `answers`。完整地址组最多 64 项，所有候选都要通过原有禁区和网络范围检查。省略地址组表示信息不足，空数组表示已查询但没有结果。整次试运行有 2²⁴ 的地址比较估算预算。
- 对受限站点可成对提供 `method` 和 `path`，不含查询或片段。缺少这组信息时报告 `missing_api_request`，超出任一静态白名单时报告 `api_denied`。输出不回显请求路径。
- `actual` 取 `allow`、`deny`、`dependency_failed` 或 `unknown`，表明真实处理结果。只有已经允许的活动连接可标记 `open: true`。不要从缺少业务回执推断为真实拒绝，也不要从脱敏日志补造域名或解析结果。无需采集正文、认证头、令牌或 URL。
- `evaluated` 统计输入数，`differences` 仅列判定或现有连接处置发生变化的项目。结果区分 `would_deny`、`actual_denial`、`dependency_failed`、`insufficient`、`would_close`、`basis_changed`。现场结果和离线重算不一致时不能推断实际成功。报告用连接和请求标识关联，不回显站名或候选地址。
- 托管请求和代发的明文路径会被拒绝。HTTPS 仍依赖外部检查或受托末跳核验时，标为信息不足。两份策略共享同一份输入，不发起 DNS 查询、拨号或业务请求，不读取密钥、不代用凭据、不执行扩展。观测文件没有写入现行权限的通道。输入损坏、超限和试运行失败均不影响已安装策略。

## 分批发布边界

`--vms` 用逗号分隔本批变更的 VM。未知、重复或没有变化的 VM 会被拒绝。需要立即撤权的运行必须在首批，保留未选运行的旧绑定。宿主共享设置、模板目录或平台禁区变更须整体发布。分批只适用于共享配置不变的版本。任一中间快照出现租期失效、槽位冲突、旧身份复用或版本空间不足，停止生成文件。

有后续批次时版本加一，最后一批使用候选版本。`--out` 的父目录应由可信方独占管理，文件以 0600 创建，已存在时拒绝覆盖。输出摘要中的 `selected` 和 `pending` 分别列本批和后续 VM。每批先复核完整快照，再由已授权的发布方按[命令行指南](../../CLI.md)发布并检查激活回执。失败时停止后续批次，修复后以包含已生效撤权的更高版本恢复。

[节点用例](../../internal/node/rollout_test.go)覆盖网段重叠、换运行、期限、禁区、重复输入和分批冲突。[命令行用例](../../cmd/anf/rollout_test.go)覆盖示例的调用、错误处理和写入保护。
