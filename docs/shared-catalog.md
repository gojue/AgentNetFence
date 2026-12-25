# 本地公共模板目录

同一宿主上的多个运行可共用一份只读的[租户和模板上限](policy.md#模板与权限预览)。每次显式刷新读取一次目录，重新核对文件及其摘要。命中缓存时复用已编译的上限索引。每个运行仍独立提交申请，核验归属、租期、环境、禁区和槽位。模板无法直接授予业务权限。

## 从内联目录迁移

以下示例只在私有临时目录写入本地文件。通过 [templates.json](../examples/templates.json) 演示如何拆分目录，不需要网络、证书或真实进程。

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
anf check --config "$work/snapshot.json"
anf preview --config "$work/snapshot.json" --hints examples/hints.json
```

预期与内联示例一致。A 只获准明确申请且未命中禁区的部分，B 仍无许可。启用后按以下要求维护文件。

- 快照必须有 `node` 和 `template_source`，不得再含 `tenants`。目录文件包含 `node`、`scope`、`version` 和非空值的 `tenants` 数组。空数组代表没有可用租户。目录和快照分别最多 8 MiB。远端响应不能指定路径或模板来源。
- `path` 为规范绝对路径，父目录不能允许组或其他用户写入。文件限当前服务用户所有的普通文件，权限 0600，拒绝符号链接和多重硬链接。摘要为文件全部原始字节的 SHA-256 小写十六进制，末尾换行也计入。
- `node`、`scope`、`version` 必须和目录一致。作用域由可信发布者分配，目录中不同租户的同名模板独立核验。相同节点、路径、版本、作用域、摘要和内部网段才会复用上限。新禁区和宿主接口地址在本次安装重新应用。
- 更新时先写入新的不可变目录文件，再发布更高 `generation` 的完整快照。修改路径、作用域或内容须同时提高目录的正整数 `version`。只修改运行申请可沿用同一目录版本。更改目录时应整体发布，并把已经越界的申请一并收紧。SIGHUP 触发读取，单独替换目录文件不会自动刷新。
- 节点持久保存模板版本和来源摘要。重启后仍拒绝降版、同版替换或删除已固定的来源。校验错误、文件不可用或申请越界会使本次快照失败，服务不能据缓存扩权。恢复时同时核对快照和模板版本，参见[运行生命周期](lifecycle.md)。

## 回读与退出

`anf status --state FILE` 的 `templates` 返回当前模板版本、`reads` 读取次数、`compilations` 公共上限编译次数、`reuses` 编译缓存复用次数及 `subscribers` 活动订阅数。计数从本次进程启动开始，仅统计服务内的模板刷新。单独运行的离线命令各自读取。两个运行共用一次初装，随后保留订阅且按原来源成功刷新一次，预期读取 2 次、编译 1 次、复用 1 次。

订阅直接关联运行的工作进程与监听生命周期。删除、隔离、租期结束或进程退出后，该运行不再计入活动订阅。最后一个运行退出后，节点在采样或下一次刷新前释放已编译目录，保留版本记录。刷新和激活串行执行，没有可在撤权后重新安装旧权限的后台回调。实现和用例见[目录读取](../internal/node/shared_catalog.go)、[上限索引](../internal/policy/catalog.go)与[缓存、回放和退出测试](../internal/node/shared_catalog_test.go)。
