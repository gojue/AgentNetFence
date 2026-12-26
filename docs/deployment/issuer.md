# MITM 证书管理与沙箱信任

[项目首页](../../README-zh_hans.md) · [服务架构](../architecture.md#三项核心服务) · [策略控制面](policy-server.md) · [宿主数据面](data-plane.md) · [验收矩阵](../development/requirements.md#证书与跨宿主恢复验收)

**同一信任域默认共用一个 ANF 专用一级根 CA，每台宿主独立持有二级 CA 证书和对应私钥。** 云端保存的沙箱镜像只需预置根 CA 公共证书。沙箱从 A 移到 B 后，B 用自己的密钥签发新站点证书。只要信任域和有效根未变，受管应用可以直接验证新链，无需从 A 取回密钥。

这里的默认值属于**平台部署和镜像制作约定**。仓库提供宿主签发器及本地授权核验，根 CA、节点签发审批、证书分发和客户端信任库由平台管理。没有独立的 `anf-ca` 命令，也没有远程策略字段能改变 guest 的信任模式。

## 谁信任谁

```mermaid
flowchart TB
  R["平台专用根 CA · 私钥离线保管"]
  R -->|签发| A["宿主 A · 中间 CA A 和私钥 A"]
  R -->|签发| B["宿主 B · 中间 CA B 和私钥 B"]
  A -->|按获准站点签发| LA["站点证书 A"]
  B -->|按获准站点签发| LB["站点证书 B"]
  G["同一镜像的受管客户端 · 信任根 CA 公共证书"]
  G -. 迁移前验证 .-> LA
  G -. 迁移后重新握手 .-> LB
```

| 信任关系 | 谁持有私钥 | 谁校验 |
|---|---|---|
| 一级根 → 宿主中间 CA | 平台离线根或受控签发设备。每个环境按信任边界分域 | 平台先核准节点身份和 CSR，再校验签发链和证书用途。宿主读取本机授权 |
| 宿主中间 CA → 站点叶证书 | 中间私钥留在本机。`anf` 为每个站点生成临时叶密钥，从签发时刻起最多再用 15 分钟，截止时间不晚于中间证书到期 | guest 校验站名、有效期与证书链。握手发送叶证书和当前宿主的中间证书 |
| `anf` → 真实站点 | 真实站点自行管理 | 直连时宿主用原站名与上游信任库验证对端，代发时由[可信末跳](../features/exits.md)承担。不能将代理根当作业务源站根 |
| `anf` ↔ `anf-policy` | 控制面、节点分别持有专用管理叶证书和私钥 | [管理 mTLS](policy-server.md) 使用独立信任根。节点管理证书、运行身份材料和代理签发密钥不得复用 |

仅 HTTPS **域名检查路径**会动态签发。显式的 IP 加 TCP 443 授权直接中继，不展示 ANF 证书，同 IP 的其他站点也可能可达。验证 MITM 前先排除这种重叠。TLS 检查失败时禁止退回透传。guest 拥有 root 权限，可以自行改信任库，宿主始终独立执行默认拒绝、禁区和运行授权。

## 选择客户端信任模式

| 项目 | 统一根信任（默认） | 单宿主信任（可选） |
|---|---|---|
| 额外信任锚 | 当前信任域的专用根 CA 公共证书 | 仅当前宿主的中间 CA 公共证书，不再信任该域的代理根或其他宿主中间 CA |
| 跨宿主恢复 | 同域同根时保留镜像，核对信任版本，验证新宿主链 | 在隔离期移除 A 的额外信任，安装 B 的中间证书，刷新客户端，验证 A 失败、B 成功 |
| 轮换中间 CA | 同根下通常无需修改受管镜像 | 同机换证也要同步更新客户端信任 |
| 泄露影响 | 该域内信任同一根的客户端都可能接受泄露密钥签发的有效链 | 影响信任该中间 CA 的客户端。必须验证客户端支持非自签信任锚 |

两种模式都保留原有业务信任。应用内置 CA 包、JVM、容器、证书固定及客户端证书认证要单独验收。应用若只认自签根，导入中间证书可能不生效，须显式支持部分链验证。禁止通过关闭证书校验或私自改回统一根模式解决。

## 搭建最小证书体系

以下使用 Linux、Bash、OpenSSL 3 和 GNU date，在**隔离、一次性环境**模拟两个宿主和一个离线签发端。密钥生成和签发在同一演示终端内完成。需要部署到宿主或构建镜像的步骤会另行标明。示例使用独立目录说明材料流转，生产中节点在本机生成密钥，只有 CSR 交给平台。根私钥由平台单独保管。下列期限仅为演示，不能作为轮换策略直接投产。

### 一、建立专用根

```sh
set -euo pipefail
umask 077
pki=$(mktemp -d)
mkdir "$pki/ca" "$pki/node-a" "$pki/node-b"
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
  -aes-256-cbc -out "$pki/ca/root.key"
openssl req -new -x509 -sha256 -days 365 -key "$pki/ca/root.key" \
  -subj '/CN=ANF demo egress root' -out "$pki/ca/root.crt" \
  -addext 'basicConstraints=critical,CA:TRUE,pathlen:1' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign' \
  -addext 'subjectKeyIdentifier=hash'
openssl x509 -in "$pki/ca/root.crt" -noout -fingerprint -sha256 -dates
```

交互输入临时根密钥口令，不要把口令写进脚本。平台通过受认证的镜像制作通道分发 `root.crt`，并在独立可信渠道核对根指纹。生产环境不要把用于其他业务或管理面的根引入沙箱。

### 二、每台宿主生成独立密钥及请求

```sh
for node in node-a node-b; do
  dir="$pki/$node"
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -out "$dir/intermediate.key"
  openssl req -new -sha256 -key "$dir/intermediate.key" \
    -subj "/CN=ANF demo $node" -out "$dir/intermediate.csr"
done
```

### 三、平台核准后签发

平台先验证申请方的宿主身份、密钥归属和审批范围。CSR 自签名校验只证明申请方能使用对应私钥，不能证明它就是登记的宿主。由平台决定证书扩展，`pathlen:0` 限制中间 CA 继续创建下级 CA。生产签发还需独立登记序列号、节点、指纹、期限与吊销记录。

```sh
cat > "$pki/ca/host.ext" <<'EOF'
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer
EOF
for node in node-a node-b; do
  dir="$pki/$node"
  openssl req -in "$dir/intermediate.csr" -noout -verify -subject
  openssl x509 -req -sha256 -days 7 -in "$dir/intermediate.csr" \
    -CA "$pki/ca/root.crt" -CAkey "$pki/ca/root.key" \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$pki/ca/host.ext" \
    -out "$dir/intermediate.pem"
  openssl verify -trusted "$pki/ca/root.crt" "$dir/intermediate.pem"
  openssl x509 -in "$dir/intermediate.pem" -noout -subject -issuer -dates
done
```

### 四、平台发布宿主签发授权

下面演示平台对已核准证书生成一天有效的本地授权。实际部署由可信发布方写入，不允许工作负载自行生成授权。完整证书指纹发生变化时必须重新发布授权。

```sh
for node in node-a node-b; do
  dir="$pki/$node"
  fp=$(openssl x509 -in "$dir/intermediate.pem" -outform DER | sha256sum | cut -d' ' -f1)
  until_utc=$(date -u -d '+1 day' '+%Y-%m-%dT%H:%M:%SZ')
  printf '{"node":"%s","fingerprint":"%s","expires_at":"%s","revoked":false}\n' \
    "$node" "$fp" "$until_utc" > "$dir/authorization.json"
done
```

在全新演示宿主 A 上，示例服务以 root 读取文件。实际使用专用账户时按最小权限调整属主。只向 A 部署 A 自己的三份文件，B 在自己的主机上单独部署。下面只示范首次安装，运行中按[轮换流程](#轮换与故障处理)整体切换。

```sh
install -d -m 0700 /etc/anf/proxy
install -m 0600 "$pki/node-a/intermediate.key" /etc/anf/proxy/intermediate.key
install -m 0644 "$pki/node-a/intermediate.pem" /etc/anf/proxy/intermediate.pem
install -m 0600 "$pki/node-a/authorization.json" /etc/anf/proxy/authorization.json
```

### 五、在受管客户端安装信任锚

默认模式在镜像制作阶段仅把 `$pki/ca/root.crt` 的公开内容通过可信渠道交给构建器。以 Debian 系镜像为例，在**镜像构建环境**内执行以下命令。构建上下文只含已验指纹的公开证书，不能包含上述临时签发目录。

```sh
install -m 0644 /build-input/anf-root.crt /usr/local/share/ca-certificates/anf-root.crt
update-ca-certificates
```

可选模式在工作负载启动前通过可信编排通道注入本机的 `intermediate.pem`。例如对支持 OpenSSL 部分链的受管客户端，用当前宿主中间证书作为额外锚并启用部分链校验。先确认统一根和旧中间证书没有留在其他信任库。

### 六、可选的离线验链

完成[策略发布](policy-server.md)和[宿主接管](data-plane.md)后，在受控站点发起新的 HTTPS 请求。下面假定 `site.pem` 是从 A 的实际代理握手中取出的单张公开叶证书，已复制到本次实验终端。请把 `service.example.test` 换成该次获准的合成站名，并在叶证书过期前核对。

```sh
openssl verify -purpose sslserver -verify_hostname service.example.test \
  -trusted "$pki/ca/root.crt" -untrusted "$pki/node-a/intermediate.pem" site.pem
openssl verify -purpose sslserver -verify_hostname service.example.test \
  -partial_chain -trusted "$pki/node-a/intermediate.pem" site.pem
```

两次均应成功。将第二条的锚改为 B 的中间证书应失败。部署 B 后再用 B 的实际叶证书重复核对，统一根仍有效，单宿主结果则相反。离线核对不修改应用信任，也不能替代恢复后的真实应用请求。实验结束后回收临时签发目录及演示密钥，禁止把测试根导入日常使用的系统。

## 存量镜像如何升级

先在平台清单记录每个镜像的信任域、模式、信任包版本和构建来源。恢复时从可信发布记录取得当前要求，不能只读取 guest 自报的模式。相较于仅信任一台宿主，统一根会扩大受信签发范围，旧镜像不能在未确认信任域时自动添加新根。

| 镜像现状 | 上线前的处理 |
|---|---|
| 同域、已信任有效代理根 | 核对根指纹和当前最低版本。换宿主不换根，确认应用能验证新链后重建连接 |
| 只信任旧宿主 A，准备采用默认模式 | 在隔离环境核准信任范围，安装本域专用根，移除独立的 A 中间锚，更新系统及应用信任库。重新制作并标记镜像，验证 B 成功、异域失败。A 若仍能链至受信根，其有效链仍可通过 |
| 继续使用单宿主模式 | 公共镜像不内置代理根。由编排器在隔离期替换专用锚，刷新应用信任库和连接池。若存在旧根或 A 的独立信任，清除后再验证 B 成功、A 失败 |
| 根已被替换或镜像来自其他信任域 | 暂停正常恢复。平台离线安装当前受信包并移除已退出的锚，或回到可信基础镜像重建。历史镜像不能靠重启旧代理或临时关闭校验来上线 |

含内存的快照还可能保存旧的客户端进程和连接池。即使磁盘信任库已更新，也须重新加载或重启受管应用并验证完整握手。不能确认缓存已清空时，使用干净启动。切换失败维持隔离，保留原镜像用于排查，禁止回滚到更低的信任版本或已撤销的授权。

## 配置与核验

下例为宿主配置片段，路径和节点名均为示例。

```json
{
  "node": "node-a",
  "ca": {
    "cert": "/etc/anf/proxy/intermediate.pem",
    "key": "/etc/anf/proxy/intermediate.key",
    "trust": "/etc/anf/proxy/authorization.json"
  }
}
```

`authorization.json` 的四个字段均必填。以下指纹和时间仅用于说明格式。

```json
{
  "node": "node-a",
  "fingerprint": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "expires_at": "2027-01-01T00:00:00Z",
  "revoked": false
}
```

- `node` 必须精确匹配本机登记值。`fingerprint` 为中间证书完整 DER 的 SHA-256，使用 64 位小写十六进制，去掉工具输出的前缀、空格和分隔符。平台应从经过认证的原始证书生成指纹。可在宿主核对公开证书。
- `expires_at` 使用 RFC 3339。授权与证书两者中较早的到期时刻生效，到达该时刻即失效。`revoked` 必须显式为 `false`。未知字段、重复字段、空值、尾随内容均被拒绝。
- 授权文件不超过 16 KiB，要求普通文件、唯一硬链接、所有者为 root 或服务有效用户，权限限于 `0644` 的子集且所有者可读。建议设为 `0600`。私钥使用单独的未加密 PEM 文件，权限为 `0400` 或 `0600`。文件本身不得是符号链接，所有上级目录由可信平台管理，禁止来宾、策略服务及其他非受信主体写入。

```sh
openssl x509 -in /etc/anf/proxy/intermediate.pem -outform DER | openssl dgst -sha256
```

[签发器](../../internal/issuer/issuer.go)检查证书、配对私钥、CA 用途和有效期。配置授权文件后，[归属核验](../../internal/issuer/trust.go)每次重新打开本地文件，不缓存通过结果。程序不主动联网查询 OCSP 或 CRL，也不替平台验证中间证书到根的签发链。未配置 `ca.trust` 的兼容模式缺少节点指纹绑定和本地吊销检查。启用后，后续快照不能直接删除该要求。

## 轮换与故障处理

| 事件 | 平台操作 | 必须确认 |
|---|---|---|
| 同域 A → B | 先让 A 的旧运行失权，再按[跨宿主恢复顺序](../architecture.md#从云端恢复到另一台宿主)激活 B。B 使用自己的签发授权 | 统一根模式复用有效根，单宿主模式更换锚。两种模式都要重新握手，禁止复用旧流 |
| 中间证书正常轮换 | 本机生成新密钥，重新审批，准备新文件和新授权。受管应用先具备切换条件 | 同根模式核验新链，单宿主模式隔离切换并核验旧锚失效。关闭受影响的旧连接，重新检查其他运行 |
| 根轮换 | 先发布含新旧根的过渡信任包，再分批换发中间 CA。对长期离线镜像登记最低可接受的信任版本 | 到期移除旧根并清空遗留客户端缓存。只含旧根的云端快照须先离线修复或隔离重建。根泄露时不能继续双信任 |
| 中间密钥疑似泄露 | 平台先隔离节点和旧出口，停止签发及分配，撤销本地授权并更换密钥 | **本地撤权不等于客户端吊销。** 同根客户端可能继续接受该中间 CA 签发的链。按实际客户端能力分发显式禁信或经验证的吊销策略，无法保障时隔离受影响域并切换到新根 |
| 错误归属、过期、撤销或时钟异常 | 撤销时原子发布带 `"revoked": true` 的完整授权文件。保留内核默认拒绝，修复后以更高版本恢复 | [监测器](../../internal/node/trust.go)独立于策略拉取，等待间隔最长 1 秒并考虑较早截止时间。实际延迟还包括调度和读取。共享信任失效会关闭同一 `anf` 进程的所有运行，包括使用四层授权的邻居 |

管理客户端和签发器按公钥的 SubjectPublicKeyInfo 摘要检查密钥复用。`ca.trust` 绑定完整中间证书，重新签发同一公钥也要更新授权。建议在受控的新目录准备成套文件，使用不同路径切换。本地模式用更高版本的完整快照，远程模式变更本地路径需受控重启，保留节点状态并发布更高版本。切换签发身份后不沿用旧叶证书缓存。失败时禁止退回旧密钥、旧快照或直连。

## 离线回归

```sh
go test -race -count=3 -run 'Test(VerifyHostTrust|TrustFileAdmission|TrustRotationAndKeyIdentity|CertificateScope)' ./internal/issuer
```

[签发器测试](../../internal/issuer/issuer_test.go)和[授权测试](../../internal/issuer/trust_test.go)使用合成证书，检查链内容、错误归属、期限、撤销、文件替换、权限和密钥复用。[节点监测测试](../../internal/node/trust_test.go)检查运行中失效。[信任交接测试](../../internal/issuer/trust_handoff_test.go)执行两种模式的 8 次 TLS 握手。[双宿主实机实验](../../e2e/lab/cluster/README.md)另用 Firecracker 恢复内存与数据盘，并用两种方式复核实际叶证书。结果见[验收记录](../development/testing.md#v2-双宿主生命周期验收)。真实镜像分发、跨物理机迁移与应用内信任交接仍须按[验收矩阵](../development/requirements.md#证书与跨宿主恢复验收)执行。

证书链与信任锚的定义见 [RFC 5280 第 6 节](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) 和 [TLS 1.3 证书消息](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2)。命令和平台差异见 [OpenSSL 的 CA 扩展](https://docs.openssl.org/3.0/man5/x509v3_config/)、[部分链校验](https://docs.openssl.org/3.0/man1/openssl-verification-options/)及 [Debian 信任库更新](https://manpages.debian.org/bookworm/ca-certificates/update-ca-certificates.8.en.html)。
