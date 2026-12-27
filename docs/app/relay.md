# 自建中继

`plymesh-relay` 为无法直接互通的节点转发数据。数据在节点之间端到端加密，中继看不到内容，但能看到谁在与谁通信、流量大小和网络地址。

> 协议可能不兼容地修改，请让中继和节点使用同一版本。

程序连接中继的方法见[使用 SDK](../sdk/getting-started.md)。

## 安装和运行

需要一台节点都能访问的机器，并在防火墙中放行同一端口的 UDP 和 TCP（默认 443）。端口的选择见[接入方式](#接入方式)。

程序在[发布页面](https://github.com/plymesh/plymesh/releases)的 `.tar.gz` 和 `.zip` 中，目前还没有正式版本。也可以自行构建：

```sh
cargo build --release -p plymesh-relay
```

程序位于 `target/release/plymesh-relay`。以 [`deploy/plymesh-relay.toml`](../../deploy/plymesh-relay.toml) 为起点编写配置，然后：

```sh
plymesh-relay token               # 生成访问令牌，填入配置
plymesh-relay id config.toml      # 显示中继的 NodeId，首次运行时生成私钥
plymesh-relay run config.toml     # 运行，日志写到标准错误
```

在 Linux 上，普通用户直接运行程序时通常不能使用 443 端口，会提示 `Permission denied`。下面的两种方式已处理好权限；只是试用时，也可以把 `listen` 的端口改为 1024 以上。

节点连接时需要中继的地址和 `NodeId`。`NodeId` 用于确认连到的是你的中继，请通过可靠的途径告诉使用者。

### systemd

在 Linux 上可以使用 [`deploy/plymesh-relay.service`](../../deploy/plymesh-relay.service)：把程序放到 `/usr/local/bin/`，配置放到 `/etc/plymesh-relay.toml` 并设为仅 root 可读（`chmod 600`），然后运行 `systemctl enable --now plymesh-relay`。中继的 `NodeId` 显示在日志的 `identity` 一行：`journalctl -u plymesh-relay`。

### Docker

需要 Linux 主机，x86-64 或 arm64。使用仓库中的 `deploy/` 目录，或只下载其中的 `compose.yaml` 和 `plymesh-relay.toml`：

```sh
cd deploy                                 # 编辑其中的 plymesh-relay.toml
sudo chown root plymesh-relay.toml && sudo chmod 600 plymesh-relay.toml
docker compose up -d                      # 加上 --build 则自行构建，需要完整的仓库
docker compose logs                       # identity 一行是中继的 NodeId
docker compose run --rm relay token       # 生成访问令牌
```

镜像是 `ghcr.io/plymesh/plymesh-relay`，标签有：

| 标签 | 内容 |
|---|---|
| `main` | `main` 分支的最新代码，`compose.yaml` 默认使用。更新：`docker compose pull && docker compose up -d` |
| 完整的提交编号 | 该次提交的代码，不会改变。节点固定使用某次提交时，请选择相同的 |
| 版本号、`latest` | 正式版本，目前还没有 |

私钥保存在卷 `state` 中，`docker compose down -v` 会删除它。[`compose.yaml`](../../deploy/compose.yaml) 使用主机网络：用端口映射时，中继可能看不到节点的真实地址，节点就无法打洞直连，按来源的限额也会失效。

## 接入方式

同一端口接受三种连接，不需要分别配置：

| 方式 | 何时使用 |
|---|---|
| UDP | 首选，开销最低，节点也最容易打洞直连 |
| TCP | UDP 1 秒内没有回应时 |
| WebSocket（TLS） | TCP 也没有回应时，用于只放行 HTTPS 的网络。节点[设置了 HTTP 代理](../sdk/getting-started.md#http-代理)时也经代理连接 |

节点自动选择，使用后两种时会定期尝试 UDP，可用后切换回去，连接不中断。使用不同方式的节点可以互通。

- **端口**：默认使用 443，因为只放行 HTTPS 的网络往往也只放行这个端口，HTTP 代理也是如此。机器上已有网站时，请给中继另用一个 IP 地址，或者修改 `listen` 的端口，但这些网络中的节点就可能连不上。
- **位置**：最好与节点在同一地区。中继把它看到的节点地址告诉对方，用于打洞直连。有些网络访问不同地区时使用不同的公网 IP，例如路由器让国内和国外的流量走不同出口，中继在另一地区时看到的地址就不对，节点只能一直经中继通信。
- **证书**：默认每次启动时自动生成，不需要设置。节点靠 `NodeId` 确认中继，不检查证书；数据本身另有端到端加密，不依赖这层 TLS。只有节点所在的网络会检查证书时，才需要在 `[tls]` 中指定自己的证书，并让节点用域名连接。更新证书后需要重启。
- **反向代理**：不建议。节点经代理只能使用 TCP，中继也看不到节点的端口，因此无法打洞直连。确实需要时，见下一节。

### 由其他程序转交连接

本机的负载均衡器，或以自己的方式传输数据的程序，可以把接受的连接转交给中继：

```text
节点 ══ 任意方式 ══▶ 前置程序 ── 本机 ──▶ 中继
```

```toml
[[front]]
listen = "127.0.0.1:4430"     # 或 "unix:/run/plymesh/front.sock"，不能用于 Windows
```

每个节点一个连接，开头用 [PROXY protocol](https://www.haproxy.org/download/3.2/doc/proxy-protocol.txt)（v1 或 v2）说明来源，之后的内容与节点直接用 TCP 连接中继时相同，前置程序原样转发。例如 nginx 按域名分流 443 端口，与网站共用：

```nginx
stream {
    map $ssl_preread_server_name $target {
        relay.example.com 127.0.0.1:4430;
        default           127.0.0.1:8444;     # 网站，也要设置为接受 PROXY protocol
    }
    server {
        listen 443;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass $target;
    }
}
```

- 不能让 nginx 解开 TLS：节点使用 WebSocket 时，TLS 由中继自己处理。
- 上例只有 WebSocket 能到达中继，因为只有 TLS 带有域名。请让 `listen` 使用另一个端口，并把它也写进节点使用的中继地址，这样 UDP 仍然可用，节点才能打洞直连。
- 说明的来源只用于限额和日志，端口显示为 0。没有说明来源的连接会被断开。
- 本机的任何程序都能连接 `127.0.0.1` 并冒充来源。机器上有不信任的用户时，请使用 Unix 套接字，放在只有前置程序和中继能进入的目录中；套接字允许同一用户和用户组连接。

## 谁可以使用

默认不允许任何节点。可以同时使用几种方式：

| 方式 | 配置 | 适合 |
|---|---|---|
| 令牌 | `[access] tokens` | 发给可信的人。泄露后需要更换 |
| 白名单 | `[access] nodes` | 节点固定且不多 |
| 通行证 | `[[group]] issuer = "pn1…"` | 多组互相隔离的用户，例如几个虚拟网络。签发者自行接纳和吊销成员，不需要改动中继 |
| 公开 | `[access] public = true` | 任何人都能使用，注意流量费用 |
| 自己的服务 | `[access.callback]` | 已有账号系统，或按用户收费、分组、限速。见下一节 |

令牌、白名单和公开方式接入的节点可以互相访问；每个签发者的节点只能在内部互通。中继从通行证中只能看到 `NodeId`、序号和有效期，看不到虚拟网络的地址和名字。

### 访客

没有权限的节点可以作为**访客**，只访问一个正在接待访客的节点。[直连码](client.md#用码连接)和[加入网络](control.md)都用它，因此对方不需要令牌。

- 凭通行证接入的节点，能否接待由通行证决定；令牌、白名单和公开方式接入的由 `[access] guests` 决定，默认可以；由自己的服务决定的不可以。
- 访客的流量计入接待它的节点，每个节点最多接待 64 个。
- 知道 `NodeId` 的人都能成为访客，但只有拿到码的人能通过那个节点的检查。恶意的访客最多占满名额，让其他访客暂时进不来，不影响组里的节点。不需要这个功能时，设置 `guests = false`。

### 由自己的服务决定

节点出示**凭证**，例如登录后得到的令牌，中继询问你的 HTTP 服务是否允许。凭证的格式由你决定，中继不解读。节点一侧见[使用 SDK](../sdk/getting-started.md#会过期的凭证)。

```toml
[access.callback]
url = "https://auth.example.com/plymesh"
secret = "…"                                  # 用于签名，至少 32 字节，用 plymesh-relay token 生成
```

中继用 `POST` 发送 JSON：

```json
{
  "version": 1,
  "event": "join",
  "relay": "pm1…",
  "node": "pm1…",
  "credential": "…",
  "address": "203.0.113.5:40112"
}
```

| 事件 | 何时 | 内容 |
|---|---|---|
| `join` | 节点出示凭证 | 带 `credential` 和 `address`，即中继看到的节点地址 |
| `renew` | 有效期过去三分之二 | 没有凭证，请按 `node` 判断。带 `group`、`since` 和 `sent_bytes` |
| `leave` | 节点离开 | 内容同上。只是通知，不看回答；可能丢失，中继停止时不发送 |

`since` 是节点加入的时间（Unix 秒），`sent_bytes` 是从那时起中继为该节点转发的字节数。按流量收费时，对每个 `relay`、`node` 和 `since` 记下最大的 `sent_bytes`，再相加；不要只依靠 `leave`。

服务用状态 200 回答：

```json
{ "allow": true, "group": "customer-42", "rate_kbit": 20000, "valid_seconds": 600 }
```

| 字段 | 含义 |
|---|---|
| `group` | 允许时必须填写。只有名称相同的节点能互相访问，最多 64 字节。与凭令牌接入的节点总是不同组 |
| `rate_kbit` | 该节点的发送速率，单位 kbit/s，0 表示不限。省略时同 `[limits] node_rate_mbit` |
| `valid_seconds` | 多久之内不再询问，10 秒到 30 天，默认 600。撤销权限最多延迟这么久 |

不允许时回答 `{ "allow": false }`。加上 `"reason": "expired"` 时，节点得知需要重新登录，而不是一直用同一凭证重试。

- **检查签名**：请求头 `Plymesh-Signature` 是 `HMAC-SHA256(secret, 时间戳 || 内容)` 的十六进制，时间戳在 `Plymesh-Timestamp` 中，单位为秒。请拒绝签名错误或时间相差超过一分钟的请求，否则任何人都能冒充中继。
- `node` 已经过验证，不能伪造。最好让凭证只对一个 `NodeId` 有效，这样被抄走也没有用。
- **以后的版本**可能增加字段和事件，`version` 只在不兼容时才改变。请忽略不认识的字段，对不认识的 `event` 回答 200 和 `{}`。
- **拒绝节点只能用 `"allow": false`**。其他状态（例如 403）和错误的回答，例如漏写 `group`，都按服务中断处理，已批准的节点会继续使用。这样，配错签名密钥不会让所有人断开。
- **服务中断时**（没有回应、证书错误、状态不是 200 或回答有误），已批准的节点继续使用，包括断线重连和中继重启之后，最多到有效期后 `grace_hours`（默认 24 小时）；从未批准的节点稍后重试。这段时间无法撤销权限。设为 0 则到期就断开。
- 撤销只对中继有效。两个节点已经直接连接时，中继不能断开它们，由节点自己的 `filter` 或应用决定。
- `timeout_ms` 默认 3000。服务的证书必须由系统信任的机构签发；使用自己的机构时，把它加入系统的证书，或用环境变量 `SSL_CERT_FILE` 指定。
- `max_groups`、`max_nodes`、`rate_mbit` 限制组的数量，以及每组的节点数和合计速率。这些组目前不能与其他中继互通。
- 节点太多时，中继对同一来源每秒最多询问 20 次、同时最多等待 16 个，所有来源合计 64 个，超出的节点稍后重试；同一节点的凭证被拒绝后，10 秒内不再询问。

[`examples/access-oidc`](../../examples/access-oidc/service.py) 是一个完整的服务，用 Python 编写，接受 OpenID Connect 登录，可用于 Google、Microsoft、Keycloak 等。

## 连接几个中继

两个中继可以互通。接在其中一个上的节点，就能访问接在另一个上的节点。适合节点分布在几个地区时：每个节点只连接最近的中继，跨地区的数据走两个中继之间的线路。节点不需要改动配置，照常先尝试直连。

双方的配置都要写上对方。至少一方能主动连接另一方，填写 `address`；另一方可以只填 `id`：

```toml
# 广州的中继
[[group]]
issuer = "pn1…"

[[peer]]
name = "hk"                                   # 用于日志和指标
address = "pm1…@hk.example.com:443"           # 香港中继的 ID 和地址，几个地址用逗号分隔
groups = ["pn1…"]                             # 互通的组，写签发者
```

```toml
# 香港的中继
[[group]]
issuer = "pn1…"

[[peer]]
name = "gz"
id = "pm1…"                                   # 广州中继的 ID，等待它来连接
groups = ["pn1…"]
rate_mbit = 50                                # 与它之间每个方向的速率，默认不限
```

- 只有**双方都列出**的组互通。`access = true` 表示凭令牌、白名单或公开方式接入的节点也互通，默认不互通。
- 一方没有列出时，另一方的日志会写明是哪个组。
- 数据最多经过两个中继。有三个中继时，需要两两互通，或者组成[网状](#组成网状)。
- 中继之间先尝试 UDP，不通时改用 TCP 或 WebSocket，断开后自动重连。
- 吊销名单在互通的中继之间自动同步，向其中一个上传即可。访客不能经过其他中继，要与接待它的节点使用同一个中继。
- 只与你信任的运营者互通。对方能看到这些组中跨中继通信的 `NodeId` 和流量大小，并决定它自己的哪些节点能加入；它看不到内容，不能冒充你的节点，也不能访问没有列出的组。中继之间的线路上能看到经过的包属于哪个组。
- **这不是备份。**一个中继停止时，接在它上面的节点仍会断开。需要备份时，请让节点同时连接两个中继。
- `NodeId` 前 5 个字母（`pm1` 之后）几乎相同的两个中继不能互通，启动时会提示，重新生成其中一个的私钥即可。这很少见。

### 组成网状

由同一个运营者管理的几个中继（最多 64 个）可以组成网状：不需要逐个写明对方，也不需要两两都能连通。数据可以经过中间的中继，自动避开慢的、丢包的和中断的线路。

其中一个中继兼任**调度器**，它的配置列出所有成员：

```toml
# 广州的中继，兼任调度器
[[group]]
issuer = "pn1…"

[mesh]                                        # 它自己也是成员

[controller]
[[controller.relay]]
name = "gz"                                   # 用于日志和指标
address = "pm1…@gz.example.com:443"           # 它自己
[[controller.relay]]
name = "hk"
address = "pm1…@hk.example.com:443"
[[controller.relay]]
name = "sh"
id = "pm1…"                                   # 其他中继连不到它，由它去连接别人
transit_mbit = 100                            # 最多为其他中继转发多少，默认不限
```

其他成员只需要写明调度器在哪里：

```toml
# 香港、上海的中继
[[group]]
issuer = "pn1…"

[mesh]
controller = "pm1…@gz.example.com:443"
```

- 成员自动与其他成员连接，本机的所有 `[[group]]` 自动与同样有它的成员互通。凭令牌、白名单或公开方式接入的节点要互通，双方都在 `[mesh]` 中设置 `access = true`。中间的中继不需要有该组。
- 增加或移除成员，只需要修改调度器的配置并重启它。移除的成员随后与其他成员断开。
- 默认所有成员两两连接。只想使用某些线路，或线路需要限速、按流量收费时，逐条列出，此时没有列出的不会使用：

  ```toml
  [[controller.link]]
  between = ["gz", "hk"]
  rate_mbit = 50                              # 每个方向的速率，默认不限
  cost = 30                                   # 当作慢 30 毫秒，因此少用它
  ```

- **选路**：选择总延迟最低的路线，每 1% 丢包当作 10 毫秒，每多经过一个中继多算 1 毫秒。最多经过两个中间的中继。更好的路线持续 30 秒才会更换。不考虑线路有多忙。
- **中断**：正在使用的线路中断时，约 1 秒内改用备用路线，节点的连接不受影响。
- **调度器停止时**，其他成员按最后一次的安排继续工作，包括改用备用路线、接受新节点和重启。只有首次启动、增减成员和选择更好的路线需要它。因此不需要两个调度器。它停止后，接在它上面的节点仍会断开；不希望如此时，可以把调度器放在单独的机器上，不写 `[mesh]`，也不列入成员。
- **成员必须互相信任。**一个被攻破的成员可以冒充其他成员的节点发送包，或让经过它的数据中断；调度器还能决定所有路线和成员。它们仍然看不到内容，节点的身份由端到端的握手确认。与别人的中继互通时请使用 `[[peer]]`，两者可以同时使用，但经过 `[[peer]]` 的数据不会再转给其他中继。
- 每个成员的转发量会包含为其他成员转发的数据，计入它的 `[limits] total_rate_mbit`，不计入网络的限额。

### 升级

从不支持互通的旧版本升级后，节点在中继上的地址会改变一次。节点会自动重新连接中继，但当时只能经过它通信的连接会中断，需要重新建立。

## 限速

速率单位为 Mbit/s，`0` 表示不限。限制的是节点发给中继的数据；中继转发时还要发出同样多，因此中继所在线路的上行和下行各需要这么多带宽。

| 限制 | 配置 | 默认 |
|---|---|---|
| 整个中继合计 | `[limits] total_rate_mbit` | 不限 |
| 令牌、白名单和公开方式接入的节点合计 | `[access] rate_mbit` | 不限 |
| 一个签发者的节点合计 | `[[group]] rate_mbit` | 不限 |
| 与另一个中继之间，每个方向 | `[[peer]] rate_mbit`，网状中是 `[[controller.link]] rate_mbit` | 不限 |
| 在网状中为其他中继转发 | `[[controller.relay]] transit_mbit` | 不限 |
| 每个节点 | `[limits] node_rate_mbit` | 100 |
| 自己的服务指定的每个组合计 | `[access.callback] rate_mbit` | 不限 |
| 某个签发者的每个节点 | `[[group]] node_rate_mbit` | 同上一项 |
| 用某个令牌接入的每个节点 | `tokens = [{ token = "…", rate_mbit = 4 }]` | 同 `[limits] node_rate_mbit` |
| 指定的节点 | `nodes = [{ id = "pm1…", rate_mbit = 50 }]` | 同 `[limits] node_rate_mbit` |

```toml
[access]
rate_mbit = 200
tokens = [
    "家里和公司使用的令牌",
    { token = "给客人的令牌", rate_mbit = 4 },
]

[limits]
total_rate_mbit = 500
node_rate_mbit = 50
```

- 单个节点的上限只取最具体的一项：指定的节点、令牌、网络、默认。各项合计上限同时有效。
- 节点会得知自己的上限并据此控制发送，不会因为超速而丢包。合计上限由多个节点共用，达到时中继丢弃超出的包，节点自行降速。
- 上限按 `NodeId` 计算，同时建立多个连接不会得到更多。但任何持有令牌的人都可以生成新的 `NodeId`，因此发给不完全信任的人的令牌，应同时设置 `[access] rate_mbit` 和 `max_nodes`。
- 经过两个中继的数据，在两边都计入网络和整个中继的合计；单个节点的上限只在它自己的中继上计算。网状中间的中继只计入整个中继的合计。
- 中继看不到内容，不能按用途限速。节点一方可以用[线路策略](../sdk/getting-started.md#同时使用几条路径)决定哪些数据走中继。

### 设多少

节点默认这样使用中继，由节点的[线路策略](../sdk/getting-started.md#同时使用几条路径)决定：

| 情况 | 经过中继的流量 |
|---|---|
| 两个节点已直连，没有传输数据 | 每个连接每分钟几个小包 |
| 已直连，数据较少，例如远程桌面、SSH | **直连之外再经中继发送一份**，每个连接每个方向最多约 2 Mbit/s。节点有两个网络接口都能直连时，通常不经过中继 |
| 已直连，大量传输 | 大流量不经过中继 |
| 不能直连 | 全部数据。节点同时连接两个中继时，小流量两边各一份 |

- 允许使用中继的节点越多，越应设置 `total_rate_mbit`，使它低于线路带宽或按流量计费时能接受的数值。例如平均 10 Mbit/s 跑满一个月约为 3.2 TB，中继的流入和流出各这么多。
- 限速低时影响不大：直连的大流量不受限制；双发的一份被丢弃时，直连的一份照常到达。但不能直连的节点，全部数据都受此限制。
- 只想让中继用于打洞和备用时，在节点上关闭双发，见[同时使用几条路径](../sdk/getting-started.md#同时使用几条路径)。

## 监控

默认关闭。在配置中加上 `[metrics]` 后，中继在 `http://127.0.0.1:9750/metrics` 以 Prometheus 文本格式提供指标，只有本机的程序能访问：

```toml
[metrics]
# listen = "127.0.0.1:9750"
```

```sh
curl http://127.0.0.1:9750/metrics
```

| 指标（前缀 `plymesh_relay_`） | 含义 |
|---|---|
| `forwarded_bytes_total`、`forwarded_packets_total` | 转发的数据，按组 |
| `over_limit_bytes_total`、`over_limit_packets_total` | 因限速丢弃的数据，按组和达到的上限：`node` 单个节点，`group` 组合计，`relay` 整个中继，`peer` 与另一个中继之间 |
| `group_limit_bytes_per_second`、`limit_bytes_per_second` | 组和整个中继的合计上限，0 表示不限 |
| `peer_up`、`peer_round_trip_seconds` | 数据能否到达另一个中继、往返时间，按名字 |
| `peer_bytes_total`、`peer_packets_total` | 与另一个中继之间的数据，按名字和方向（`sent`、`received`）|
| `peer_limit_bytes_per_second` | 与另一个中继之间每个方向的上限，0 表示不限 |
| `peer_route` | 网状中到另一个中继经过几个中间的中继，`through` 是它们的名字 |
| `transit_bytes_total`、`transit_packets_total` | 在网状中为其他中继转发的数据 |
| `transit_over_limit_bytes_total`、`transit_over_limit_packets_total` | 为其他中继转发时，因限速丢弃的数据 |
| `transit_limit_bytes_per_second` | 为其他中继转发的上限，0 表示不限 |
| `mesh_relay_up` | 只有调度器有：成员是否正在向它报告 |
| `mesh_link_up`、`mesh_link_round_trip_seconds`、`mesh_link_loss_ratio` | 只有调度器有：成员之间的线路是否连通、往返时间、丢包率 |
| `mesh_route` | 只有调度器有：两个成员之间的路线，`kind` 是 `main`（平时使用）或 `backup`（备用），`through` 是中间的中继 |
| `nodes`、`max_nodes`、`sessions`、`max_sessions` | 在线的节点数和上限 |
| `congested_packets_total` | 来不及发出而丢弃的包：`udp` 表示系统的发送缓冲区已满，`stream` 表示某个 TCP 节点接收过慢 |
| `misdirected_packets_total` | 来自未注册者，或发往不在线节点的包。少量是正常的 |
| `stream_connections` | TCP 和 WebSocket 连接数 |

- 组 `access` 是凭令牌、白名单或公开方式接入的节点，`callback/` 开头的是自己的服务指定的组，其他组用网络 ID 表示。指标中没有节点的 `NodeId` 和地址。
- 当前用了多少配额：`sum(rate(plymesh_relay_forwarded_bytes_total[1m])) / plymesh_relay_limit_bytes_per_second`。
- 没有密码，也不加密。把 `listen` 改为其他地址时，请用防火墙只允许监控服务器访问。
- 使用 Docker 时，`compose.yaml` 采用主机网络，因此在主机上访问同一地址即可。

## 状态目录

`state_dir` 中有：

- `relay.key`：中继私钥。请备份并保密；丢失后 `NodeId` 会改变，所有节点都要更新配置。Unix 上只有所有者能读取；**Windows 上由目录权限决定，请自行限制**。
- `revocations/`：各网络最新的吊销名单。不要删除，否则已吊销的成员在有人再次上传名单之前可以重新接入。
- `mesh`：调度器最后一次的安排，见[组成网状](#组成网状)。删除后，重启时需要调度器在线。
- `approvals`：自己的服务已批准的节点，见[由自己的服务决定](#由自己的服务决定)。没有凭证。删除后，服务中断时它们无法重新接入。

## 限制

- 修改配置后需要重启。节点会收到通知，重新连接后中继地址不变。
- 系统时间必须大致准确，通行证只允许 5 分钟误差。
- 机器有多个 IP 时，请在 `listen` 中写明具体地址，否则 UDP 回复可能从另一个地址发出。
- 每个 IPv4 地址（或 IPv6 /64 网段）最多 64 个 TCP 和 WebSocket 连接。
- TCP 节点接收过慢时，多出的数据会被丢弃，不影响其他节点。
- 每个 IPv4 地址（或 IPv6 /64 网段）每秒最多发起 20 次新连接，可以一次性用掉 64 次；整个中继每秒最多 500 次。WebSocket 的 TLS 连接另外计数，限额相同。超出的连接会稍后重试，不影响已连接的节点。同一出口 IP 后的节点超过 64 个时，中继重启后每多 20 个大约要多等 1 秒。
- 来自大量地址的攻击可能用完每秒 500 次的总额度，此时新节点难以接入，但已连接的节点仍能正常转发。

## 日志

默认只记录节点的 `NodeId`、所属网络、注册和移除，不含网络地址；`debug` 级别还会记录网络地址。任何级别都不记录令牌、凭证、私钥和转发的内容。`[log] json = true` 输出 JSON，每行一条。
