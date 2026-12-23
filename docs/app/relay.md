# 自建中继

`plymesh-relay` 为无法直接互通的节点转发数据。数据在节点之间端到端加密，中继看不到内容，但能看到谁在与谁通信、流量大小和网络地址。

> 协议可能不兼容地修改，请让中继和节点使用同一版本。

程序连接中继的方法见[使用 SDK](../sdk/getting-started.md)。

## 安装和运行

需要一台节点都能访问的机器，并在防火墙中放行同一端口的 UDP 和 TCP（默认 9749）。

```sh
cargo build --release -p plymesh-relay
```

程序位于 `target/release/plymesh-relay`。以 [`deploy/plymesh-relay.toml`](../../deploy/plymesh-relay.toml) 为起点编写配置，然后：

```sh
plymesh-relay token               # 生成访问令牌，填入配置
plymesh-relay id config.toml      # 显示中继的 NodeId，首次运行时生成私钥
plymesh-relay run config.toml     # 运行，日志写到标准错误
```

节点连接时需要中继的地址和 `NodeId`。`NodeId` 用于确认连到的是你的中继，请通过可靠的途径告诉使用者。

在 Linux 上可以使用 [`deploy/plymesh-relay.service`](../../deploy/plymesh-relay.service)：把程序放到 `/usr/local/bin/`，配置放到 `/etc/plymesh-relay.toml` 并设为仅 root 可读（`chmod 600`），然后运行 `systemctl enable --now plymesh-relay`。中继的 `NodeId` 显示在日志的 `identity` 一行：`journalctl -u plymesh-relay`。

## 谁可以使用

默认不允许任何节点。可以同时使用几种方式：

| 方式 | 配置 | 适合 |
|---|---|---|
| 令牌 | `[access] tokens` | 发给可信的人。泄露后需要更换 |
| 白名单 | `[access] nodes` | 节点固定且不多 |
| 网络 | `[[network]]` | 多组互相隔离的用户。每组的管理员自行接纳和吊销成员，不需要改动中继 |
| 公开 | `[access] public = true` | 任何人都能使用，注意流量费用 |

前两种和公开方式接入的节点可以互相访问；每个网络只能在内部互通。

## 状态目录

`state_dir` 中有：

- `relay.key`：中继私钥。请备份并保密；丢失后 `NodeId` 会改变，所有节点都要更新配置。Unix 上只有所有者能读取；**Windows 上由目录权限决定，请自行限制**。
- `revocations/`：各网络最新的吊销名单。不要删除，否则已吊销的成员在有人再次上传名单之前可以重新接入。

## 限制

- 修改配置后需要重启。节点会收到通知，重新连接后中继地址不变。
- 系统时间必须大致准确，成员证明只允许 5 分钟误差。
- 机器有多个 IP 时，请在 `listen` 中写明具体地址，否则 UDP 回复可能从另一个地址发出。
- 每个 IPv4 地址（或 IPv6 /64 网段）最多 64 个 TCP 连接。
- TCP 节点接收过慢时，多出的数据会被丢弃，不影响其他节点。
- 每个 IPv4 地址（或 IPv6 /64 网段）每秒最多发起 20 次新连接，可以一次性用掉 64 次；整个中继每秒最多 500 次。超出的连接会稍后重试，不影响已连接的节点。同一出口 IP 后的节点超过 64 个时，中继重启后每多 20 个大约要多等 1 秒。
- 来自大量地址的攻击可能用完每秒 500 次的总额度，此时新节点难以接入，但已连接的节点仍能正常转发。

## 日志

默认只记录节点的 `NodeId`、所属网络、注册和移除，不含网络地址；`debug` 级别还会记录网络地址。任何级别都不记录令牌、私钥和转发的内容。`[log] json = true` 输出 JSON，每行一条。
