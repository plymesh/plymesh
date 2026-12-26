# 使用客户端

`plymesh-client` 让几台电脑直接互通，不需要公网 IP，也不需要管理员权限。它可以：

- 把一台电脑上的 TCP 服务（网页、SSH、远程桌面等）变成另一台电脑上的本地端口
- 传文件，中断后从断点继续
- 把几台电脑组成网络，用邀请码加入，不需要逐个互相添加
- 让其他应用共用这个节点，见[编写使用客户端的应用](local.md)

它还不是虚拟网卡：不能直接用对方的 IP 访问所有端口。

> 协议可能不兼容地修改，请让各台电脑使用同一版本。

## 开始

```sh
cargo build --release -p plymesh-client
```

程序位于 `target/release/plymesh-client`。在每台电脑上让它一直运行：

```sh
plymesh-client run
```

其他命令都通过这个正在运行的程序完成。三台以上的电脑，或经常增减电脑时，建议[组成网络](#组网)。只有两台时可以直接互相添加，双方**都要**添加对方，否则连不上：

```sh
plymesh-client address                       # 显示本机的地址，发给对方
plymesh-client peer add laptop '<对方的地址>'   # 名字自己取，地址要加引号
plymesh-client status                        # 查看是否已连接
```

地址不是秘密，知道它的人没有被你添加，仍然不能连接。但要确认地址来自本人：添加了谁的地址，就是与谁通信。

不在同一局域网时需要中继，见下文的[配置](#配置)。有了中继，请重新运行 `address`，把包含中继的新地址发给对方，再用同一个名字 `peer add` 一次。两台电脑通常会经中继自动打洞直连，打不通时继续使用中继。

## 组网

选一台电脑创建并管理网络，最好是经常开着的：

```sh
plymesh-client network create home      # 名字用小写字母、数字和 -
plymesh-client network invite           # 显示邀请码，一小时内有效，只能用一次
```

在每台要加入的电脑上，各用一个邀请码：

```sh
plymesh-client network join plymesh1…
plymesh-client network list             # 查看成员和连接
```

加入时，管理网络的电脑必须开着。之后所有成员自动互相连接，不需要它在线。端口转发和传文件直接使用成员的名字，例如 `send nas photo.jpg`。几个网络中有同名的成员时，写成 `nas.home`。

- 名字默认是电脑的主机名，可以用 `--computer <名字>` 指定。重名时自动加上编号。
- 邀请码相当于密码：用完之前，拿到它的人就能加入。有效时间用 `--minutes` 修改，最长 7 天。
- 每个成员有一个网络内的 IP 地址，目前只是预先分配，还不能使用。范围自动选择，也可以在创建时用 `--range 10.20.0.0/22` 指定，以后不能修改。
- 成员证明的有效期是 180 天，自动续期。管理网络的电脑连续关机不超过 60 天，就没有影响。
- 应用能否被某个成员访问，仍然要用 `app allow` 允许。

### 中继

不在同一局域网的电脑需要中继。只写在管理网络的电脑的[配置](#配置)里，其他成员加入时自动得到。中继有两种接入方式：

| 方式 | 中继 | 本机的 `[[relay]]` |
|---|---|---|
| 令牌 | 不需要改动 | `token = "…"`，它会包含在邀请码中，并发给所有成员 |
| 按网络 | 把 `network list` 显示的 ID 写进 [`[[network]]`](relay.md) | `network = "home"`，成员离开后不能再使用中继 |

以 `credential`、`certificate` 接入的中继和公开的中继不会发给成员，需要时在各台电脑上分别配置。

### 移除和退出

```sh
plymesh-client network remove laptop    # 在管理网络的电脑上运行
plymesh-client network leave            # 退出网络
```

被移除的电脑立即断开，它的应用权限也被清除。没有连接的成员，会在下次连上其他成员时得知。被移除后可以用新的邀请码再次加入。

### 备份

```sh
plymesh-client network backup home.backup
```

管理网络的电脑丢失后，没有备份就不能再增减成员或续期，只能重新组网。**备份中有网络的密钥，拿到它的人可以随意加入网络**，请妥善保管。

`network restore home.backup` 让另一台电脑接着管理。最好在一个现有的成员上恢复，因为它知道备份之后的变化；否则备份之后加入的成员需要重新加入。原来的电脑得知后不再管理网络，但仍是成员，不再需要时用 `remove` 移除它。同时只能由一台电脑管理。

## 端口转发

在有服务的电脑上，给服务取名并共享：

```sh
plymesh-client share --with laptop ssh=22 web=nas.local:80
```

只写端口表示本机的服务，也可以是这台电脑能访问的其他地址。`--with` 可以有几个，省略时允许当时已添加的所有节点，包括网络的所有成员。

在另一台电脑上：

```sh
plymesh-client forward 2222 desktop ssh      # 然后 ssh -p 2222 127.0.0.1
```

默认只有本机能使用这个端口。要给局域网内的其他设备用，写成 `0.0.0.0:2222`。

两个命令都在按 Ctrl+C 之前有效，停止后对方立即不能再访问。只支持 TCP。

## 传文件

```sh
plymesh-client receive --from laptop ~/Downloads   # 接收方，运行期间都可以接收
plymesh-client send desktop video.mp4 photo.jpg    # 发送方
```

- `--from` 可以有几个，省略时接收当时已添加的所有节点，包括网络的所有成员。目录省略时是当前目录。
- 连接中断后，发送方会一直重试，从断点继续。重新运行 `send` 也从断点继续，未完成的内容保存为 `.part` 文件。
- 收到后检查整个文件的哈希。不会覆盖已有的文件，重名时自动改名。
- 不能发送文件夹，请先打包。

## 应用

第一次使用客户端的应用会等待批准。`status` 会列出它们：

```sh
plymesh-client app approve example.com/chat         # 批准
plymesh-client app allow example.com/chat laptop    # 允许 laptop 访问本机的这个应用
plymesh-client app deny example.com/chat laptop     # 不再允许，正在进行的通信也会中断
plymesh-client app remove example.com/chat          # 取消批准
```

- 批准后，应用可以连接你添加的节点。其他节点能否访问它，要另外用 `allow` 允许，默认都不能。
- 应用的名称是它自己写的。你没有启动应用，却看到等待批准的请求时，不要批准。重新批准后，原来的程序失效，允许的节点也清空。
- 批准只是为了让你知道并同意，**不能防范恶意程序**：以你的用户身份运行的程序，本来就能读取你的文件，包括客户端的。

示例见 [`examples/chat`](../../examples/chat/chat.py)，一个不依赖任何库的 Python 聊天程序。

## 配置

不写配置也能运行，但只能与同一局域网的节点通信。配置文件是客户端目录中的 `config.toml`，以 [`deploy/plymesh-client.toml`](../../deploy/plymesh-client.toml) 为起点，修改后重新启动 `run`：

```toml
[[relay]]
address = "pm1…@relay.example.com:443"
token = "…"
```

| 系统 | 目录 |
|---|---|
| Linux | `~/.config/plymesh` |
| macOS | `~/Library/Application Support/Plymesh` |
| Windows | `%LOCALAPPDATA%\Plymesh` |

环境变量 `PLYMESH_DIR` 或 `--dir <目录>` 可以换成其他目录，例如在一台电脑上运行两个节点。一个目录同时只能由一个客户端使用。

| 文件 | 内容 |
|---|---|
| `config.toml` | 配置 |
| `policy.toml` | 可选，流量走哪些线路，格式见[使用 SDK](../sdk/getting-started.md) |
| `key` | 本机的私钥。换电脑时复制它，身份就不变；泄露后别人可以冒充本机。不要让两台电脑同时使用 |
| `state.json` | 添加的节点和批准的应用 |
| `networks/` | 加入的网络。在管理网络的电脑上，其中的 `admin.json` 含有网络的密钥 |

目录中的其他文件由程序自动管理。请不要让其他用户读取这个目录；它由程序创建时已经设置好。

没有中继时，对方靠保存的 IP 地址找到本机。客户端每次启动尽量使用同一个 UDP 端口，但本机的 IP 改变后，需要把新的地址发给对方。

## 常见问题

| 现象 | 原因 |
|---|---|
| `plymesh-client is not running` | 先运行 `plymesh-client run`，并使用同一个用户和目录 |
| `status` 中对方是 `offline` | 对方没有运行，没有添加本机，或两边都没有中继又不在同一局域网。重试的间隔最长为 1 分钟 |
| 加入网络时 `cannot reach the computer that manages the network` | 管理网络的电脑没有运行，邀请码已过期或用过，或者不在同一局域网又没有中继 |
| 加入网络时 `the clocks … differ` | 两台电脑的时间相差超过 5 分钟，请校准 |
| `invite` 提示中继不接受邀请 | 中继的 `[[network]]` 中没有这个网络的 ID |
| `does not receive files, or not from this computer` | 对方没有运行 `receive`，或 `--from` 中没有本机 |
| 转发的连接立即断开 | 对方没有共享这个名字，没有允许本机，或服务没有运行。原因显示在 `forward` 和 `share` 的输出中 |
