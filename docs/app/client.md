# 使用客户端

`plymesh-client` 让几台电脑直接互通，不需要公网 IP，也不需要管理员权限。它可以：

- 把一台电脑上的 TCP 服务（网页、SSH、远程桌面等）变成另一台电脑上的本地端口
- 传文件，中断后从断点继续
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

其他命令都通过这个正在运行的程序完成。双方**都要**添加对方，否则连不上：

```sh
plymesh-client address                       # 显示本机的地址，发给对方
plymesh-client peer add laptop '<对方的地址>'   # 名字自己取，地址要加引号
plymesh-client status                        # 查看是否已连接
```

地址不是秘密，知道它的人没有被你添加，仍然不能连接。但要确认地址来自本人：添加了谁的地址，就是与谁通信。

不在同一局域网时需要中继，见下文的[配置](#配置)。有了中继，请重新运行 `address`，把包含中继的新地址发给对方，再用同一个名字 `peer add` 一次。两台电脑通常会经中继自动打洞直连，打不通时继续使用中继。

## 端口转发

在有服务的电脑上，给服务取名并共享：

```sh
plymesh-client share --with laptop ssh=22 web=nas.local:80
```

只写端口表示本机的服务，也可以是这台电脑能访问的其他地址。`--with` 可以有几个，省略时允许所有已添加的节点。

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

- `--from` 可以有几个，省略时接收所有已添加的节点。目录省略时是当前目录。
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

目录中的其他文件由程序自动管理。请不要让其他用户读取这个目录；它由程序创建时已经设置好。

没有中继时，对方靠保存的 IP 地址找到本机。客户端每次启动尽量使用同一个 UDP 端口，但本机的 IP 改变后，需要把新的地址发给对方。

## 常见问题

| 现象 | 原因 |
|---|---|
| `plymesh-client is not running` | 先运行 `plymesh-client run`，并使用同一个用户和目录 |
| `status` 中对方是 `offline` | 对方没有运行，没有添加本机，或两边都没有中继又不在同一局域网。重试的间隔最长为 1 分钟 |
| `does not receive files, or not from this computer` | 对方没有运行 `receive`，或 `--from` 中没有本机 |
| 转发的连接立即断开 | 对方没有共享这个名字，没有允许本机，或服务没有运行。原因显示在 `forward` 和 `share` 的输出中 |
