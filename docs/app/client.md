# 使用客户端

`plymesh-client` 让几台电脑直接互通，不需要公网 IP。它可以：

- 把一台电脑上的 TCP 服务（网页、SSH、远程桌面等）变成另一台电脑上的本地端口
- 传文件，中断后从断点继续
- 把几台电脑组成网络，用邀请码加入，不需要逐个互相添加
- 访问成员所在局域网中的其他设备
- 让其他应用共用这个节点，见[编写使用客户端的应用](local.md)

除了访问局域网中的设备，以上都不需要管理员权限。装成[系统服务](#系统服务和虚拟网卡)后，会有虚拟网卡：任何程序都可以直接用成员的 IP 地址访问它们，以及它们所在局域网中的设备。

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
- 每个成员有一个网络内的 IP 地址，有[虚拟网卡](#系统服务和虚拟网卡)时可以使用。范围自动选择，也可以在创建时用 `--range 10.20.0.0/22` 指定，以后不能修改。
- 成员证明的有效期是 180 天，自动续期。管理网络的电脑连续关机不超过 60 天，就没有影响。
- 应用能否被某个成员访问，仍然要用 `app allow` 允许。
- 超过 32 台电脑的网络中，只与管理网络的电脑保持连接。其他成员在需要时才连接，`network list` 显示 `connects when needed`，10 分钟不用就断开，不影响使用。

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

## 系统服务和虚拟网卡

装成系统服务后，客户端开机时自动启动，不需要有人登录，每个网络有一块虚拟网卡：

```sh
sudo plymesh-client service install     # Windows：在管理员终端中运行，不需要 sudo
plymesh-client network join plymesh1…   # 与之前一样，命令现在由服务执行
ping nas.home.internal                  # <电脑>.<网络>.internal，也可以用 network list 显示的地址
```

两边都有虚拟网卡才能这样访问。TCP 和 UDP 都可以，例如 SSH、网页、远程桌面、游戏。IPv4 和 IPv6 都有。

- **成员可以访问本机的所有端口**，只要服务监听在虚拟网卡或所有地址上。Linux 和 macOS 上系统防火墙的规则仍然有效；Windows 上会自动加一条规则，允许来自这个网络的连接。请只邀请你信任的电脑，或用[配置](#配置)限制：

  ```toml
  [[network]]
  name = "home"
  allow = ["tcp:22", "udp:5000-5010"]   # [] 表示都不允许
  ```

  本机发起的连接不受影响，`ping` 总是可用。其他人连接别的端口时，会立即得到“不允许”。端口转发和传文件不经过虚拟网卡，由各自的命令授权。
- 只有这个网络的地址经过虚拟网卡，只有 `.<网络>.internal` 结尾的名字由客户端回答，不影响其他上网流量和域名。
- 对方离线时，程序会立即得到“无法到达”，不会一直等。
- **TCP 加速**：线路会丢包，或同时有几条线路时，本机发起的 TCP 连接会快很多，例如丢包 1% 时从 2 Mbit/s 提高到 80 Mbit/s。默认除 SSH 和远程桌面以外都加速，可以[按协议或端口选择](#tcp-加速)。对方也要是支持它的版本，否则自动照常传输。
- 本机已经有相同的地址范围时不建立网卡，`network list` 会显示原因。换一个 `--range` 重新创建网络，或停用另一个程序。

服务有自己的目录和身份，与你自己运行的 `run` 无关，之前加入的网络需要重新加入。安装它的用户和管理员可以用命令控制它，其他用户只能使用网络。用 `--user <名字>` 指定用户，可以有几个。

| 系统 | 程序 | 目录 | 日志 |
|---|---|---|---|
| Linux，需要 systemd | `/usr/local/bin/plymesh-client` | `/var/lib/plymesh` | `journalctl -u plymesh-client` |
| macOS | `/Library/Application Support/Plymesh/plymesh-client` | 同一目录的 `data` | `data/client.log` |
| Windows | `C:\Program Files\Plymesh\plymesh-client.exe` | 同一目录的 `data` | `data\client.log` |

- [配置](#配置)放进这个目录，再运行一次 `service install` 生效。
- 升级：用新版本的程序再运行一次 `service install`。目录中的内容不变。
- `service uninstall` 停止并移除服务，保留目录和程序。Linux 上还保留服务使用的系统用户 `plymesh-client`，因为目录属于它。
- Linux 上，名字需要 `systemd-resolved` 和 polkit 0.106 以上。没有时仍可以用地址访问，`network list` 会显示原因。
- Windows 上还需要 [Wintun](https://www.wintun.net/) 的 `wintun.dll`（按处理器选择，通常是 `amd64`），与 `plymesh-client.exe` 放在一起再安装。

没有 systemd 的 Linux 可以用 root 运行 `plymesh-client run --interfaces`，由系统自己的方式保持运行。

## 访问成员所在的局域网

一个成员可以让其他成员访问它所在局域网中的设备，例如打印机、路由器和 NAS，这些设备不需要安装客户端。假设 `nas` 在家里，网段是 `192.168.1.0/24`：

```sh
plymesh-client network route advertise 192.168.1.0/24    # 1. 在 nas 上：提供这个网段
plymesh-client network route approve nas 192.168.1.0/24  # 2. 在管理网络的电脑上：批准
plymesh-client network route use 192.168.1.0/24          # 3. 在要访问的电脑上：启用
plymesh-client network route list                        # 查看状态
```

之后直接使用设备原来的地址，例如 `http://192.168.1.10`。

- `nas` 不需要管理员权限和虚拟网卡，也不需要修改路由器或打开系统的转发，用 `plymesh-client run` 运行即可，包括在容器中。要访问的电脑需要[虚拟网卡](#系统服务和虚拟网卡)。
- **批准之后，所有成员都可以启用它，访问这个网段的所有设备和端口。** 只提供一台设备时写成 `192.168.1.10/32`。设备看到的是 `nas` 的地址，分不清是哪个成员。
- 每一步都可以加 `--stop` 撤销，正在进行的连接随之断开。提供的一方撤销后，要再次提供，需要重新批准。管理网络的电脑自己提供网段时，不需要第二步。
- 支持 TCP、UDP 和 `ping`，只支持 IPv4。依靠广播的功能不能用，例如自动发现打印机，请直接填写地址。
- TCP 总是[加速](#tcp-加速)的，不受配置影响，因此与 `nas` 失联超过 60 秒时会断开。
- `nas` 自己的地址也在网段中，经过它访问 `nas` 时仍受 `nas` 的 `allow` 限制。
- 电脑自己就在这个网段，或在另一个地址相同的局域网中时，自动停用，离开后恢复。电脑上的其他程序（例如 VPN）已经占用这个网段时不会启用，`network route list` 会显示原因。
- 几个成员提供同一个网段时，用 `--through <成员>` 选择一个。它离线时不会自动换成另一个。
- 在 Linux 上以普通用户运行时，`ping` 可能不被允许，取决于系统的 `net.ipv4.ping_group_range`。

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

不改配置也能运行，但只能与同一局域网的节点通信。配置文件是客户端目录中的 `config.toml`，第一次运行时自动写入，[内容](../../deploy/plymesh-client.toml)包括所有设置的说明。修改后重新启动 `run`，或者再运行一次 `service install`：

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

### TCP 加速

`config.toml` 中的 `[accelerate]` 决定本机发起的哪些 TCP 连接要加速，只对经过虚拟网卡、与成员之间的连接有效：

```toml
[accelerate]
default = true        # 没有列出的连接
ssh = false
rdp = false
smb = true
5000-5010 = false     # 也可以写端口
```

- 协议按常用端口识别，不检查内容：

  | 名称 | 端口 | 名称 | 端口 |
  |---|---|---|---|
  | `http` | 80、8000、8080 | `postgres` | 5432 |
  | `https` | 443、8443 | `redis` | 6379 |
  | `ssh` | 22 | `mongodb` | 27017 |
  | `rdp` | 3389 | `sqlserver` | 1433 |
  | `vnc` | 5900–5999 | `smb` | 445、139 |
  | `mysql` | 3306 | `nfs` | 2049 |

- 端口少的一项优先，例如 `1-10000 = false` 加上 `http = true` 时，HTTP 仍会加速。一样多时，写端口的优先于写协议的。
- 只加速个别协议时，写 `default = false`，再列出它们。
- 与对方失联超过 60 秒（例如电脑睡眠），或者任何一方重启客户端时，加速的连接会断开，没有加速的连接之后还能继续。因此 `ssh` 和 `rdp` 没有写时不加速。经 SSH 传大文件时可以打开。
- 对方发起的连接由对方的配置决定。UDP 不受影响。

## 常见问题

先运行 `plymesh-client doctor`。它检查客户端、中继、成员证明、虚拟网卡、路由和名字，对每个问题给出处理办法，没有问题时返回 0。

| 现象 | 原因 |
|---|---|
| `plymesh-client is not running` | 先运行 `plymesh-client run`，并使用同一个用户和目录，或安装[系统服务](#系统服务和虚拟网卡) |
| `the client does not take commands from this user` | 服务只听从安装它的用户和管理员，用 `service install --user <名字>` 重新指定 |
| 名字用不了，`network list` 显示 `names do not work` | 后面是原因。Linux 上通常是没有使用 `systemd-resolved`；公司管理的 Windows 可能由组策略决定。请改用地址 |
| 名字在浏览器中用不了，`ping` 可以 | 浏览器自己加密查询域名（DoH），请在浏览器中关闭，或把 `internal` 设为例外 |
| 连接成员时立即得到“不允许”或“无法到达” | 对方用 `allow` 限制了端口，或对方离线 |
| 连接 Windows 上的某个程序一直没有回应，其他端口正常 | Windows 防火墙可能有阻止这个程序的规则，它优先于放行的规则，通常是第一次询问时选了取消。在“高级安全 Windows Defender 防火墙”的入站规则中删除它 |
| 启用网段时 `needs a virtual interface` | 客户端没有以系统服务运行。只有要访问的一方需要 |
| 网段已经启用，但个别设备没有回应 | 从提供网段的电脑上试试能否访问它。`ping` 不通不一定说明设备不在，有的设备不回应 |
| `network list` 中没有 `interface` | 客户端没有以系统服务运行 |
| `status` 中对方是 `offline` | 对方没有运行，没有添加本机，或两边都没有中继又不在同一局域网。重试的间隔最长为 1 分钟 |
| 加入网络时 `cannot reach the computer that manages the network` | 管理网络的电脑没有运行，邀请码已过期或用过，或者不在同一局域网又没有中继 |
| 加入网络时 `no relay can be used` | 括号中是原因。没有回应时，通常是本机所在的网络或防火墙拦截了中继的端口，请让中继使用 443 端口 |
| 加入网络时 `the clocks … differ` | 两台电脑的时间相差超过 5 分钟，请校准 |
| `invite` 提示中继不接受邀请 | 中继的 `[[network]]` 中没有这个网络的 ID |
| `does not receive files, or not from this computer` | 对方没有运行 `receive`，或 `--from` 中没有本机 |
| 转发的连接立即断开 | 对方没有共享这个名字，没有允许本机，或服务没有运行。原因显示在 `forward` 和 `share` 的输出中 |
