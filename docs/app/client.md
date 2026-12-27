# 使用客户端

Plymesh 客户端把几台电脑组成网络，让它们直接互通，不需要公网 IP。用[安装包](#安装)安装后，任何程序都可以直接用成员的名字或 IP 地址访问它们。

日常使用打开[窗口](#使用窗口)就够了。命令 `plymesh-client` 能做同样的事，还可以：

- 把一台电脑上的 TCP 服务（网页、SSH、远程桌面等）变成另一台电脑上的本地端口
- 传文件，中断后从断点继续
- [用一个码](#用码连接)临时连接另一台电脑，不需要互相添加
- 让其他应用共用这个节点，见[编写使用客户端的应用](local.md)

不想安装或没有管理员权限时，也可以[直接运行程序](#不安装)。

> 协议可能不兼容地修改，请让各台电脑使用同一版本。

## 安装

正式版本的安装包在 [GitHub 的发布页面](https://github.com/plymesh/plymesh/releases)，目前还没有。在此之前请[自行构建](#自行构建)。

| 系统 | 文件 | 安装 |
|---|---|---|
| Windows 10、11（x64） | `.exe` | 双击运行 |
| macOS 12 及更新 | `.pkg` | 双击运行 |
| Debian 11、Ubuntu 20.04 及更新 | `.deb` | `sudo apt install ./plymesh-client-….deb` |
| Fedora、RHEL 8 及更新 | `.rpm` | `sudo dnf install ./plymesh-client-….rpm` |
| 其他 | `.tar.gz`、`.zip` | 只有程序和配置，见[不安装](#不安装) |
| NAS 等，使用 Docker | | 见[在容器中运行](#在容器中运行) |

Linux 上，窗口是单独的包 `plymesh-desktop`，服务器不需要它。请与 `plymesh-client` 一起安装，两者的版本要相同，例如 `sudo apt install ./plymesh-client-….deb ./plymesh-desktop-….deb`。它需要 Debian 12、Ubuntu 22.04、Fedora、openSUSE Tumbleweed 或更新的系统；RHEL 9 和 10 没有它需要的 WebKitGTK，只能使用命令。

安装后，网络已经作为[系统服务](#系统服务和虚拟网卡)运行。从开始菜单、“应用程序”或应用列表打开 Plymesh，[加入网络](#使用窗口)。

- **安装包没有签名，系统会警告。** 请先用同一页面的 `SHA256SUMS` 核对文件，再继续：
  - Windows 显示“Windows 已保护你的电脑”时，点“更多信息”，再点“仍要运行”。
  - macOS 不允许打开时，到“系统设置 → 隐私与安全性”的底部点“仍要打开”。也可以在终端中运行 `sudo installer -pkg plymesh-client-….pkg -target /`。
- **升级**：安装新的版本，密钥、网络和配置都保留。正在进行的连接会中断几秒。窗口开着也可以升级，之后点其中的“重新启动界面”。
- **卸载**：

  | 系统 | 卸载 | 同时删除密钥和网络 |
  |---|---|---|
  | Windows | 在“设置 → 应用”中卸载 | 卸载时会询问 |
  | macOS | 见下 | 再运行 `sudo rm -r "/Library/Application Support/Plymesh"` |
  | Debian、Ubuntu | `sudo apt remove plymesh-client` | `sudo apt purge plymesh-client` |
  | Fedora、RHEL | `sudo dnf remove plymesh-client` | 再运行 `sudo rm -r /var/lib/plymesh` |

  以后还要用同一个身份时，不要删除密钥。要退出网络，请在卸载之前退出。macOS 上先从菜单栏的图标退出界面，再运行：

  ```sh
  /Applications/Plymesh.app/Contents/MacOS/plymesh-desktop --remove-autostart   # 每个用过它的用户
  sudo rm -r /Applications/Plymesh.app
  sudo plymesh-client service uninstall
  ```

### 不安装

端口转发、传文件、供应用使用，以及让别人访问你所在的局域网，都不需要管理员权限和虚拟网卡。让程序一直运行即可：

```sh
plymesh-client run
```

它使用[你自己的目录](#配置)，与系统服务是两个不同的节点。

### 自行构建

这里只有命令行程序，窗口的构建见[仓库首页](../../README.md)。需要 [Rust](https://rustup.rs)：

```sh
cargo build --release -p plymesh-client
sudo target/release/plymesh-client service install   # 可选。Windows：在管理员终端中运行，不需要 sudo
```

Windows 上作为服务运行还需要 [Wintun](https://www.wintun.net/) 的 `wintun.dll`（通常是 `amd64`），与 `plymesh-client.exe` 放在一起再安装。安装包已经包含它。

### 在容器中运行

适合 NAS 和已经使用 Docker 的服务器，需要 Linux 主机。下载 [`client.compose.yaml`](../../deploy/client.compose.yaml)，然后：

```sh
docker compose -f client.compose.yaml up -d
docker compose -f client.compose.yaml exec client plymesh-client network join plymesh1…
```

- 容器没有特权，也没有虚拟网卡。要让其他成员访问这台主机和它所在的局域网，请[提供网段](#访问成员所在的局域网)，只提供主机自己时写它的地址，例如 `192.168.1.10/32`。
- 密钥和网络保存在卷 `state` 中，`docker compose down -v` 会删除它。
- 镜像是 `ghcr.io/plymesh/plymesh-client`，标签与[中继的镜像](relay.md#docker)相同。

## 使用窗口

<img src="images/join.png" width="360" alt="加入网络的窗口"> <img src="images/network.png" width="360" alt="显示成员的窗口">

1. 向网络的管理员索取**加入码**，以 `plymesh1` 开头。它像密码一样，不要发给别人。要自己创建网络，见[管理网络](control.md)，那里把它叫做 key。
2. 粘贴加入码，点“加入”。有的网络要等管理员同意，或在浏览器中登录。等待时可以关闭窗口，有结果时会通知。
3. 在要访问的成员旁边点“复制”，得到它的地址，例如 `nas.home.internal`，用在任何程序中：浏览器、远程桌面、SSH、文件管理器。

窗口中还可以：

- **暂停**：暂时离开网络，这台电脑的地址会保留。
- **不让其他成员连接本机**：关闭“允许其他成员连接本机”。本机仍可以访问别人。加入之前也可以关闭。
- **访问成员所在的局域网**：打开“局域网”中的网段，见[说明](#访问成员所在的局域网)。要提供本机所在的局域网，在“设置”中添加，管理员同意后生效。
- **检查问题**：连不上时，它说明原因和处理办法。

成员旁边的“直连”表示数据直接到达对方；“中继”表示暂时经过中继转发，中继看不到内容；“需要时连接”的成员在访问时自动连接。

关闭窗口后，托盘（macOS 的菜单栏）中的图标仍在，可以从那里复制地址和暂停。**网络由系统服务运行，退出界面不影响它。** GNOME 需要扩展 [AppIndicator](https://extensions.gnome.org/extension/615/appindicator-support/) 才显示图标（Ubuntu 自带），没有时关闭窗口就是退出界面。

Windows 和 macOS 上，界面在登录时自动启动，只显示图标；Linux 上默认不启动。都可以在“设置”中更改。

窗口与命令控制的是同一个服务，可以混合使用。其他用户第一次使用时，窗口会请求管理员的密码，把他们加入允许的用户。

## 用码连接

临时转发端口或传文件，只需要把一个码交给对方。双方都不需要互相添加，客户端没有运行时也可以：

```sh
plymesh-client share --code ssh=22           # 显示 plymesh1…，按 Ctrl+C 后作废
plymesh-client forward 2222 plymesh1… ssh    # 在另一台电脑上，然后 ssh -p 2222 127.0.0.1

plymesh-client receive --code ~/Downloads    # 接收文件
plymesh-client send plymesh1… video.mp4      # 在另一台电脑上
```

- **码相当于密码**，拿到它的人就能使用。它只对显示它的那个命令有效，不能访问这台电脑的其他内容。
- 加上 `--once` 时只允许第一台使用它的电脑，断线后可以重新连接。客户端没有运行时，每个命令都算作另一台电脑。
- 不在同一局域网时，给出码的一方要在[配置](#配置)中写上中继，使用码的一方什么都不需要。中继要允许[访客](relay.md#访客)，默认允许。来自网络、[不用令牌](control.md#中继)的中继不允许成员接待访客，请另外配置中继。
- 客户端没有运行时，命令自己启动一个临时的节点，使用新的密钥和同一个配置文件中的中继，结束后不留下任何内容。中继按白名单接入时，它不在其中，因此不能使用。

端口转发和传文件的其他说明见[下文](#端口转发)。

## 开始

除了[用码连接](#用码连接)，所有命令都通过正在运行的服务或 `run` 完成。三台以上的电脑，或经常增减电脑时，建议[组成网络](#组网)。只有两台时可以直接互相添加，双方**都要**添加对方，否则连不上：

```sh
plymesh-client address                       # 显示本机的地址，发给对方
plymesh-client peer add laptop '<对方的地址>'   # 名字自己取，地址要加引号
plymesh-client status                        # 查看是否已连接
```

地址不是秘密，知道它的人没有被你添加，仍然不能连接。但要确认地址来自本人：添加了谁的地址，就是与谁通信。

不在同一局域网时需要中继，见下文的[配置](#配置)。有了中继，请重新运行 `address`，把包含中继的新地址发给对方，再用同一个名字 `peer add` 一次。两台电脑通常会经中继自动打洞直连，打不通时继续使用中继。

## 组网

网络由[组网程序](control.md) `plymesh-control` 管理，由你自己运行，任何一台经常开着的电脑、NAS 或服务器都可以。它给出加入 key，在每台电脑的[窗口](#使用窗口)中粘贴，或使用命令：

```sh
plymesh-client network join plymesh1…
plymesh-client network list             # 查看成员和连接
plymesh-client network pause            # 暂停，以后用 network resume 恢复
plymesh-client network leave            # 退出网络
```

加入时组网程序必须在线。之后所有成员自动互相连接，不经过它，它不在线时也照常使用。端口转发和传文件直接使用成员的名字，例如 `send nas photo.jpg`。几个网络中有同名的成员时，写成 `nas.home`。

- 名字默认是电脑的主机名，可以用 `--computer <名字>` 指定。重名时自动加上编号。
- 网络的名字由创建者决定。想在本机使用另一个名字时，加入时加上 `--name <名字>`，例如公司的内部域名恰好也是 `home.internal` 时。
- 有的 key 要求先由管理员同意，或在浏览器中登录，这时命令显示说明和网址，并一直等待。按 Ctrl+C 取消后，再次运行同样的命令即可继续。
- 管理员要求提供凭证（例如一次性的令牌）时，加上 `--credential <内容>`。写成 `--credential -` 时从标准输入读取一行，这台电脑上的其他用户因此看不到它。
- 每个成员有一个网络内的 IP 地址，有[虚拟网卡](#系统服务和虚拟网卡)时可以使用。
- 不在同一局域网的电脑需要中继。它由组网程序统一设置，这里不需要配置。
- 应用能否被某个成员访问，仍然要用 `app allow` 允许。
- 超过 32 台电脑的网络中，成员在需要时才互相连接，`network list` 显示 `connects when needed`，10 分钟不用就断开，不影响使用。
- 暂停时本机仍是成员，只是不与其他成员连接，虚拟网卡和路由也撤下。重新启动后仍是暂停，恢复后地址、名字和应用的权限都不变。
- 被移除的电脑立即断开，它的应用权限也被清除。用有效的 key 可以再次加入。

## 系统服务和虚拟网卡

作为系统服务，客户端开机时自动启动，不需要有人登录，每个网络有一块虚拟网卡。安装包已经设置好，其他情况运行 `sudo plymesh-client service install`。之后任何程序都可以直接访问成员：

```sh
ping nas.home.internal                  # <电脑>.<网络>.internal，也可以用 network list 显示的地址
```

两边都有虚拟网卡才能这样访问。TCP 和 UDP 都可以，例如 SSH、网页、远程桌面、游戏。IPv4 和 IPv6 都有。

- **成员可以访问本机的所有端口**，只要服务监听在虚拟网卡或所有地址上。Linux 和 macOS 上系统防火墙的规则仍然有效；Windows 上会自动加一条规则，允许来自这个网络的连接。请只加入你信任的网络，或者限制它。完全不让别人连接本机：

  ```sh
  plymesh-client network incoming deny      # 改回来用 allow
  ```

  加入时就要这样，在 `network join` 后面加上 `--deny-incoming`。只开放几个端口，写在[配置](#配置)中，`allow` 命令不能放宽它：

  ```toml
  [[network]]
  name = "home"
  allow = ["tcp:22", "udp:5000-5010"]   # [] 表示都不允许
  ```

  本机发起的连接不受影响，`ping` 总是可用。用命令限制时，已经建立的 TCP 连接不会断开。其他人连接别的端口时，会立即得到“不允许”。端口转发和传文件不经过虚拟网卡，由各自的命令授权。
- 只有这个网络的地址经过虚拟网卡，只有 `.<网络>.internal` 结尾的名字由客户端回答，不影响其他上网流量和域名。
- 对方离线时，程序会立即得到“无法到达”，不会一直等。
- **TCP 加速**：线路会丢包，或同时有几条线路时，本机发起的 TCP 连接会快很多，例如丢包 1% 时从 2 Mbit/s 提高到 80 Mbit/s。默认除 SSH 和远程桌面以外都加速，可以[按协议或端口选择](#tcp-加速)。对方也要是支持它的版本，否则自动照常传输。
- 本机所在的局域网或另一个程序已经使用相同的地址时，不建立网卡，`network list` 会显示原因。只是暂时来到这样的局域网时，离开后自动恢复；否则请停用另一个程序，或让管理员用另一个 `--range` 重新创建网络。

服务有自己的目录和身份，与你自己运行的 `run` 无关，之前加入的网络需要重新加入。安装它的用户和管理员可以用命令控制它，其他用户只能使用网络。用 `--user <名字>` 指定用户，可以有几个；用 `--add <名字>` 增加一个，原来的不变。能控制它的用户可以加入网络、启用网段，从而决定这台电脑上所有用户的部分流量去哪里，请只指定信任的人。

| 系统 | 程序 | 目录 | 日志 |
|---|---|---|---|
| Linux，需要 systemd | `/usr/bin/plymesh-client`，自行安装时在 `/usr/local/bin` | `/var/lib/plymesh` | `journalctl -u plymesh-client` |
| macOS | `/Library/Application Support/Plymesh/plymesh-client` | 同一目录的 `data` | `data/client.log` |
| Windows | `C:\Program Files\Plymesh\plymesh-client.exe` | 同一目录的 `data` | `data\client.log` |

- [配置](#配置)放进这个目录，再运行一次 `service install` 生效。
- 没有使用安装包时，用新版本的程序再运行一次 `service install` 就是升级，目录中的内容和允许的用户不变。
- `service uninstall` 停止并移除服务，保留目录和程序。Linux 上还保留服务使用的系统用户 `plymesh-client`，因为目录属于它。
- Linux 上，名字需要 `systemd-resolved` 和 polkit 0.106 以上。没有时仍可以用地址访问，`network list` 会显示原因。

没有 systemd 的 Linux 可以用 root 运行 `plymesh-client run --interfaces`，由系统自己的方式保持运行。

## 访问成员所在的局域网

一个成员可以让其他成员访问它所在局域网中的设备，例如打印机、路由器和 NAS，这些设备不需要安装客户端。假设 `nas` 在家里，网段是 `192.168.1.0/24`：

```sh
plymesh-client network route advertise 192.168.1.0/24    # 1. 在 nas 上：提供这个网段
plymesh-control route approve home nas 192.168.1.0/24    # 2. 由组网程序的管理员批准
plymesh-client network route use 192.168.1.0/24          # 3. 在要访问的电脑上：启用
plymesh-client network route list                        # 查看状态
```

之后直接使用设备原来的地址，例如 `http://192.168.1.10`。

- `nas` 不需要管理员权限和虚拟网卡，也不需要修改路由器或打开系统的转发，用 `plymesh-client run` 运行即可，包括在容器中。要访问的电脑需要[虚拟网卡](#系统服务和虚拟网卡)。
- **批准之后，所有成员都可以启用它，访问这个网段的所有设备和端口。** 只提供一台设备时写成 `192.168.1.10/32`。设备看到的是 `nas` 的地址，分不清是哪个成员。
- 每一步都可以加 `--stop` 撤销，正在进行的连接随之断开。提供的一方撤销后，要再次提供，需要重新批准。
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
- 收到后检查整个文件的哈希。不会覆盖已有的文件，重名时自动改名。以 `.` 开头的名字改为以 `_` 开头，因为有的程序会自动执行这样的文件。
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
| `networks/` | 加入的网络和本机的成员证明 |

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

## 与防火墙和其他 VPN 一起使用

**防火墙。** 通常不需要设置，也不需要在路由器上做端口映射。

- 连接是向外建立的，因此只需要允许向外的连接：中继的端口（通常是 443）的 UDP 或 TCP，以及直连使用的其他 UDP 端口。后者被拦截时，数据经中继传输。
- 没有中继、只在局域网内使用时，两台电脑中至少一台要能被连到。Windows 上已自动放行。Linux 上打开了防火墙时，在配置中固定端口，例如 `port = 41000`，再放行它：`sudo ufw allow 41000/udp`。组网程序所在的电脑[也是如此](control.md#防火墙)。
- 其他成员访问本机的服务时，Linux 和 macOS 上还要通过系统防火墙。例如用 ufw 允许网络 `home` 的成员访问所有端口：`sudo ufw allow in on pm-home`。网卡的名字见 `network list`。
- Windows 上安装了其他安全软件时，它可能另有防火墙，需要在其中允许 Plymesh。

**其他 VPN。** Plymesh 只接管自己网络的地址和 `.<网络>.internal` 的名字，不改变默认路由和 DNS 服务器，可以与 Tailscale、WireGuard、公司 VPN 同时运行。

- 地址范围从 `10.0.0.0/8` 中随机选择，很少与其他网络重复。重复时不建立网卡，`doctor` 会指出。
- VPN 接管所有流量时，Plymesh 的数据也从 VPN 经过。这时往往不能直连，只能经中继，速度取决于 VPN。VPN 可以排除程序时，请排除 `plymesh-client`。
- 有的 VPN 会阻止局域网和自己以外的一切连接（常称为 kill switch 或“禁止局域网访问”），这时网络不能用。
- VPN 接管所有域名的查询时，成员的名字可能用不了，请改用地址。

## 常见问题

先运行 `plymesh-client doctor`。它检查客户端、中继、成员证明、虚拟网卡、路由和名字，对每个问题给出处理办法，没有问题时返回 0。

| 现象 | 原因 |
|---|---|
| `plymesh-client is not running` | 先[安装](#安装)，或运行 `plymesh-client run`，并使用同一个用户和目录 |
| `the client does not take commands from this user` | 服务只听从安装它的用户和管理员，用 `service install --user <名字>` 重新指定 |
| 安装后找不到命令 `plymesh-client` | 打开一个新的终端 |
| 名字用不了，`network list` 显示 `names do not work` | 后面是原因。Linux 上通常是没有使用 `systemd-resolved`；公司管理的 Windows 可能由组策略决定。请改用地址 |
| 名字在浏览器中用不了，`ping` 可以 | 浏览器自己加密查询域名（DoH），请在浏览器中关闭，或把 `internal` 设为例外 |
| 连接成员时立即得到“不允许”或“无法到达” | 对方用 `allow` 限制了端口，或对方离线 |
| 连接 Windows 上的某个程序一直没有回应，其他端口正常 | Windows 防火墙可能有阻止这个程序的规则，它优先于放行的规则，通常是第一次询问时选了取消。在“高级安全 Windows Defender 防火墙”的入站规则中删除它 |
| 启用网段时 `needs a virtual interface` | 客户端没有以系统服务运行。只有要访问的一方需要 |
| 网段已经启用，但个别设备没有回应 | 从提供网段的电脑上试试能否访问它。`ping` 不通不一定说明设备不在，有的设备不回应 |
| `network list` 中没有 `interface` | 客户端没有以系统服务运行 |
| `status` 中对方是 `offline` | 对方没有运行，没有添加本机，或两边都没有中继又不在同一局域网。重试的间隔最长为 1 分钟 |
| `cannot reach the other computer` | 给出码的电脑或命令没有运行，码已过期，或者不在同一局域网又没有中继 |
| `the code has ended, or another computer has used it already` | 请对方再给一个码 |
| `no relay can be used` | 中继没有回应，通常是本机所在的网络或防火墙拦截了中继的端口，请让中继使用 443 端口 |
| 加入网络时 `the clocks … differ` | 本机与组网程序的时间相差超过 5 分钟，请校准 |
| `cannot reach the program that manages it` | 组网程序没有运行，或中继不能用。成员之间不受影响，但得不到变化，证明也不能续期 |
| `relay … does not let others come to this computer` | 中继不允许[访客](relay.md#访客)，或只凭网络的通行证接入 |
| `does not receive files, or not from this computer` | 对方没有运行 `receive`，或 `--from` 中没有本机 |
| 转发的连接立即断开 | 对方没有共享这个名字，没有允许本机，或服务没有运行。原因显示在 `forward` 和 `share` 的输出中 |
