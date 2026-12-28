# 管理网络

`plymesh-control` 是组网程序：持有网络的密钥，决定哪些电脑可以加入，分配名字和地址，并把变化告诉所有成员。它由你自己运行，每台电脑上使用[客户端](client.md)加入。

- **数据不经过它。**成员之间直接连接，或经[中继](relay.md)转发。它不在线时，成员照常互相连接，包括重启之后；只是不能加入和移除成员、修改设置。
- 它不是网络的成员。同一台电脑也要加入网络时，另外安装客户端。
- 一个组网程序可以管理几个网络。

> 协议可能不兼容地修改，请让它与各台电脑使用同一版本。

## 安装

放在一台经常开着的电脑、NAS 或服务器上。它不需要公网 IP 和端口映射，但不在同一局域网的电脑要加入时，需要一个[中继](#中继)。

| 系统 | 文件 | 安装 |
|---|---|---|
| Debian 11、Ubuntu 20.04 及更新 | `.deb` | `sudo apt install ./plymesh-control-….deb` |
| Fedora、RHEL 8 及更新 | `.rpm` | `sudo dnf install ./plymesh-control-….rpm` |
| Windows 10、11（x64） | `plymesh-control-….exe` | 双击运行 |
| macOS 12 及更新 | `plymesh-control-….pkg` | 双击运行 |
| 其他 | `.tar.gz`、`.zip` | 只有程序，运行 `plymesh-control run` |
| NAS 等，使用 Docker | | [见下文](#docker) |

安装包目前还没有正式版本，请先自行构建：

```sh
cargo build --release -p plymesh-control
sudo target/release/plymesh-control service install   # 可选。Windows：在管理员终端中运行，不需要 sudo
```

安装包把它设为系统服务，开机时自动启动。未签名的警告、升级和指定可以控制它的用户，都与[客户端](client.md#安装)相同。

| 系统 | 服务的目录 | 日志 | 卸载 |
|---|---|---|---|
| Linux，需要 systemd | `/var/lib/plymesh-control` | `journalctl -u plymesh-control` | `sudo apt remove plymesh-control` 或 `sudo dnf remove plymesh-control` |
| macOS | `/Library/Application Support/Plymesh Control/data` | 目录中的 `control.log` | `sudo plymesh-control service uninstall` |
| Windows | `C:\Program Files\Plymesh Control\data` | 目录中的 `control.log` | 在“设置 → 应用”中卸载 |

卸载时保留目录。**目录中有网络的密钥，删除后再也不能管理这些网络**，`apt purge` 会删除它。

### Docker

需要 Linux 主机。下载 [`control.compose.yaml`](../../deploy/control.compose.yaml)，然后：

```sh
docker compose -f control.compose.yaml up -d
docker compose -f control.compose.yaml exec control plymesh-control network create home
```

密钥和网络保存在卷 `state` 中，`docker compose down -v` 会删除它。镜像是 `ghcr.io/plymesh/plymesh-control`，标签与[中继的镜像](relay.md#docker)相同。

## 开始

```sh
plymesh-control network create home                              # 名字用小写字母、数字和 -
plymesh-control relay add home pm1…@relay.example.com:443 --token …   # 只在同一局域网内使用时不需要
plymesh-control key create home                                  # 显示 plymesh1…
```

在每台电脑上，用显示的加入 key（客户端的窗口中叫“加入码”，粘贴即可）：

```sh
plymesh-client network join plymesh1…
```

`plymesh-control status` 显示网络和中继的状态，`member list` 显示成员。

地址范围自动选择，也可以用 `network create home --range 10.20.0.0/22` 指定，以后不能修改。

上面和下面的命令，都可以改在[网页](#管理网页)上完成。

## 管理网页

设置密码之后，就可以在浏览器中管理网络，包括手机：

```sh
plymesh-control web password     # 输入两次密码；直接按回车时生成一个并显示
plymesh-control web              # 显示网址和状态
plymesh-control web off          # 删除密码，关闭网页，所有登录失效
```

默认只有这台电脑能打开：<http://127.0.0.1:41080/>。**没有设置密码时，没有网页，也不监听任何端口。**

在 Docker 中：`docker compose -f control.compose.yaml exec control plymesh-control web password`。

### 从其他电脑和手机打开

程序只负责监听，在哪里监听由你决定。在 [`config.toml`](#配置) 中写上，然后重新启动：

```toml
[web]
listen = ["0.0.0.0:41080", "[::]:41080"]     # 这台电脑的所有地址
```

| 从哪里打开 | 怎样做 |
|---|---|
| 网络中的其他成员（推荐） | 组网程序所在的电脑也用[客户端](client.md)加入网络，然后打开 `http://<它的名字>.home.internal:41080/`。Plymesh 已加密，不需要证书。被邀请的成员也能看到登录页，但没有密码就不能进入。只想让他们打开时，把 `listen` 写成它在网络中的地址，例如 `["10.20.0.2:41080"]` |
| 同一局域网 | 打开 `http://192.168.1.5:41080/`。没有 HTTPS，同一局域网中的人可能看到密码 |
| 互联网 | 保持默认的 `127.0.0.1`，由 nginx、Caddy 等提供 HTTPS，见下文 |

系统的防火墙打开时，还要放行 TCP 41080。Windows 上安装时已放行这个程序。

### 使用 nginx 或 Caddy

Caddy 自动申请证书：

```caddyfile
control.example.com {
    reverse_proxy 127.0.0.1:41080
}
```

nginx：

```nginx
server {
    listen 443 ssl;
    server_name control.example.com;
    ssl_certificate     /etc/ssl/control.example.com.pem;
    ssl_certificate_key /etc/ssl/control.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:41080;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

然后在 `config.toml` 中写上它的地址，也可以是一个范围，例如 `172.16.0.0/12`：

```toml
[web]
proxies = ["127.0.0.1"]
```

不写时，所有访问者看起来都来自同一个地址：一个人猜错密码，其他人也要等待。只写你自己的反向代理，因为程序会相信它说的地址。范围里也不要包含访问者自己的地址，否则他们会被当作代理，不再分开计算。

也可以放在子目录下，页面不需要其他设置。但同一网站的其他页面能读到浏览器保存的登录状态，因此最好使用单独的域名：

```nginx
location /plymesh/ {
    proxy_pass http://127.0.0.1:41080/;          # 最后的 / 不能少
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
}
```

```caddyfile
example.com {
    redir /plymesh /plymesh/
    handle_path /plymesh/* {
        reverse_proxy 127.0.0.1:41080
    }
}
```

### 密码和登录

- 只有一个密码，知道它的人可以管理所有网络。至少 12 个字符。
- 关闭网页一小时后，或登录 12 小时后，要重新登录。选择“记住这个浏览器”后是 30 天。
- 同一个地址输错 5 次后，要等 1 分钟，以后每次加倍，最多 15 分钟。已登录的浏览器不受影响。
- 忘记密码时，用 `web password` 重新设置，所有浏览器都要重新登录。
- 网页不能修改 `config.toml`，也不能导出网络的密钥。

### 操作记录

谁在什么时候做了什么，在网页的“记录”中，或者用命令查看：

```sh
plymesh-control events           # 最近 50 条，时间为 UTC
plymesh-control events 500
```

其中有命令和网页的操作、成员的加入和离开、登录和错误的密码，没有任何 key、令牌和密码。它保存在目录的 `events.jsonl` 中，满 1 MiB 后换新文件，保留一个旧的。能修改目录的人也能修改它。

## 谁可以加入

加入 key 决定谁可以加入。可以同时有几个，各自移除：

```sh
plymesh-control key create home                  # 固定 key：一直有效，任意多台电脑都可以用
plymesh-control key create home --hours 24       # 24 小时后失效
plymesh-control key create home --once           # 只能用于一台电脑
plymesh-control key create home --approve        # 每台电脑都要你同意

plymesh-control key list
plymesh-control key remove home <key 的编号>      # 不能再用它加入，已加入的电脑不受影响
```

- **key 相当于密码**，拿到它的人就能加入网络。它只在创建时显示一次。长期使用的 key 泄露后，移除它，再创建一个。
- 几个选项可以一起使用。
- 用 `--approve` 的 key 时，`plymesh-client` 会一直等待，直到你决定：

  ```sh
  plymesh-control member list                    # 最后几行是等待的电脑
  plymesh-control member approve home laptop
  plymesh-control member refuse home laptop
  ```

  名字是对方自己写的，不能证明它是谁。有疑问时，请核对显示的 ID 与那台电脑上 `plymesh-client address` 开头的内容。

### 由自己的服务决定

已有账号系统时，让组网程序询问你的 HTTP 服务，由它决定每台电脑能否加入。服务用任何语言编写，不会得到网络的密钥。

在组网程序的 [`config.toml`](#配置) 中写上它，重新启动，然后创建使用它的 key：

```toml
[[auth]]
name = "login"
url = "https://auth.example.com/plymesh"      # 只有本机的服务可以用 http
secret = "…"                                  # 用于签名，至少 32 字节，例如 openssl rand -hex 32
```

```sh
plymesh-control key create home --auth login
```

这样的 key 只用来找到网络，单独拿到它不能加入，因此可以发给所有同事。它可以与 `--hours`、`--once` 一起使用。同一个网络也可以有其他 key，其中任何一个都能加入。

组网程序用 `POST` 发送 JSON：

```json
{
  "version": 1,
  "event": "join",
  "network": "home",
  "node": "pm1…",
  "computer": "laptop",
  "credential": "…"
}
```

| 事件 | 何时 | 内容 |
|---|---|---|
| `join` | 电脑要加入 | `computer` 是对方自己写的名字。`credential` 是用户用 `--credential` 提供的内容，没有时省略 |
| `renew` | 有效期过去三分之二，不论它是否在线 | `node`，以及你之前回答的 `user` |
| `check` | 创建 key 时 | 只检查服务能否使用，不看回答 |

服务用状态 200 回答下面三种之一：

```json
{ "allow": true, "user": "tao", "name": "tao-laptop", "valid_seconds": 86400 }
{ "allow": false, "reason": "账号已停用" }
{ "wait": true, "url": "https://auth.example.com/login/…", "text": "请登录" }
```

| 字段 | 含义 |
|---|---|
| `user` | 可选。是谁，显示在 `member list` 中 |
| `name` | 可选。电脑在网络中的名字，代替它自己写的。重名时加上编号 |
| `valid_seconds` | 多久之内不再询问，60 秒到 180 天，默认一天。离职等情况最多延迟这么久 |
| `reason` | 显示给要加入的用户 |
| `url`、`text` | 用户要做什么，由客户端显示。之后每 3 秒用同样的内容再问一次，直到得到另外两种回答，最多一小时 |

- **检查签名**：请求头 `Plymesh-Signature` 是 `HMAC-SHA256(secret, 时间戳 || 内容)` 的十六进制，时间戳在 `Plymesh-Timestamp` 中，单位为秒。请拒绝签名错误或时间相差超过一分钟的请求，否则任何人都能冒充组网程序。
- `node` 已经过验证，不能伪造。请让一次性的凭证只对第一个使用它的 `node` 有效，并允许它重复询问，因为回答可能没有送到。
- **登录页面要显示电脑的名字和 `node` 的开头**，并提醒用户只在自己发起时才继续。否则有人可以把自己的登录网址发给同事，用同事的账号加入。
- **拒绝只能用 `"allow": false`**。对 `renew` 这样回答，成员立即被移除，以后要重新加入；原因在它再次加入时才显示。对 `renew` 不需要回答等待，这样的回答只会让组网程序一分钟后再问。
- **服务中断时**（没有回应、证书错误、状态不是 200 或回答有误），已加入的电脑不受影响，要加入的电脑继续等待。中断很久时，成员用到证明失效为止，即 60 到 180 天。从配置中删除 `[[auth]]` 也算中断；不再需要服务时，请让成员用另一个 key 再加入一次，名字和地址不变。
- 请忽略不认识的字段，对不认识的 `event` 回答 200 和 `{}`，以后的版本可能增加。
- `timeout_ms` 默认 3000，最多 5000。服务的证书必须由系统信任的机构签发；使用自己的机构时，把它加入系统的证书，或用环境变量 `SSL_CERT_FILE` 指定。
- `plymesh-control status` 显示服务有什么问题，被拒绝的电脑和原因在日志中。

[`examples/access-login`](../../examples/access-login/service.py) 是一个完整的服务，用 Python 编写，在网页上用用户名和密码登录。

## 管理成员

```sh
plymesh-control member rename home laptop work   # 其他成员随后使用新的名字
plymesh-control member remove home laptop
```

- 被移除的电脑立即与在线的成员断开。不在线的成员在下次连上组网程序或任何一个成员时得知，在此之前仍可能接受它。
- 离开或被移除的电脑在 90 天内重新加入时，得到原来的地址和名字。网段快用完时，先收回最早离开的。
- 它用过的 key 还有效时，它可以再次加入。移除时会提示是哪个 key。由自己的服务决定的 key，还要服务同意。
- 成员证明的有效期是 180 天，自动续期。组网程序连续关闭不超过 60 天，就没有影响。

### 成员所在的局域网

成员可以[提供它所在的局域网](client.md#访问成员所在的局域网)，你批准之后，所有成员都可以启用：

```sh
plymesh-control route list
plymesh-control route approve home nas 192.168.1.0/24
plymesh-control route approve home nas 192.168.1.0/24 --stop
```

成员停止提供后，批准随之失效。

## 中继

不在同一局域网的电脑需要[中继](relay.md)，包括加入的时候。在这里添加后，所有成员自动使用，不需要分别配置：

```sh
plymesh-control relay add home pm1…@relay.example.com:443 --token …
plymesh-control relay remove home relay.example.com:443
```

| 接入方式 | 中继的配置 | 添加时 |
|---|---|---|
| 令牌 | 不需要改动 | 加上 `--token`。令牌发给所有成员，他们离开后仍知道它 |
| 按网络 | `[[group]] issuer = "<网络的 ID>"` | 不写 `--token`。成员离开后不能再使用中继 |

- 最多 8 个。有两个时，其中一个停止不影响使用。
- 加入 key 中有当时的中继。**更换所有中继后，以前的 key 不能再用**，请重新创建。
- 更换中继时，先添加新的，等成员得知后再移除旧的。还有成员只知道旧的时，程序会列出它们并拒绝移除；用 `--force` 仍然移除后，这些成员可能需要重新加入。

## 备份和迁移

停止程序后复制它的整个目录，就是备份。放到另一台电脑的同一位置再启动，即可接着管理。只能有一处在运行。

恢复旧的备份时，备份之后加入的成员不会丢失：组网程序从在线的成员得知变化。恢复后请检查 `key list`，备份之后移除的 key 会重新有效。备份之后经[自己的服务](#由自己的服务决定)加入的成员，不会再询问服务，请让它们重新加入。

**目录中有网络的密钥，拿到它的人可以随意加入网络**，请妥善保管。

## 配置

目录中的 `config.toml` 只有端口、代理、日志、网页的监听地址和自己的服务，第一次运行时自动写入，[内容](../../deploy/plymesh-control.toml)包括说明。修改后再运行一次 `service install`，或重新启动 `run`。

自己运行 `plymesh-control run` 时，目录是：

| 系统 | 目录 |
|---|---|
| Linux | `~/.config/plymesh-control` |
| macOS | `~/Library/Application Support/Plymesh Control` |
| Windows | `%LOCALAPPDATA%\Plymesh Control` |

用环境变量 `PLYMESH_DIR` 或 `--dir <目录>` 换成其他目录。

### 防火墙

有中继时，不需要开放任何端口。只在局域网内使用、又打开了防火墙时，固定端口并放行它：在配置中写 `port = 41001`，然后例如 `sudo ufw allow 41001/udp`。Windows 上已自动放行。

## 常见问题

| 现象 | 原因 |
|---|---|
| `plymesh-control is not running` | 先[安装](#安装)，或运行 `plymesh-control run`，并使用同一个用户和目录 |
| 浏览器打不开网页 | 用 `plymesh-control web` 查看是否设置了密码、监听哪些地址，以及监听失败的原因 |
| `status` 中的中继显示 `does not accept the token` 等 | 令牌错误，或中继的 `[[group]]` 中没有这个网络的 ID |
| 加入时 `cannot reach the other computer` | 组网程序没有运行，或者不在同一局域网又没有中继 |
| 加入时 `no relay can be used` | 那台电脑连不上中继，通常是网络或防火墙拦截了中继的端口 |
| 加入时一直显示 `the service that decides who can join does not answer` | [自己的服务](#由自己的服务决定)不能使用，原因见 `plymesh-control status`。`status 403` 通常是两边的 `secret` 不同 |
| 加入时 key 已结束或已经用过 | 用 `key list` 查看，再创建一个 |
