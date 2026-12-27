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

在每台电脑上，用显示的加入 key：

```sh
plymesh-client network join plymesh1…
```

`plymesh-control status` 显示网络和中继的状态，`member list` 显示成员。

地址范围自动选择，也可以用 `network create home --range 10.20.0.0/22` 指定，以后不能修改。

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

## 管理成员

```sh
plymesh-control member rename home laptop work   # 其他成员随后使用新的名字
plymesh-control member remove home laptop
```

- 被移除的电脑立即与在线的成员断开。不在线的成员在下次连上组网程序或任何一个成员时得知，在此之前仍可能接受它。
- 它用过的 key 还有效时，它可以再次加入。移除时会提示是哪个 key。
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

恢复旧的备份时，备份之后加入的成员不会丢失：组网程序从在线的成员得知变化。恢复后请检查 `key list`，备份之后移除的 key 会重新有效。

**目录中有网络的密钥，拿到它的人可以随意加入网络**，请妥善保管。

## 配置

目录中的 `config.toml` 只有端口、代理、日志等，第一次运行时自动写入，[内容](../../deploy/plymesh-control.toml)包括说明。修改后再运行一次 `service install`，或重新启动 `run`。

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
| `status` 中的中继显示 `does not accept the token` 等 | 令牌错误，或中继的 `[[group]]` 中没有这个网络的 ID |
| 加入时 `cannot reach the other computer` | 组网程序没有运行，或者不在同一局域网又没有中继 |
| 加入时 `no relay can be used` | 那台电脑连不上中继，通常是网络或防火墙拦截了中继的端口 |
| 加入时 key 已结束或已经用过 | 用 `key list` 查看，再创建一个 |
