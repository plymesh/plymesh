# 使用 SDK

`plymesh` 让两个程序凭公钥互相连接，不需要知道对方的网络地址，也不需要管理员权限。运行在 [Tokio](https://tokio.rs) 之上。

> 尚未发布到 crates.io，接口和协议都可能不兼容地修改，协议也未经过独立的安全评审。

```toml
[dependencies]
plymesh = { git = "https://github.com/plymesh/plymesh" }
tokio = { version = "1", features = ["full"] }
```

## 概念

- **节点**：每个 `Endpoint` 是一个节点，用 `SecretKey` 证明身份，用 `NodeId` 称呼。
- **中继**：节点之间不能直接通信时，由中继转发加密的数据。自建方法见[自建中继](../app/relay.md)。
- **`NodeAddr`**：连接一个节点所需的全部信息，即 `NodeId`、它所在的中继和可直接访问的地址。可以转成文本发给别人。
- **应用协议**：一个字节串，例如 `b"my-app/1"`。双方相同才能连接，不兼容的版本请使用不同的名称。

节点先经中继连通，再自动尝试直连：同一局域网内直接通信，多数家用路由器后的节点也能打洞成功。打不通时继续使用中继。直连中断时自动退回中继，已打开的流不受影响。

## 等待连接

```rust,no_run
use plymesh::{Access, Endpoint, SecretKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

# async fn run() -> Result<(), Box<dyn std::error::Error>> {
let endpoint = Endpoint::builder()
    .key(SecretKey::generate()?)
    .protocol(b"my-app/1")
    .relay("pm1…@relay.example.com:443".parse()?, Access::Token("…".into()))
    .start()?;

endpoint.online().await?;                 // 等到连上中继
println!("{}", endpoint.addr());          // 把它交给对方

while let Some(connection) = endpoint.accept().await {
    tokio::spawn(async move {
        println!("{} 已连接", connection.peer());
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let mut request = Vec::new();
            recv.read_to_end(&mut request).await?;
            send.write_all(b"ok").await?;
            send.finish()?;
        }
        Ok::<_, std::io::Error>(())
    });
}
# Ok(())
# }
```

`SecretKey` 决定 `NodeId`，应保存下来（`to_string()` 和 `parse()`），并像密码一样保密。不设置 `key` 时每次都使用新的身份，只适合主动连接的一方。

## 发起连接

```rust,no_run
use plymesh::{Endpoint, NodeAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

# async fn run(text: &str) -> Result<(), Box<dyn std::error::Error>> {
let endpoint = Endpoint::builder().start()?;
let addr: NodeAddr = text.parse()?;
let connection = endpoint.connect(addr, b"my-app/1").await?;

let (mut send, mut recv) = connection.open_bi().await?;
send.write_all(b"hello").await?;
send.finish()?;                           // 之后对方才能读到结尾

let mut answer = Vec::new();
recv.read_to_end(&mut answer).await?;
endpoint.close().await;
# Ok(())
# }
```

连接建立后，对方的 `NodeId` 已经过验证。`connect` 最多等待 15 秒；对方不在线、不支持该协议和拒绝连接都表现为 `TimedOut`。

对方所在的中继如果需要令牌或成员证明，本节点也要用 `relay(...)` 配置同一个中继。

每对节点在每个应用协议上只有一个连接。双方同时发起时会合并成一个；已经连接时，`connect` 返回现有的连接。

## 流和数据报

| | 流 | 数据报 |
|---|---|---|
| 接口 | `open_bi`、`accept_bi` | `send_datagram`、`read_datagram` |
| 到达 | 完整、有序 | 可能丢失或乱序 |
| 大小 | 不限 | 不超过 `MAX_DATAGRAM` |
| 适合 | 文件、请求和回应 | 语音、画面、游戏状态 |

- 流是双向的，两个方向各自结束。打开流几乎没有成本，建议每个请求使用一个流，互不阻塞。
- 对方在收到第一个字节后才知道有新的流。先打开流、却等待对方先发数据，会一直等下去。
- 写完后调用 `finish()`（或 `shutdown()`）。没有结束就丢弃 `SendStream` 等于放弃这个流，对方会读到错误，并可能丢失尚未读取的数据。
- `finish()` 只表示不再写入。`delivered()` 等到对方的 `Endpoint` 全部收到为止，但对方的程序未必已经处理。需要确认处理结果时，请让对方回应一条消息。
- 接收方不读取时，发送方最终会停下等待，不会无限占用内存。不再需要数据时丢弃 `RecvStream`，或用 `stop(code)` 告诉对方原因。
- 发送数据报从不等待。积压超过 1024 个时丢弃最旧的，接收一侧同样如此。

## 关闭

- 丢弃 `Connection` 的全部副本和它的流后，连接自动关闭；已经 `finish()` 的流会先送达，最多等 30 秒。
- `Connection::close(code)` 立即关闭，未送达的数据丢失。`0xff00` 及以上的代码保留给传输层。
- 程序退出前请调用 `Endpoint::close().await`，否则对方要等到超时（默认 60 秒）才知道连接已断开。

短暂断网或中继重启不会断开连接，恢复后继续传输，只要没有超过超时时间。

## 中继的接入方式

| `Access` | 用于 |
|---|---|
| `Listed` | 公开的中继，或本节点在其白名单中 |
| `Token(…)` | 中继管理员发放的令牌 |
| `Certificate(…)` | 网络管理员签发的成员证明，只能与同一网络的节点互通 |

对同一个中继可以多次调用 `relay`，同时使用几种方式；也可以配置多个中继。

节点依次尝试 UDP、TCP 和 WebSocket（外观与 HTTPS 相同），用最先成功的一种。使用后两种时会定期尝试 UDP，可用后切换回去，连接不中断。为了在限制严格的网络中也能使用：

- 中继最好使用默认的 443 端口，见[自建中继](../app/relay.md#接入方式)。
- 中继地址最好写域名而不是 IP，有些网络只放行带域名的 TLS 连接。
- 必须经过 HTTP 代理才能上网时，见下一节。

中继拒绝时，`online()` 返回 `RelayRefused`，同时继续在后台重试。

### HTTP 代理

有些公司网络必须经过代理才能访问外部。默认不使用代理，需要由程序设置：

```rust
use plymesh::{Endpoint, Proxy};

fn with_proxy() -> Result<plymesh::Builder, plymesh::InvalidAddr> {
    // 读取环境变量 https_proxy 或 HTTPS_PROXY，没有时不使用代理。
    // 也可以直接指定："http://用户名:密码@proxy.example.com:3128".parse::<Proxy>()?
    Ok(Endpoint::builder().proxy(Proxy::from_env()?))
}
```

- 代理只是多一种连接中继的方式，在 UDP 和 TCP 都没有回应时才会用到。它不会隐藏本机的地址，也不用于节点之间的直连，因此只能经中继通信。
- 本机解析不了中继的域名时，由代理解析。
- 代理必须允许 `CONNECT` 到中继的端口，多数代理只允许 443。
- 支持不需要登录的代理，以及用户名和密码（Basic）。不支持 NTLM、Kerberos、SOCKS，以及本身使用 HTTPS 的代理（`https://`）。
- 不会读取操作系统或浏览器中的代理设置，`NO_PROXY` 也不起作用。
- 密码错误时与中继不可达的表现相同：`online()` 一直等待。

## 直连

- `Connection::route()` 显示当前的路径：`Direct`（UDP）、`DirectTcp` 或 `Relay`。它随时可能改变。
- `Endpoint::addr()` 含有本机的局域网地址和中继看到的地址，因此同一局域网内不需要中继也能连接。地址会变化，长期保存请只用 `NodeId` 和中继。
- 双方都在对称 NAT（部分运营商和公司网络）之后时，通常无法打洞。
- **连接建立后，双方会得知对方的 IP 地址。**不希望这样时使用 `relay_only()`，此时所有数据都经过中继。
- 网络屏蔽 UDP 时通常只能经过中继。如果某个节点能被直接访问（例如有公网 IP），可以让它用 `listen_tcp(地址)` 接受 TCP 直连。TCP 只在 UDP 直连不成功时使用。

## 多个网络接口

电脑同时接着有线网和 Wi-Fi 时，节点在每个物理接口上各找一条路径。数据少时只走延迟最低的一条，装不下时同时使用几条，见[同时使用几条路径](#同时使用几条路径)。某个接口断开后，立即改用其余的，已打开的流不受影响。

```rust
fn show(connection: &plymesh::Connection) {
    for path in connection.paths() {
        // 控制信息和少量数据走这一条。
        let mark = if path.in_use { "*" } else { " " };
        println!(
            "{mark} {:?} 接口 {:?} 往返 {:?} 丢包 {}/{}",
            path.route, path.interface, path.round_trip_time, path.lost_packets, path.sent_packets,
        );
    }
}
```

- 不需要管理员权限，也不需要配置。接口增减时自动调整。
- 只有一个接口时由系统选择，`interface` 为 `None`。TCP 也总是由系统选择。
- 默认路由经过 VPN 时，只使用系统选择的接口，不会绕过 VPN。目的地址只有经 VPN 才能到达时同样如此。
- 备用路径也会产生少量流量。如果某个接口按流量计费，可以用 `single_interface()` 关闭这项功能，或者用 `bind(地址)` 指定接口。只想限制它的用量时，见下一节。
- Linux 5.7 以前的内核不允许普通程序绑定接口，数据可能仍从默认接口发出。

## 同时使用几条路径

默认情况下，一条直连路径装不下时会同时使用其他直连路径，速度可以相加；只有没有直连时才经过中继。几条路径共用同一条宽带时，相加没有好处，节点在传输 10 秒后开始检查，发现后只用其中一条。

需要自己决定数据走哪里时，设置 `Policy`。它由线路和档位组成：线路是满足条件的一组路径，档位决定从多高的速率起使用哪些线路。

```rust
use plymesh::{Endpoint, InvalidPolicy, Line, NodeId, Policy, Tier};

fn policy(hk: NodeId) -> Policy {
    Policy::new()
        .line("wired", Line::direct().interface("en0"))
        .line("mobile", Line::direct().interface("en5").max_mbit(20.0))
        .line("hk", Line::through(hk))
        .tiers([
            // 低于 50 Mbit/s 时只走有线；从 50 起加上手机；有线和手机都装满时，再加上中继。
            Tier::fastest(["wired"]),
            Tier::overflow(["wired", "mobile", "hk"]).from_mbit(50.0),
        ])
}

fn apply(endpoint: &Endpoint, hk: NodeId) -> Result<(), InvalidPolicy> {
    endpoint.set_policy(&policy(hk))    // 随时可以修改，连接不会中断
}
```

| 方式 | 行为 |
|---|---|
| `Tier::fastest` | 只用其中延迟最低的一条路径 |
| `Tier::overflow` | 先用写在前面的线路，装不下的部分才用后面的 |
| `Tier::aggregate` | 数据多时同时使用，各自能传多少就传多少 |

- 内置三条线路：`direct`、`relay`、`all`。
- 所选线路都不通时，改用其他可用的路径。不希望这样时加上 `.or_wait()`，数据会等到线路恢复。
- `Policy::deny(["relay"])` 绝不让应用数据经过这些线路。与中继的连接仍然保留，用于找到对方和打洞。
- `Line::through` 指定的中继必须是本节点配置的，或写在对方地址中的，并且对方也在那里。
- `interface` 只能用于直连，`*` 代表任意字符。接口暂时不存在不算错误。
- `max_mbit` 限制本节点在这条线路上的发送速率，所有使用同一个策略的连接合计。
- `Builder::policy` 设置初始策略，`Connection::set_policy` 只改变一个连接。

容易误解的地方：

- **策略只管自己发出的数据。**想控制下载走哪里，要在对方设置。
- **档位的起点必须低于前一档能达到的速率。**有线只有 30 Mbit/s 时，永远到不了 50，后面的线路就不会加入。`Connection::traffic()` 中的 `is_full` 会提示这种情况，此时应改用 `overflow`。

`Connection::traffic()` 返回当前的档位、每条线路的速率，以及最近一次切换的原因。

## 限制谁能连接

默认接受任何知道地址的节点。请用 `filter` 限制，或在 `accept` 之后检查 `peer()`：

```rust
use plymesh::{Endpoint, NodeId};

fn only(friend: NodeId) -> plymesh::Builder {
    Endpoint::builder().protocol(b"my-app/1").filter(move |node, _protocol| *node == friend)
}
```

`filter` 必须很快返回，也**不能调用同一个 `Endpoint` 或其连接的方法**，否则会死锁。

## 只凭 `NodeId` 连接

`connect` 也接受 `NodeId`。此时先通过 `lookup` 查询地址；没有配置或查不到时，在自己的中继上寻找对方。`Lookup` 可以自行实现，例如查询数据库或读取配置文件：

```rust
use std::collections::HashMap;
use plymesh::{Lookup, LookupFuture, NodeAddr, NodeId};

struct Known(HashMap<NodeId, NodeAddr>);

impl Lookup for Known {
    fn lookup(&self, node: NodeId) -> LookupFuture<'_> {
        Box::pin(async move { self.0.get(&node).cloned() })
    }
}
```

查询结果不必可信：错误的地址最多导致连接失败，不会连到别的节点。

## 调整限额

`settings` 可以修改缓冲区、超时和拥塞控制算法。

每个连接默认最多缓存 8 MiB 未确认的数据，以及 32 MiB 未读取的数据，其中每个流最多 16 MiB。未读取的上限开始时只有 16 MiB 和 4 MiB，应用读得够快、需要更多时才会增加。内存紧张时调小；延迟和带宽都很高时调大，单个流的速度不会超过 `stream_window ÷ 往返时间`，丢包时还要更低。

拥塞控制决定以多快的速度发送，两端可以不同：

| `congestion` | 特点 |
|---|---|
| `Congestion::Bbr`（默认） | 按实际送达的速度发送。线路丢包时仍然快，排队也少 |
| `Congestion::Cubic` | 与多数 TCP 一样，一丢包就减速。丢包 1% 的线路上往往只有几 Mbit/s |

`Connection::stats()` 返回往返时间、丢包等数据，`route()` 返回当前经过的中继或地址，`paths()` 返回所有可用的路径。

## 示例

- [`examples/echo`](../../examples/echo/src/main.rs)：逐行回显。
- [`examples/file`](../../examples/file/src/main.rs)：传输文件，用法见文件开头。
