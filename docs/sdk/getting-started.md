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

对方所在的中继如果需要令牌或通行证，本节点有几种办法：

- 用 `relay(...)` 配置同一个中继，或者配置一个与它[互通](../app/relay.md#连接几个中继)的中继。
- 什么都不配置，作为**访客**。对方要先用 `Builder::guests()` 或 `Endpoint::allow_guests(true)` 允许访客，中继也要[允许](../app/relay.md#访客)，用 `guests_allowed` 可以得知结果。访客只能访问这一个节点。任何知道 `NodeId` 的人都能作为访客到来，因此对方应在连接后自己检查身份，例如核对 `proto::code` 中的口令。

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
- 发送数据报从不等待。积压超过 1024 个时丢弃最旧的，接收一侧最多保留 4096 个。
- `send_datagram` 的数据报合在一起判断流量大小。如果它们分属互不相关的几路（例如转发多个 UDP 端口，或承载虚拟网络），改用 `send_datagrams`，给每一路一个编号：各路单独判断、轮流发送，积压超过约 0.1 秒时逐渐丢弃，让 TCP 之类的发送方及时减速。编号只在本机使用。
- 数据报很多时，用 `read_datagrams` 一次取走全部。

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
| `Permit(…)` | 签发者（`proto::issuer`）签发的通行证，只能与同一签发者的节点互通 |
| `Credential(…)` | 中继管理员自己的服务认识的凭证，例如登录后得到的令牌 |

对同一个中继可以多次调用 `relay`，同时使用几种方式；也可以配置多个中继。运行中用 `Endpoint::set_relay` 和 `remove_relay` 增减。

节点依次尝试 UDP、TCP 和 WebSocket（外观与 HTTPS 相同），用最先成功的一种。使用后两种时会定期尝试 UDP，可用后切换回去，连接不中断。为了在限制严格的网络中也能使用：

- 中继最好使用默认的 443 端口，见[自建中继](../app/relay.md#接入方式)。
- 中继地址最好写域名而不是 IP，有些网络只放行带域名的 TLS 连接。
- 必须经过 HTTP 代理才能上网时，见下一节。

中继拒绝时，`online()` 返回 `RelayRefused`，同时继续在后台重试。

### 会过期的凭证

凭证过期时，中继会告诉节点。请在后台等待，取得新凭证后替换：

```rust
use plymesh::{Access, Endpoint};

# async fn log_in(node: plymesh::NodeId) -> String { String::new() }
async fn keep_access(endpoint: Endpoint) -> std::io::Result<()> {
    while let Some(relay) = endpoint.credential_expired().await {
        let credential = log_in(endpoint.node_id()).await;    // 由你的程序实现
        endpoint.set_access(&relay.node, vec![Access::Credential(credential)])?;
    }
    Ok(())
}
```

- 首次登录也可以这样写：先用旧的凭证启动，由中继判断是否过期。
- 对同一个中继只能有一个凭证。
- 替换期间，已有的连接不中断。通行证到期前，同样用 `set_access` 换成新的。
- 中继如何判断凭证，见[由自己的服务决定](../app/relay.md#由自己的服务决定)。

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
- UDP 直连不成功时，约 5 秒后自动尝试 TCP 打洞，不需要设置。它需要能直接用 TCP 连接的中继，双方也都不能在对称 NAT 之后。不成功时会隔一段时间再试，最长约 8 分钟一次。
- 某个节点能被直接访问（例如有公网 IP）时，可以让它用 `listen_tcp(地址)` 接受 TCP 直连，这比打洞可靠。

## 多个网络接口

电脑同时接着有线网和 Wi-Fi 时，节点在每个物理接口上各找一条路径。数据少时用第二条路径防止丢失，数据多时把它分到几条路径上，见[同时使用几条路径](#同时使用几条路径)。某个接口断开后，立即改用其余的，已打开的流不受影响。

```rust
fn show(connection: &plymesh::Connection) {
    for path in connection.paths() {
        // 最近发送过数据。
        let mark = if path.in_use { "*" } else { " " };
        println!(
            "{mark} {:?} 接口 {:?} 往返 {:?} 丢包 {}/{}",
            path.route, path.interface, path.round_trip_time, path.lost_packets, path.sent_packets,
        );
    }
}
```

- 不需要管理员权限，也不需要配置。接口增减时自动调整。
- 只能经过中继时也一样：节点从每个接口连接同一个中继，速率可以相加，断开一个接口时不中断。这要求节点能用 UDP 连接中继，并且中继的版本支持。
- 只有一个接口时由系统选择，`interface` 为 `None`。TCP 也总是由系统选择。
- 默认路由经过 VPN 时，只使用系统选择的接口，不会绕过 VPN。目的地址只有经 VPN 才能到达时同样如此。
- 备用路径也会产生少量流量。如果某个接口按流量计费，可以用 `single_interface()` 关闭这项功能，或者用 `bind(地址)` 指定接口。只想限制它的用量时，见下一节。
- Linux 5.7 以前的内核不允许普通程序绑定接口，数据可能仍从默认接口发出。

## 同时使用几条路径

默认情况下，节点按每个流发送了多少来决定怎么发：

| 类别 | 哪些流 | 怎么发 |
|---|---|---|
| `interactive` | 数据少的，例如远程桌面、SSH | 优先发送，并在第二条路径上发送校验数据，用来恢复丢失的包 |
| `bulk` | 等待发送的数据达到 64 KiB，或速率达到 2 Mbit/s | 一条直连路径装不下时，同时使用其他直连路径。没有直连时，同时使用经过同一中继的几条 |

- 校验数据与原数据一样多，走不同的路径，因此其中一条突然中断时，数据仍然准时到达，没有停顿。节点会选择共用部分最少的两条：先选不同的网络接口，其次是一条直连、一条经过中继。
- 一次发出几个包时（例如远程桌面的一帧画面），两条路径上丢失的包合计不超过一半就能恢复，不必等待重传。因此同样的流量下，比把数据发两份更可靠。
- 只有一条路径时，丢包超过 1% 才发送校验数据。
- **这会增加流量。**每个连接在每个方向上最多多用约 2 Mbit/s，其中可能包括中继和手机热点的流量。只有一条路径、又很少丢包时不会增加。不需要时按下文设置策略关闭。
- 流的数据变少约 2.5 秒后，重新归为 `interactive`。一个连接的所有数据报合起来算一个流。
- 大流量只有在没有直连时才经过中继。
- 没有直连时，节点会同时保持经过两个中继的路径（双方都连接了两个以上时），小流量同时用到两边，因此其中一个中继停止时不丢数据，大流量在约半秒内转到另一个。
- 几条路径共用同一条宽带时，相加没有好处，节点在传输 10 秒后开始检查，发现后只用其中一条。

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
| `Tier::protect` | 一条路径发送数据，另一条发送校验数据。多出的流量有上限，用 `max_extra_mbit` 修改 |
| `Tier::duplicate` | 同样的数据走两条路径，上限同上。对方没有共同的[编码](#使用其他编码)时，`protect` 也这样做 |

- `Policy::tiers` 用于全部数据，不区分类别，因此上面的例子也不会发送校验数据。
- 内置三条线路：`direct`、`relay`、`all`。
- 所选线路都不通时，改用其他可用的路径。不希望这样时加上 `.or_wait()`，数据会等到线路恢复。
- `Policy::deny(["relay"])` 绝不让应用数据经过这些线路。与中继的连接仍然保留，用于找到对方和打洞。
- `Line::through` 指定的中继必须是本节点配置的，或写在对方地址中的，并且对方也在那里。
- `Line::exit_relay` 指定对方所在的中继，它可以是与本节点的中继[互通](../app/relay.md#连接几个中继)的另一个。例如 `Line::relay().exit_relay(hk)` 表示经过中继，且对方接在 `hk` 上；`Line::through(gz).exit_relay(hk)` 再限定从 `gz` 进入。
- `interface` 是本机的接口，`*` 代表任意字符。接口暂时不存在不算错误。对经过中继的线路，它是连接中继所用的接口；经 TCP 连接中继时不符合任何 `interface`。
- `max_mbit` 限制本节点在这条线路上的发送速率，所有使用同一个策略的连接合计。
- `Builder::policy` 设置初始策略，`Connection::set_policy` 只改变一个连接。

容易误解的地方：

- **策略只管自己发出的数据。**想控制下载走哪里，要在对方设置。
- **档位的起点必须低于前一档能达到的速率。**有线只有 30 Mbit/s 时，永远到不了 50，后面的线路就不会加入。`Connection::traffic()` 中的 `is_full` 会提示这种情况，此时应改用 `overflow`。

`Connection::traffic()` 返回每个类别当前的档位、每条线路的速率、最近一次切换的原因，以及用两条路径保护时能防哪些故障（`protection`）。

### 分别设置每个类别

用 `Policy::traffic` 只设置一个类别，没有设置的仍按默认方式发送。类别也可以自己起名，由应用指定给流：

```rust
use plymesh::{Connection, Line, Policy, SendStream, Tier};

fn policy() -> Policy {
    Policy::new()
        .line("mobile", Line::direct().interface("en5"))
        // 不发送校验数据。
        .traffic("interactive", [Tier::fastest(["all"])])
        // 备份先走直连，装满才用中继，绝不使用手机。
        .traffic("backup", [Tier::overflow(["direct", "relay"]).or_wait()])
        .deny(["mobile"])
}

async fn back_up(connection: &Connection) -> Result<SendStream, plymesh::ConnectionError> {
    let (send, _) = connection.open_bi().await?;
    send.set_class("backup");
    Ok(send)
}
```

- 依次发送：先是 `interactive`，再是自己起名的类别（按设置的顺序），最后是 `bulk`。前面的类别数据太多时，后面的要等待。
- 指定类别后不再自动判断。持续超过 2 Mbit/s 的视频需要保护时，可以用 `set_class("interactive")` 指定，并调高 `max_extra_mbit`。
- 数据报用 `Connection::set_datagram_class` 指定。
- 策略中没有的类别不起作用，仍自动判断。

### 写在配置文件中

启用功能 `toml` 后，`Policy::from_toml` 可以从文本读取策略：

```toml
[line.wired]
via = "direct"              # 或 "udp"、"tcp"、"relay"，不写表示不限
interface = "en0"

[line.hk]
relay = "hk"                # 中继的 NodeId，或调用时给出的名字
max_mbit = 10

[line.far]
via = "relay"
exit_relay = "hk"           # 对方所在的中继

[line.vpn]
peer_network = "100.64.0.0/10"

[[traffic.bulk]]
use = ["wired"]
mode = "fastest"            # 或 "overflow"、"aggregate"、"duplicate"、"protect"

[[traffic.bulk]]
from_mbit = 50
use = ["wired", "vpn"]
mode = "aggregate"

[[traffic.interactive]]
use = ["wired", "hk"]
mode = "protect"
max_extra_mbit = 2
fallback = "wait"           # 都不通时等待。默认 "any"，改用其他路径
```

不想使用某些线路时，在最前面写 `deny = ["hk"]`。写错时整个拒绝，并指出位置。

### 使用其他编码

`protect` 默认使用 Reed-Solomon 编码。可以换成自己的，只需实现 `plymesh::coding::Code`：由原始数据生成校验，再由校验恢复丢失的部分。选择路径、控制流量和重传仍由连接负责。

**编码是程序的一部分，只应使用可信的编码**：它能读取、也能修改它保护的全部数据，连接不检查恢复的内容是否正确。它的解码器还会收到对方发来的任何数据。

```rust
use plymesh::coding::Code;
use plymesh::{Builder, Endpoint};

fn builder(code: impl Code) -> Builder {
    Endpoint::builder().code(code)
}
```

- 对方也有同名的编码时才会使用，否则仍用 Reed-Solomon。最多添加三种，名称不能重复，先添加的优先。
- 恢复不出来的数据照常重传，因此只会变慢。恢复出错误的内容时，可能断开连接，也可能使应用收到错误的数据，所以改变了格式或算法就要换名称。
- 启用功能 `testing` 后，用 `plymesh::coding::testing::check` 检查：模拟丢包、乱序和恶意数据，确认结果正确、耗时合理，并报告恢复了多少。
- 这个接口还可能修改。

`Connection::stats()` 中的 `restored_packets` 是本节点恢复的包数。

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

`Connection::stats()` 返回往返时间、丢包等数据，`route()` 返回当前经过的中继或地址，`paths()` 返回所有可用的路径，其中 `max_mbit` 是中继允许本节点发送的速率，节点会自动按它控制发送，因此经中继的速度不会超过它；`through_several_relays` 表示双方接在不同的中继上，数据经过几个互通的中继，此时 `route` 是本节点的中继。

## 示例

- [`examples/echo`](../../examples/echo/src/main.rs)：逐行回显。
- [`examples/file`](../../examples/file/src/main.rs)：传输文件，用法见文件开头。
