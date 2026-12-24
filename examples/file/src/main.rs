//! Sends a file to another node.
//!
//! ```sh
//! cargo run --release -p plymesh-example-file -- receive <new file> [<relay> [<token>]]
//! cargo run --release -p plymesh-example-file -- send <file> <address> [<token>]
//! ```
//!
//! The one that receives prints its address. A relay is given as `<node ID>@<host>:<port>`.
//! Without one, both nodes must be in the same network. An HTTP proxy is taken from the
//! environment variable `HTTPS_PROXY`.

use std::error::Error;
use std::time::Instant;

use plymesh::{Access, Endpoint, NodeAddr, Proxy, RelayAddr};
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, copy_buf};

const PROTOCOL: &[u8] = b"plymesh-example-file/1";
const BUFFER: usize = 256 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["receive", file] => receive(file, None, Access::Listed).await,
        ["receive", file, relay] => receive(file, Some(relay.parse()?), Access::Listed).await,
        ["receive", file, relay, token] => {
            receive(file, Some(relay.parse()?), Access::Token(token.to_string())).await
        }
        ["send", file, addr] => send(file, addr.parse()?, Access::Listed).await,
        ["send", file, addr, token] => {
            send(file, addr.parse()?, Access::Token(token.to_string())).await
        }
        _ => Err("usage: file receive <new file> [<relay> [<token>]] | \
                  file send <file> <address> [<token>]"
            .into()),
    }
}

async fn receive(
    path: &str,
    relay: Option<RelayAddr>,
    access: Access,
) -> Result<(), Box<dyn Error>> {
    // Fails if the file exists, instead of overwriting it.
    let mut file = File::create_new(path).await?;
    let mut builder = Endpoint::builder().protocol(PROTOCOL).proxy(Proxy::from_env()?);
    if let Some(relay) = relay {
        builder = builder.relay(relay, access);
    }
    let endpoint = builder.start()?;
    endpoint.online().await?;
    println!("{}", endpoint.addr());

    let connection = endpoint.accept().await.ok_or("the endpoint was closed")?;
    eprintln!("receiving from {}", connection.peer());
    let (mut answer, mut recv) = connection.accept_bi().await?;
    let size = recv.read_u64().await?;
    let started = Instant::now();
    let received = copy_buf(&mut BufReader::with_capacity(BUFFER, recv), &mut file).await?;
    file.sync_all().await?;
    if received != size {
        return Err(format!("only {received} of {size} bytes arrived").into());
    }
    eprintln!("{size} bytes in {:.1?}, {:?}", started.elapsed(), connection.route());
    // Tells the sender that the file is complete.
    answer.write_u64(received).await?;
    answer.finish()?;
    drop((answer, connection));
    endpoint.close().await;
    Ok(())
}

async fn send(path: &str, addr: NodeAddr, access: Access) -> Result<(), Box<dyn Error>> {
    let file = File::open(path).await?;
    let size = file.metadata().await?.len();
    let mut builder = Endpoint::builder().proxy(Proxy::from_env()?);
    for relay in &addr.relays {
        builder = builder.relay(relay.clone(), access.clone());
    }
    let endpoint = builder.start()?;
    let connection = endpoint.connect(addr, PROTOCOL).await?;
    eprintln!("connected, {:?}", connection.route());
    let (mut send, mut answer) = connection.open_bi().await?;
    let started = Instant::now();
    send.write_u64(size).await?;
    copy_buf(&mut BufReader::with_capacity(BUFFER, file), &mut send).await?;
    send.finish()?;
    if answer.read_u64().await? != size {
        return Err("the other side has an incomplete file".into());
    }
    let took = started.elapsed();
    let rate = size as f64 * 8.0 / 1e6 / took.as_secs_f64();
    eprintln!("{size} bytes in {took:.1?}, {rate:.0} Mbit/s");
    drop((send, answer, connection));
    endpoint.close().await;
    Ok(())
}
