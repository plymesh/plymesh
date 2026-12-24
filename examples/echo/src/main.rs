//! Sends lines of text to another node, which sends them back.
//!
//! ```sh
//! cargo run -p plymesh-example-echo -- listen [<relay> [<token>]]
//! cargo run -p plymesh-example-echo -- connect <address printed by the other one> [<token>]
//! ```
//!
//! An empty line shows the ways to the other node.
//!
//! A relay is given as `<node ID>@<host>:<port>`. Without one, both nodes must be in the same
//! network. An HTTP proxy is taken from the environment variable `HTTPS_PROXY`.

use std::error::Error;

use plymesh::{Access, Connection, Endpoint, NodeAddr, Proxy, RelayAddr};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, copy, stdin};

const PROTOCOL: &[u8] = b"plymesh-example-echo/1";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["listen"] => listen(None, Access::Listed).await,
        ["listen", relay] => listen(Some(relay.parse()?), Access::Listed).await,
        ["listen", relay, token] => {
            listen(Some(relay.parse()?), Access::Token(token.to_string())).await
        }
        ["connect", addr] => connect(addr.parse()?, Access::Listed).await,
        ["connect", addr, token] => connect(addr.parse()?, Access::Token(token.to_string())).await,
        _ => {
            Err("usage: echo listen [<relay> [<token>]] | echo connect <address> [<token>]".into())
        }
    }
}

async fn listen(relay: Option<RelayAddr>, access: Access) -> Result<(), Box<dyn Error>> {
    let mut builder = Endpoint::builder().protocol(PROTOCOL).proxy(Proxy::from_env()?);
    if let Some(relay) = relay {
        builder = builder.relay(relay, access);
    }
    let endpoint = builder.start()?;
    endpoint.online().await?;
    println!("{}", endpoint.addr());
    while let Some(connection) = endpoint.accept().await {
        tokio::spawn(async move {
            eprintln!("{} connected", connection.peer());
            let reason = answer(&connection).await;
            eprintln!("{} left: {reason}", connection.peer());
        });
    }
    Ok(())
}

async fn answer(connection: &Connection) -> Box<dyn Error + Send + Sync> {
    loop {
        let (mut send, mut recv) = match connection.accept_bi().await {
            Ok(streams) => streams,
            Err(e) => return e.into(),
        };
        tokio::spawn(async move {
            copy(&mut recv, &mut send).await?;
            send.shutdown().await
        });
    }
}

async fn connect(addr: NodeAddr, access: Access) -> Result<(), Box<dyn Error>> {
    let mut builder = Endpoint::builder().proxy(Proxy::from_env()?);
    for relay in &addr.relays {
        builder = builder.relay(relay.clone(), access.clone());
    }
    let endpoint = builder.start()?;
    let connection = endpoint.connect(addr, PROTOCOL).await?;
    eprintln!("connected, {:?}", connection.route());
    let (mut send, recv) = connection.open_bi().await?;
    let (mut input, mut answers) = (BufReader::new(stdin()).lines(), BufReader::new(recv).lines());
    while let Some(line) = input.next_line().await? {
        if line.is_empty() {
            connection.paths().iter().for_each(|p| eprintln!("{p:?}"));
            continue;
        }
        send.write_all(format!("{line}\n").as_bytes()).await?;
        println!("{}", answers.next_line().await?.ok_or("the other side ended the stream")?);
    }
    drop((send, answers, connection));
    endpoint.close().await;
    Ok(())
}
