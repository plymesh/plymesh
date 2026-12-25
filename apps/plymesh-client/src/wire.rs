//! What clients tell each other at the start of a stream, see `docs/protocol.md`.
//!
//! There is one connection between two clients, for all applications. A stream starts with a
//! header that says who it is for, and the other side answers whether it takes the stream.

use std::io;

use plymesh::proto::params;
use plymesh_local::Code;
use plymesh_local::format::{is_app, is_name};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PROTOCOL: &[u8] = b"plymesh-client/1";
/// Most bytes in a header or an answer.
const MAX_HEADER: usize = 1024;

const APP: u16 = 1;
const NAME: u16 = 2;
const CHANNEL: u16 = 3;
const RESULT: u16 = 1;

const ACCEPTED: u8 = 0;
const DENIED: u8 = 1;
const UNAVAILABLE: u8 = 2;

/// Who a stream is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub app: String,
    pub name: String,
    /// It is for datagrams, and those with this number are for the sender of this.
    pub channel: Option<u32>,
}

/// Whether the other side takes the stream. If it is for datagrams, those with the number are
/// for the sender of this.
pub type Answer = Result<Option<u32>, Code>;

fn invalid(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

impl Header {
    pub async fn write(&self, w: &mut (impl AsyncWrite + Unpin)) -> io::Result<()> {
        let mut out = Vec::new();
        params::put(&mut out, APP, self.app.as_bytes());
        params::put(&mut out, NAME, self.name.as_bytes());
        put_channel(&mut out, self.channel);
        write(w, &out).await
    }

    pub async fn read(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Self> {
        let all = read(r).await?;
        let text = |key| {
            let value = params::get(&all, key).ok_or(invalid("something is missing"))?;
            String::from_utf8(value.to_vec()).map_err(|_| invalid("not a text"))
        };
        let (app, name) = (text(APP)?, text(NAME)?);
        if !is_app(&app) || !is_name(&name) {
            return Err(invalid("not a name"));
        }
        Ok(Self { app, name, channel: get_channel(&all)? })
    }
}

pub async fn write_answer(w: &mut (impl AsyncWrite + Unpin), answer: Answer) -> io::Result<()> {
    let result = match answer {
        Ok(_) => ACCEPTED,
        Err(Code::Denied) => DENIED,
        Err(_) => UNAVAILABLE,
    };
    let mut out = Vec::new();
    params::put(&mut out, RESULT, &[result]);
    put_channel(&mut out, answer.ok().flatten());
    write(w, &out).await
}

pub async fn read_answer(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Answer> {
    let all = read(r).await?;
    match params::get(&all, RESULT) {
        Some([ACCEPTED, ..]) => Ok(Ok(get_channel(&all)?)),
        Some([DENIED, ..]) => Ok(Err(Code::Denied)),
        // Or a reason of a later version.
        Some([_, ..]) => Ok(Err(Code::Unavailable)),
        _ => Err(invalid("something is missing")),
    }
}

fn put_channel(out: &mut Vec<u8>, channel: Option<u32>) {
    if let Some(n) = channel {
        params::put(out, CHANNEL, &n.to_be_bytes());
    }
}

fn get_channel(all: &[u8]) -> io::Result<Option<u32>> {
    let Some(value) = params::get(all, CHANNEL) else { return Ok(None) };
    let n = value.first_chunk().ok_or(invalid("not a channel"))?;
    Ok(Some(u32::from_be_bytes(*n)))
}

async fn write(w: &mut (impl AsyncWrite + Unpin), all: &[u8]) -> io::Result<()> {
    let len = u16::try_from(all.len()).map_err(|_| invalid("too long"))?;
    w.write_all(&[&len.to_be_bytes(), all].concat()).await
}

async fn read(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
    let len = usize::from(r.read_u16().await?);
    if len > MAX_HEADER {
        return Err(invalid("too long"));
    }
    let mut all = vec![0; len];
    r.read_exact(&mut all).await?;
    // Also if something is required that this version does not know.
    params::check(&all).map_err(|_| invalid("not a header"))?;
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn headers_and_answers_survive() {
        for channel in [None, Some(7)] {
            let header = Header { app: "a/b".into(), name: "ä b".into(), channel };
            let mut out = Vec::new();
            header.write(&mut out).await.unwrap();
            assert_eq!(Header::read(&mut &out[..]).await.unwrap(), header);
            for len in 0..out.len() {
                assert!(Header::read(&mut &out[..len]).await.is_err());
            }
        }
        for answer in [Ok(None), Ok(Some(u32::MAX)), Err(Code::Denied), Err(Code::Unavailable)] {
            let mut out = Vec::new();
            write_answer(&mut out, answer).await.unwrap();
            assert_eq!(read_answer(&mut &out[..]).await.unwrap(), answer);
        }
    }

    #[tokio::test]
    async fn headers_can_get_more_fields() {
        let header = Header { app: "a/b".into(), name: "x".into(), channel: None };
        let with = |key, app: &str| {
            let mut all = Vec::new();
            params::put(&mut all, APP, app.as_bytes());
            params::put(&mut all, NAME, b"x");
            params::put(&mut all, key, b"alice");
            [&(all.len() as u16).to_be_bytes(), &all[..]].concat()
        };
        assert_eq!(Header::read(&mut &with(9, "a/b")[..]).await.unwrap(), header);
        for bad in [with(params::REQUIRED | 9, "a/b"), with(9, "nobody"), vec![0xff; 70_000]] {
            assert!(Header::read(&mut &bad[..]).await.is_err());
        }
    }
}
