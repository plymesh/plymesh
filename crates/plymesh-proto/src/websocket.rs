//! WebSocket (RFC 6455), for networks that let only HTTPS through.
//!
//! Here it is no more than a disguise for a stream of bytes: messages and their limits
//! have no meaning, because proxies may divide them differently. The stream contains
//! packets as described in [`carrier`](crate::carrier).
//!
//! The TLS connection around it is made by the caller, see [`client_config`]. It does not
//! have to be secure, since packets are encrypted and authenticated themselves.

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use aws_lc_rs::rand::fill;

use crate::Error;

mod client;

pub use client::{client_config, server_name};

/// Where relays accept WebSocket connections.
pub const PATH: &str = "/plymesh";
/// Longest accepted start of a request or response.
const MAX_HEAD: usize = 8192;
const MAX_HOST: usize = 300;

/// The number of bytes up to the end of the headers, once all of them are there.
pub fn head_len(received: &[u8]) -> Result<Option<usize>, Error> {
    match received.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(at) if at + 4 <= MAX_HEAD => Ok(Some(at + 4)),
        None if received.len() < MAX_HEAD => Ok(None),
        _ => Err(Error::TooLarge),
    }
}

/// The first line and the headers.
pub(crate) struct Head<'a>(std::str::Split<'a, &'static str>);

impl<'a> Head<'a> {
    pub fn parse(head: &'a [u8]) -> Result<(&'a str, Self), Error> {
        let text = str::from_utf8(head).map_err(|_| Error::Decode("not HTTP"))?;
        let mut lines = text.split("\r\n");
        let first = lines.next().unwrap_or_default();
        Ok((first, Self(lines)))
    }

    fn values(&self, name: &str) -> impl Iterator<Item = &'a str> {
        let headers = self.0.clone().filter_map(|l| l.split_once(':'));
        headers.filter(move |(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim())
    }

    /// For headers that contain a list.
    fn lists(&self, name: &str, wanted: &str) -> bool {
        self.values(name)
            .flat_map(|v| v.split(','))
            .any(|item| item.trim().eq_ignore_ascii_case(wanted))
    }

    fn upgrades(&self) -> bool {
        self.lists("connection", "upgrade") && self.lists("upgrade", "websocket")
    }
}

/// What the server has to answer to this key, which shows that it knows WebSocket.
fn accept(key: &str) -> String {
    let text = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64(digest(&SHA1_FOR_LEGACY_USE_ONLY, text.as_bytes()).as_ref())
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            let digit = DIGITS[(n >> (18 - 6 * i)) as usize & 63];
            out.push(if i <= chunk.len() { digit.into() } else { '=' });
        }
    }
    out
}

/// Whether the text can be part of a request. It should be a host name with a port.
pub(crate) fn is_host(text: &str) -> bool {
    (1..=MAX_HOST).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_graphic())
}

/// The side that connects.
pub struct Request {
    accept: String,
}

impl Request {
    /// Also returns the bytes to send. The host is the one the user has given, with the
    /// port.
    pub fn new(host: &str) -> Result<(Self, Vec<u8>), Error> {
        if !is_host(host) {
            return Err(Error::Decode("not a host name"));
        }
        let mut key = [0; 16];
        fill(&mut key)?;
        let key = base64(&key);
        let request = format!(
            "GET {PATH} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        Ok((Self { accept: accept(&key) }, request.into_bytes()))
    }

    /// Checks the start of the response. What comes after it are frames.
    pub fn check(&self, head: &[u8]) -> Result<(), Error> {
        let (status, headers) = Head::parse(head)?;
        let mut accept = headers.values("sec-websocket-accept");
        let ok = status.starts_with("HTTP/1.1 101 ")
            && headers.upgrades()
            && accept.next() == Some(self.accept.as_str());
        if ok { Ok(()) } else { Err(Error::Decode("no WebSocket server")) }
    }
}

/// Answers the start of a request. After an `Ok` response, frames follow; after an `Err`
/// response the connection must be closed.
pub fn respond(head: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let key = Head::parse(head).ok().and_then(|(request, headers)| {
        let mut parts = request.split(' ');
        let get = parts.next() == Some("GET");
        let path = parts.next()?.split('?').next() == Some(PATH);
        let new = headers.values("sec-websocket-version").next() == Some("13");
        let key = headers.values("sec-websocket-key").next();
        key.filter(|_| get && path && new && headers.upgrades())
    });
    match key {
        Some(key) => {
            let accept = accept(key);
            let response = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            Ok(response.into_bytes())
        }
        None => {
            let response =
                "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            Err(response.into())
        }
    }
}

/// Which side of the connection this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Must change its bytes with a random mask, so that nobody can make it send
    /// something that a proxy takes for HTTP.
    Client,
    Server,
}

const CONTINUATION: u8 = 0;
const BINARY: u8 = 2;
/// From here on, frames control the connection and contain no data.
const CLOSE: u8 = 8;
const PING: u8 = 9;
const PONG: u8 = 10;

/// Puts bytes into one frame.
pub(crate) fn encode(side: Side, payload: &[u8]) -> Result<Vec<u8>, Error> {
    let mask = match side {
        Side::Client => {
            let mut mask = [0; 4];
            fill(&mut mask)?;
            Some(mask)
        }
        Side::Server => None,
    };
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x80 | BINARY);
    let masked = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        len @ ..126 => out.push(masked | len as u8),
        len @ 126..0x1_0000 => {
            out.push(masked | 126);
            out.extend((len as u16).to_be_bytes());
        }
        len => {
            out.push(masked | 127);
            out.extend((len as u64).to_be_bytes());
        }
    }
    out.extend(mask.unwrap_or_default().iter().filter(|_| mask.is_some()));
    let start = out.len();
    out.extend_from_slice(payload);
    if let Some(mask) = mask {
        apply(&mut out[start..], mask);
    }
    Ok(out)
}

fn apply(bytes: &mut [u8], mask: [u8; 4]) {
    for chunk in bytes.chunks_mut(4) {
        chunk.iter_mut().zip(mask).for_each(|(b, m)| *b ^= m);
    }
}

/// Takes the bytes out of frames, which may arrive in pieces of any size.
#[derive(Debug)]
pub(crate) struct Decoder {
    side: Side,
    /// The beginning of a frame that is not complete.
    header: Vec<u8>,
    /// Left of the current frame.
    left: u64,
    mask: [u8; 4],
    is_data: bool,
}

impl Decoder {
    /// For the bytes that this side receives.
    pub fn new(side: Side) -> Self {
        Self { side, header: Vec::with_capacity(14), left: 0, mask: [0; 4], is_data: false }
    }

    /// Appends the contained bytes to `out`. After an error the connection has ended.
    pub fn decode(&mut self, mut bytes: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
        while let Some((first, rest)) = bytes.split_first() {
            if self.left == 0 {
                self.header.push(*first);
                bytes = rest;
                self.read_header()?;
                continue;
            }
            let len = usize::try_from(self.left).map_or(bytes.len(), |left| left.min(bytes.len()));
            let (now, rest) = bytes.split_at(len);
            if self.is_data {
                let start = out.len();
                out.extend_from_slice(now);
                apply(&mut out[start..], self.mask);
            }
            self.mask.rotate_left(len % 4);
            self.left -= len as u64;
            bytes = rest;
        }
        Ok(())
    }

    /// Starts the frame if its header is complete.
    fn read_header(&mut self) -> Result<(), Error> {
        let h = &self.header;
        let is_control = h[0] & 0x0f >= CLOSE;
        match h[0] & 0x0f {
            CONTINUATION | BINARY | PING | PONG => {}
            CLOSE => return Err(Error::Closed),
            _ => return Err(Error::Decode("unexpected WebSocket frame")),
        }
        // Extensions were not agreed on.
        if h[0] & 0x70 != 0 {
            return Err(Error::Decode("bad WebSocket frame"));
        }
        let Some(second) = h.get(1) else { return Ok(()) };
        let is_masked = second & 0x80 != 0;
        if is_masked != (self.side == Side::Server) || is_control && second & 0x7f > 125 {
            return Err(Error::Decode("bad WebSocket frame"));
        }
        let more = match second & 0x7f {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        if h.len() < 2 + more + if is_masked { 4 } else { 0 } {
            return Ok(());
        }
        let long = h[2..2 + more].iter().fold(0, |n, b| n << 8 | u64::from(*b));
        self.left = if more == 0 { u64::from(second & 0x7f) } else { long };
        // Nobody answers a ping. Proxies do not send any, and nodes have their own.
        self.is_data = !is_control;
        self.mask = h[2 + more..].try_into().unwrap_or_default();
        self.header.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From RFC 6455, sections 1.3 and 5.7.
    #[test]
    fn matches_the_examples_of_the_standard() {
        assert_eq!(accept("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        let mut out = Vec::new();
        let masked = [0x82, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58];
        Decoder::new(Side::Server).decode(&masked, &mut out).unwrap();
        assert_eq!(out, b"Hello");
        assert_eq!(encode(Side::Server, b"Hello").unwrap(), b"\x82\x05Hello");
        // RFC 4648, section 10.
        for (bytes, text) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(base64(bytes.as_bytes()), text);
        }
    }

    #[test]
    fn both_sides_agree_to_open() {
        let (request, bytes) = Request::new("relay.example.com:443").unwrap();
        assert_eq!(head_len(&bytes), Ok(Some(bytes.len())));
        assert_eq!(head_len(&bytes[..bytes.len() - 1]), Ok(None));
        let mut response = respond(&bytes).unwrap();
        request.check(&response).unwrap();
        // Frames may follow immediately.
        let len = response.len();
        response.extend(encode(Side::Server, b"\r\n\r\n").unwrap());
        assert_eq!(head_len(&response), Ok(Some(len)));
        // The answer to someone else.
        assert!(Request::new("a:1").unwrap().0.check(&response[..len]).is_err());
    }

    /// Proxies change the case of names and values, and add headers.
    #[test]
    fn requests_may_look_different() {
        let request = |line: &str, headers: &str| format!("{line}\r\n{headers}\r\n\r\n");
        let headers = "host: a\r\nconnection: keep-alive, upgrade\r\nX-Real-IP: 1.2.3.4\r\n\
                       upgrade: WebSocket\r\nsec-websocket-version:13\r\nsec-websocket-key: x";
        let line = "GET /plymesh?a=b HTTP/1.1";
        assert!(respond(request(line, headers).as_bytes()).is_ok());
        for line in ["POST /plymesh HTTP/1.1", "GET / HTTP/1.1", "GET", ""] {
            let answer = respond(request(line, headers).as_bytes()).unwrap_err();
            assert!(answer.starts_with(b"HTTP/1.1 404 "));
        }
        let lines: Vec<_> = headers.split("\r\n").collect();
        for missing in [1, 3, 4, 5] {
            let mut lines = lines.clone();
            lines.remove(missing);
            assert!(respond(request(line, &lines.join("\r\n")).as_bytes()).is_err(), "{missing}");
        }
        assert!(respond(&[0xff; 10]).is_err());
    }

    #[test]
    fn other_responses_are_refused() {
        let (r, bytes) = Request::new("a:1").unwrap();
        let good = String::from_utf8(respond(&bytes).unwrap()).unwrap();
        r.check(good.to_lowercase().replace("http/", "HTTP/").as_bytes()).unwrap_err();
        r.check(good.replace("Upgrade: websocket", "UPGRADE: WebSocket").as_bytes()).unwrap();
        for (from, to) in [
            ("101", "200"),
            ("Upgrade: websocket\r\n", ""),
            ("Connection: Upgrade\r\n", ""),
            ("Accept", "Else"),
        ] {
            assert!(r.check(good.replace(from, to).as_bytes()).is_err(), "{from}");
        }
    }

    #[test]
    fn input_is_limited() {
        assert_eq!(head_len(&[b'a'; MAX_HEAD - 1]), Ok(None));
        assert!(head_len(&[b'a'; MAX_HEAD]).is_err());
        let end = |len| [vec![b'a'; len - 4], b"\r\n\r\n".to_vec()].concat();
        assert_eq!(head_len(&end(MAX_HEAD)), Ok(Some(MAX_HEAD)));
        assert!(head_len(&end(MAX_HEAD + 1)).is_err());
        for host in ["a b:1", "a\r\nX: y", &"a".repeat(MAX_HOST + 1), "ä:1"] {
            assert!(Request::new(host).is_err());
        }
    }

    #[test]
    fn frames_survive_any_split() {
        for (from, to) in [(Side::Client, Side::Server), (Side::Server, Side::Client)] {
            let parts = [1, 0, 125, 126, 0xffff, 0x1_0000]
                .map(|len| (0..len).map(|i: u32| (i * 7 + len) as u8).collect::<Vec<_>>());
            let mut stream = Vec::new();
            for p in &parts {
                stream.extend(encode(from, p).unwrap());
                // A ping between them.
                let mut ping = encode(from, b"ping").unwrap();
                ping[0] = 0x80 | PING;
                stream.extend(ping);
            }
            for size in [1, 2, 3, 5, 1000, stream.len()] {
                let (mut decoder, mut out) = (Decoder::new(to), Vec::new());
                stream.chunks(size).for_each(|c| decoder.decode(c, &mut out).unwrap());
                assert_eq!(out, parts.concat());
            }
        }
    }

    #[test]
    fn masks_are_random() {
        let encoded = || encode(Side::Client, &[0; 100]).unwrap();
        assert_ne!(encoded(), encoded());
    }

    #[test]
    fn bad_frames_end_the_connection() {
        for (side, frame) in [
            (Side::Client, &[0x88, 0][..]),
            (Side::Client, &[0x81, 1]),
            (Side::Client, &[0x83, 1]),
            (Side::Client, &[0xc2, 1]),
            (Side::Client, &[0x82, 0x81]),
            (Side::Client, &[0x89, 126]),
            (Side::Server, &[0x82, 1]),
        ] {
            assert!(Decoder::new(side).decode(frame, &mut Vec::new()).is_err(), "{frame:?}");
        }
        // The first part of a longer message, and the next.
        let mut out = Vec::new();
        Decoder::new(Side::Client).decode(&[0x02, 1, 7, 0x80, 1, 8], &mut out).unwrap();
        assert_eq!(out, [7, 8]);
    }
}
