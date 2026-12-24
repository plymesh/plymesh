//! HTTP proxies, for networks where nothing else leads outside.
//!
//! The proxy is asked to connect to the relay (RFC 9110, section 9.3.6). After that it only
//! passes bytes on. Most proxies let nothing but TLS through, so [WebSocket](crate::websocket)
//! follows.

use crate::Error;
use crate::websocket::{Head, base64, is_host};

/// What to send to the proxy. The host has a port, and the credentials are a user name
/// and a password separated by a colon.
pub fn request(host: &str, credentials: Option<&str>) -> Result<Vec<u8>, Error> {
    if !is_host(host) {
        return Err(Error::Decode("not a host name"));
    }
    let mut out = format!("CONNECT {host} HTTP/1.1\r\nHost: {host}\r\n");
    if let Some(c) = credentials {
        out += &format!("Proxy-Authorization: Basic {}\r\n", base64(c.as_bytes()));
    }
    out += "\r\n";
    Ok(out.into_bytes())
}

/// Checks the start of the response, see [`head_len`](crate::websocket::head_len).
pub fn check(head: &[u8]) -> Result<(), Error> {
    let (status, _) = Head::parse(head)?;
    let mut parts = status.split(' ');
    let is_http = parts.next().is_some_and(|v| v.starts_with("HTTP/1."));
    let code = parts.next().filter(|c| c.len() == 3 && c.bytes().all(|b| b.is_ascii_digit()));
    match code {
        Some(c) if is_http && c.starts_with('2') => Ok(()),
        _ => Err(Error::Decode("the proxy does not connect")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_name_the_relay_and_the_user() {
        let text = |c| String::from_utf8(request("relay.example.com:443", c).unwrap()).unwrap();
        let start = "CONNECT relay.example.com:443 HTTP/1.1\r\nHost: relay.example.com:443\r\n";
        assert_eq!(text(None), format!("{start}\r\n"));
        // From RFC 7617, section 2.
        let login = "Proxy-Authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n";
        assert_eq!(text(Some("Aladdin:open sesame")), format!("{start}{login}"));
        for host in ["", "a:1\r\nX: y", "a b:1", "ä:1", &"a".repeat(1000)] {
            assert!(request(host, None).is_err(), "{host}");
        }
    }

    #[test]
    fn only_success_counts() {
        let good = ["HTTP/1.1 200 OK", "HTTP/1.0 200 Connection established", "HTTP/1.1 204"];
        for line in good {
            check(format!("{line}\r\nVia: x\r\n\r\n").as_bytes()).unwrap();
        }
        let bad = ["HTTP/1.1 407 Proxy Authentication Required", "HTTP/1.1 502 Bad Gateway"];
        let odd = ["", "HTTP/1.1", "HTTP/1.1 2", "HTTP/1.1 2xx OK", "HTTP/2 200", "SSH-2.0 200 x"];
        for line in bad.iter().chain(&odd) {
            assert!(check(format!("{line}\r\n\r\n").as_bytes()).is_err(), "{line}");
        }
        assert!(check(&[0xff; 20]).is_err());
    }
}
