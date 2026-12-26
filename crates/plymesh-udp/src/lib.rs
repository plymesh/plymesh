//! Sends many UDP packets at once. Only for the other packages of Plymesh.
//!
//! Handing over a packet often takes the system longer than everything else that is done for
//! it. Linux since 4.18 and Windows since 10 2004 take many packets for the same destination
//! together and separate them at the very end, maybe even in the network card. Elsewhere, they
//! are sent one by one.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::SocketAddr;

use socket2::{MsgHdr, SockAddr, SockRef};
use tokio::io::Interest;
use tokio::net::UdpSocket;

/// The most that Linux takes at once.
const MAX_COUNT: usize = 64;
/// They have to fit into one packet of the largest size, with all headers.
const MAX_BYTES: usize = 65_000;
/// The system does not support it after all if it fails this often in a row.
const MAX_FAILURES: u32 = 8;

/// Packets that wait for being sent, and where to.
pub type Queue = VecDeque<(Vec<u8>, SocketAddr)>;

/// For one socket.
#[derive(Debug)]
pub struct Sender {
    can_join: bool,
    failures: u32,
}

impl Sender {
    pub fn new(socket: &UdpSocket) -> Self {
        Self { can_join: system::can_join(socket), failures: 0 }
    }

    /// Sends what is in the queue. What is left there has to wait until the socket is writable
    /// again. Returns how many packets the system has refused. These are gone.
    pub fn send(&mut self, socket: &UdpSocket, queue: &mut Queue) -> usize {
        let mut refused = 0;
        while !queue.is_empty() {
            let mut count = if self.can_join { joinable(queue) } else { 1 };
            if count > 1 {
                match send_joined(socket, queue, count) {
                    Ok(()) => {
                        self.failures = 0;
                        queue.drain(..count);
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // Some network cards and small links cannot do it, or it has nothing to do
                    // with that.
                    Err(_) => {
                        self.failures += 1;
                        self.can_join = self.failures < MAX_FAILURES;
                    }
                }
            }
            while count > 0
                && let Some((packet, to)) = queue.front()
            {
                match socket.try_send_to(packet, *to) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return refused,
                    result => refused += usize::from(result.is_err()),
                }
                queue.pop_front();
                count -= 1;
            }
        }
        refused
    }
}

/// How many packets at the front have the same destination and size. The last one can be
/// smaller.
fn joinable(queue: &Queue) -> usize {
    let Some((first, to)) = queue.front() else { return 0 };
    if first.is_empty() {
        return 1;
    }
    let most = MAX_COUNT.min(MAX_BYTES / first.len());
    let fits = |(p, t): &&(Vec<u8>, SocketAddr)| t == to && p.len() <= first.len();
    let mut same = queue.iter().take(most).take_while(fits);
    let full = same.clone().take_while(|(p, _)| p.len() == first.len()).count();
    // An empty one would be lost.
    full + usize::from(same.nth(full).is_some_and(|(p, _)| !p.is_empty()))
}

fn send_joined(socket: &UdpSocket, queue: &Queue, count: usize) -> io::Result<()> {
    let Some((first, to)) = queue.front() else { return Ok(()) };
    let mut parts = [IoSlice::new(&[]); MAX_COUNT];
    for (part, (packet, _)) in parts.iter_mut().zip(queue).take(count) {
        *part = IoSlice::new(packet);
    }
    let to = SockAddr::from(*to);
    let control = system::Control::new(first.len());
    let message =
        MsgHdr::new().with_addr(&to).with_buffers(&parts[..count]).with_control(control.bytes());
    socket.try_io(Interest::WRITABLE, || SockRef::from(socket).sendmsg(&message, 0)).map(drop)
}

/// Both systems use the same format for telling the size of the packets.
#[cfg(any(target_os = "linux", target_os = "android", windows))]
mod system {
    use tokio::net::UdpSocket;

    #[cfg(not(windows))]
    use libc::{SOL_UDP as LEVEL, UDP_SEGMENT as OPTION};
    #[cfg(windows)]
    use windows_sys::Win32::Networking::WinSock::{
        IPPROTO_UDP as LEVEL, UDP_SEND_MSG_SIZE as OPTION,
    };

    #[cfg(windows)]
    type Size = u32;
    #[cfg(not(windows))]
    type Size = u16;

    const WORD: usize = size_of::<usize>();
    const HEADER: usize = WORD + 8;
    const LEN: usize = HEADER + size_of::<Size>();
    const SPACE: usize = LEN.next_multiple_of(WORD);

    /// A control message with the size of each packet.
    #[repr(align(8))]
    pub struct Control([u8; SPACE]);

    impl Control {
        pub fn new(size: usize) -> Self {
            let mut out = [0; SPACE];
            out[..WORD].copy_from_slice(&LEN.to_ne_bytes());
            out[WORD..WORD + 4].copy_from_slice(&LEVEL.to_ne_bytes());
            out[WORD + 4..HEADER].copy_from_slice(&OPTION.to_ne_bytes());
            out[HEADER..LEN].copy_from_slice(&(size as Size).to_ne_bytes());
            Self(out)
        }

        pub fn bytes(&self) -> &[u8] {
            &self.0
        }
    }

    /// Older systems would ignore the size, and send one huge packet.
    #[cfg(windows)]
    pub fn can_join(socket: &UdpSocket) -> bool {
        use std::os::windows::io::AsRawSocket;

        let mut value = 0_u32;
        let mut len = size_of::<u32>() as i32;
        // SAFETY: the socket is open, and `len` is the size of `value`.
        let result = unsafe {
            windows_sys::Win32::Networking::WinSock::getsockopt(
                socket.as_raw_socket() as usize,
                LEVEL,
                OPTION,
                (&raw mut value).cast(),
                &mut len,
            )
        };
        result == 0
    }

    /// Older systems would ignore the size, and send one huge packet.
    #[cfg(not(windows))]
    pub fn can_join(socket: &UdpSocket) -> bool {
        use std::os::fd::AsRawFd;

        let mut value: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the socket is open, and `len` is the size of `value`.
        let result = unsafe {
            libc::getsockopt(socket.as_raw_fd(), LEVEL, OPTION, (&raw mut value).cast(), &mut len)
        };
        result == 0
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod system {
    use tokio::net::UdpSocket;

    pub struct Control;

    impl Control {
        pub fn new(_: usize) -> Self {
            Self
        }

        pub fn bytes(&self) -> &[u8] {
            &[]
        }
    }

    pub fn can_join(_: &UdpSocket) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;

    async fn socket() -> (UdpSocket, SocketAddr) {
        let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = s.local_addr().unwrap();
        (s, addr)
    }

    fn packet(number: usize, len: usize) -> Vec<u8> {
        (0..len).map(|i| (number + i) as u8).collect()
    }

    #[tokio::test]
    async fn packets_of_the_same_size_belong_together() {
        let [(_, a), (_, b)] = [socket().await, socket().await];
        let count = |sizes: &[(usize, SocketAddr)]| {
            joinable(&sizes.iter().map(|(len, to)| (packet(0, *len), *to)).collect())
        };
        assert_eq!(count(&[]), 0);
        assert_eq!(count(&[(9, a), (9, a), (9, b)]), 2);
        assert_eq!(count(&[(9, a), (9, a), (5, a), (5, a)]), 3);
        assert_eq!(count(&[(5, a), (9, a)]), 1);
        assert_eq!(count(&[(9, a), (0, a)]), 1);
        assert_eq!(count(&[(0, a), (0, a)]), 1);
        assert_eq!(count(&[(9, a); 100]), MAX_COUNT);
        assert_eq!(count(&[(1232, a); 100]), 52);
    }

    /// Whether the system joins them or not, all arrive as they were.
    #[tokio::test]
    async fn everything_arrives_unchanged() {
        let ((from, _), (a, to_a), (b, to_b)) = (socket().await, socket().await, socket().await);
        let mut sender = Sender::new(&from);
        println!("joins packets: {}", sender.can_join);
        for can_join in [sender.can_join, false] {
            sender.can_join = can_join;
            let sizes = [1200, 1200, 1200, 700, 1, 1, 0, 1232, 1232, 1200].repeat(4);
            for (receiver, to) in [(&a, to_a), (&b, to_b)] {
                let packets = sizes.iter().enumerate().map(|(i, len)| packet(i, *len));
                let mut queue: Queue = packets.clone().map(|p| (p, to)).collect();
                while !queue.is_empty() {
                    from.writable().await.unwrap();
                    assert_eq!(sender.send(&from, &mut queue), 0);
                }
                let mut buf = [0; 2000];
                for expected in packets {
                    let received = timeout(Duration::from_secs(5), receiver.recv_from(&mut buf));
                    let (len, _) = received.await.expect("lost").unwrap();
                    assert!(buf[..len] == expected, "{len} instead of {}", expected.len());
                }
            }
            assert_eq!(sender.can_join, can_join);
        }
    }

    #[tokio::test]
    async fn refused_packets_do_not_stop_others() {
        let ((from, _), (a, to)) = (socket().await, socket().await);
        let mut sender = Sender::new(&from);
        // IPv6 does not work with this socket.
        let bad = SocketAddr::new(std::net::Ipv6Addr::LOCALHOST.into(), to.port());
        let mut queue: Queue = [bad, bad, to].map(|to| (packet(0, 9), to)).into();
        from.writable().await.unwrap();
        assert_eq!(sender.send(&from, &mut queue), 2);
        assert!(queue.is_empty());
        let mut buf = [0; 99];
        let received = timeout(Duration::from_secs(5), a.recv_from(&mut buf)).await;
        assert_eq!(received.expect("lost").unwrap().0, 9);
    }
}
