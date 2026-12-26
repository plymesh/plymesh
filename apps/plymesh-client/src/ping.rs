//! Asks computers of a local network whether they are there. The usual way needs privileges, but
//! all systems have another one for this.

use std::io;
use std::net::Ipv4Addr;
use std::time::Duration;

/// For an answer.
const PATIENCE: Duration = Duration::from_secs(4);

/// Whether the computer answers with the same data.
#[cfg(unix)]
pub async fn ping(to: Ipv4Addr, data: &[u8]) -> io::Result<bool> {
    use std::sync::atomic::{AtomicU32, Ordering};

    use plymesh_netstack::Echo;
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::time::timeout;

    static NEXT: AtomicU32 = AtomicU32::new(0);
    // Linux chooses the first of these itself.
    let [id @ .., a, b] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
    let (id, number) = (u16::from_be_bytes(id) ^ std::process::id() as u16, [a, b]);
    let question = Echo { id, number: u16::from_be_bytes(number), data };
    let new = |kind| Socket::new(Domain::IPV4, kind, Some(Protocol::ICMPV4));
    // Some systems only permit the second, and only to root.
    let socket = new(Type::DGRAM).or_else(|_| new(Type::RAW))?;
    socket.set_nonblocking(true)?;
    socket.connect(&std::net::SocketAddr::from((to, 0)).into())?;
    let socket = tokio::net::UdpSocket::from_std(socket.into())?;
    socket.send(&question.question()).await?;
    let answer = async {
        // With the header of IP, which some systems leave there.
        let mut buf = vec![0; data.len() + 100];
        loop {
            let len = socket.recv(&mut buf).await?;
            let answer = Echo::answer(&buf[..len]);
            if answer.is_some_and(|a| (a.number, a.data) == (question.number, data)) {
                return Ok(true);
            }
        }
    };
    timeout(PATIENCE, answer).await.unwrap_or(Ok(false))
}

#[cfg(windows)]
pub async fn ping(to: Ipv4Addr, data: &[u8]) -> io::Result<bool> {
    let data = data.to_vec();
    tokio::task::spawn_blocking(move || wait(to, &data)).await.map_err(io::Error::other)?
}

#[cfg(windows)]
fn wait(to: Ipv4Addr, data: &[u8]) -> io::Result<bool> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    };

    let size = u16::try_from(data.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // With room for an error, as the documentation asks for. The numbers are for its alignment.
    let room = size_of::<ICMP_ECHO_REPLY>() + data.len() + 8 + 16;
    let mut answers = vec![0_u64; room.div_ceil(8)];
    // SAFETY: This takes no arguments. The handle is closed below.
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: The pointers and sizes belong to memory that lives until this returns. `answers`
    // is aligned for what the system writes there.
    let count = unsafe {
        IcmpSendEcho(
            handle,
            u32::from_ne_bytes(to.octets()),
            data.as_ptr().cast(),
            size,
            std::ptr::null(),
            answers.as_mut_ptr().cast(),
            (answers.len() * 8) as u32,
            PATIENCE.as_millis() as u32,
        )
    };
    // SAFETY: The handle is from above, and nothing uses it any more.
    unsafe { IcmpCloseHandle(handle) };
    // SAFETY: The system has written one of these to the beginning, and otherwise it is zero,
    // which is valid, too.
    let answer = unsafe { &*answers.as_ptr().cast::<ICMP_ECHO_REPLY>() };
    // It could also be that a router does not know the way. Some computers leave out a part of
    // the data.
    Ok(count > 0 && answer.Status == 0 && answer.DataSize == size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn this_computer_answers() {
        for data in [&b""[..], b"hello", &[7; 3000]] {
            match ping(Ipv4Addr::LOCALHOST, data).await {
                Ok(is_there) => assert!(is_there, "{}", data.len()),
                // Not everybody may do this on every Linux.
                Err(e) if cfg!(target_os = "linux") => {
                    assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
                }
                Err(e) => panic!("{e}"),
            }
        }
    }
}
