//! Virtual network interfaces, which need privileges. The packets that this computer sends to
//! other members of a network come out of one, and go in where they arrive.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use plymesh_netstack::MTU;
use tokio::sync::mpsc;
use tracing::debug;

use crate::lock;
use crate::names::Names;

/// Packets that are read together at most.
const BATCH: usize = 128;
/// Memory that is kept for writing, for this many batches.
const MAX_SPARE: usize = 2;

/// What an interface should be like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct About {
    /// The name of the network.
    pub network: String,
    pub ipv4: (Ipv4Addr, u8),
    pub ipv6: (Ipv6Addr, u8),
    /// Answers questions about names. No computer has this address.
    pub server: Ipv4Addr,
}

/// Where interfaces come from.
#[derive(Clone, Default)]
pub enum Interfaces {
    /// There are none, and networks only serve this program.
    #[default]
    None,
    System,
    /// Only for tests: whoever has the other end gets the ends of all interfaces.
    Memory(mpsc::UnboundedSender<MemoryInterface>),
}

/// The other end of an interface that the system does not know.
pub struct MemoryInterface {
    pub about: About,
    /// Packets that leave this computer.
    pub send: mpsc::Sender<Vec<u8>>,
    /// Those that arrive.
    pub recv: mpsc::Receiver<Vec<u8>>,
}

enum Kind {
    System(system::Device),
    Memory(Mutex<Option<mpsc::Receiver<Vec<u8>>>>, mpsc::Sender<Vec<u8>>),
}

pub struct Interface {
    kind: Kind,
    /// What the system calls it.
    pub name: String,
    names: Result<Option<Names>, String>,
    /// New memory for each packet would take more time than everything else.
    spare: Mutex<Vec<Buffers>>,
}

impl Interfaces {
    /// This can take seconds. Everything about the interface is gone when it is dropped, even
    /// if the program crashes.
    pub fn create(&self, about: &About) -> io::Result<Interface> {
        match self {
            Self::None => Err(io::ErrorKind::Unsupported.into()),
            Self::System => {
                let (device, name) = system::create(about)?;
                let names = Names::new(about, &name).map(Some).map_err(|e| e.to_string());
                Ok(Interface { names, ..Interface::new(Kind::System(device), name) })
            }
            Self::Memory(all) => {
                let ((send, outgoing), (arrived, recv)) = (mpsc::channel(256), mpsc::channel(256));
                let other = MemoryInterface { about: about.clone(), send, recv };
                all.send(other).map_err(|_| io::ErrorKind::BrokenPipe)?;
                let kind = Kind::Memory(Mutex::new(Some(outgoing)), arrived);
                Ok(Interface::new(kind, "memory".into()))
            }
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }
}

impl Interface {
    fn new(kind: Kind, name: String) -> Self {
        Self { kind, name, names: Ok(None), spare: Mutex::default() }
    }

    /// Why the system does not know the names of members.
    pub fn names_error(&self) -> Option<&str> {
        self.names.as_ref().err().map(String::as_str)
    }

    pub fn writer(&self) -> Writer<'_> {
        Writer { interface: self, buffers: None }
    }
}

/// Reads packets of one interface.
pub struct Reader {
    /// For what the system hands over at once.
    #[cfg(target_os = "linux")]
    raw: Vec<u8>,
    packets: Vec<Vec<u8>>,
    sizes: Vec<usize>,
    count: usize,
    memory: Option<mpsc::Receiver<Vec<u8>>>,
}

impl Reader {
    /// There can only be one for each interface.
    pub fn new(interface: &Interface) -> Self {
        let memory = match &interface.kind {
            Kind::System(_) => None,
            Kind::Memory(packets, _) => lock(packets).take(),
        };
        Self {
            #[cfg(target_os = "linux")]
            raw: vec![0; tun_rs::VIRTIO_NET_HDR_LEN + usize::from(u16::MAX)],
            packets: vec![vec![0; MTU]; BATCH],
            sizes: vec![0; BATCH],
            count: 0,
            memory,
        }
    }

    /// Waits for packets, and returns all that are there.
    pub async fn read(
        &mut self,
        interface: &Interface,
    ) -> io::Result<impl Iterator<Item = &mut [u8]>> {
        self.count = 0;
        match (&interface.kind, &mut self.memory) {
            (Kind::System(device), _) => system::read(device, self).await?,
            (_, Some(packets)) => {
                let packet = packets.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
                self.sizes[0] = packet.len().min(MTU);
                self.packets[0][..self.sizes[0]].copy_from_slice(&packet[..self.sizes[0]]);
                self.count = 1;
            }
            _ => return Err(io::ErrorKind::BrokenPipe.into()),
        }
        let all = self.packets.iter_mut().zip(&self.sizes).take(self.count);
        Ok(all.map(|(p, n)| &mut p[..*n]))
    }
}

/// The first of `packets` are in use.
#[derive(Default)]
struct Buffers {
    packets: Vec<Vec<u8>>,
    count: usize,
    more: system::More,
}

/// Packets that are written together.
pub struct Writer<'a> {
    interface: &'a Interface,
    /// Often there is nothing to write.
    buffers: Option<Buffers>,
}

impl Writer<'_> {
    pub fn push(&mut self, packet: &[u8]) {
        let spare = || lock(&self.interface.spare).pop().unwrap_or_default();
        let Buffers { packets, count, .. } = self.buffers.get_or_insert_with(spare);
        if *count == packets.len() {
            packets.push(Vec::with_capacity(system::ROOM));
        }
        let out = &mut packets[*count];
        out.clear();
        out.resize(system::HEADER, 0);
        out.extend_from_slice(packet);
        *count += 1;
    }

    pub fn is_full(&self) -> bool {
        self.buffers.as_ref().is_some_and(|b| b.count >= BATCH)
    }

    /// What the system does not take is lost.
    pub async fn write(&mut self) {
        let Some(Buffers { packets, count, more }) = &mut self.buffers else { return };
        let packets = &mut packets[..std::mem::take(count)];
        if packets.is_empty() {
            return;
        }
        let result = match &self.interface.kind {
            Kind::System(device) => system::write(device, packets, more).await,
            Kind::Memory(_, sender) => {
                packets.iter().for_each(|p| drop(sender.try_send(p[system::HEADER..].to_vec())));
                Ok(())
            }
        };
        if let Err(error) = result {
            debug!(interface = self.interface.name, %error, "cannot hand over packets");
        }
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let Some(mut buffers) = self.buffers.take() else { return };
        buffers.count = 0;
        let mut spare = lock(&self.interface.spare);
        if spare.len() < MAX_SPARE {
            spare.push(buffers);
        }
    }
}

/// Whether the system would send packets for this network somewhere else than to where it sends
/// everything. Then another program or a real network has it already.
pub fn is_taken(address: IpAddr) -> bool {
    let source = |to: IpAddr| {
        let any: IpAddr =
            if to.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        // Nothing is sent.
        let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
        socket.connect((to, 9)).ok()?;
        Some(socket.local_addr().ok()?.ip())
    };
    // Addresses for documentation, which nobody has special routes for.
    let usual: IpAddr = if address.is_ipv4() {
        Ipv4Addr::new(203, 0, 113, 1).into()
    } else {
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into()
    };
    source(address).is_some_and(|ip| source(usual) != Some(ip))
}

/// With all segments of TCP together, if there are several.
#[cfg(target_os = "linux")]
mod system {
    use std::path::Path;

    use tun_rs::{AsyncDevice, DeviceBuilder, GROTable, VIRTIO_NET_HDR_LEN};

    use super::*;

    pub type Device = AsyncDevice;

    pub fn create(about: &About) -> io::Result<(Device, String)> {
        // The system allows 15 bytes.
        let start = &about.network[..about.network.len().min(10)];
        let names =
            std::iter::once(format!("pm-{start}")).chain((2..10).map(|n| format!("pm-{start}{n}")));
        let is_free = |name: &String| !Path::new("/sys/class/net").join(name).exists();
        let name = { names }.find(is_free).ok_or(io::ErrorKind::AddrInUse)?;
        let device = DeviceBuilder::new()
            .name(&name)
            .ipv4(about.ipv4.0, about.ipv4.1, None)
            .ipv6(about.ipv6.0, about.ipv6.1)
            .mtu(MTU as u16)
            .offload(true)
            .build_async()?;
        Ok((device, name))
    }

    pub async fn read(device: &Device, r: &mut Reader) -> io::Result<()> {
        r.count = device.recv_multiple(&mut r.raw, &mut r.packets, &mut r.sizes, 0).await?;
        Ok(())
    }

    /// The next segments of a connection are only added to a packet if there is room for them.
    pub const ROOM: usize = HEADER + u16::MAX as usize;
    pub const HEADER: usize = VIRTIO_NET_HDR_LEN;
    pub type More = GROTable;

    pub async fn write(d: &Device, packets: &mut [Vec<u8>], table: &mut More) -> io::Result<()> {
        d.send_multiple(table, packets, HEADER).await.map(|_| ())
    }
}

#[cfg(any(target_os = "macos", windows))]
mod system {
    use tun_rs::DeviceBuilder;

    use super::*;

    #[cfg(not(windows))]
    pub type Device = tun_rs::AsyncDevice;

    /// The system blocks what arrives from networks that it does not know.
    #[cfg(windows)]
    pub struct Device {
        device: tun_rs::AsyncDevice,
        _rule: crate::firewall::Rule,
    }

    #[cfg(windows)]
    impl std::ops::Deref for Device {
        type Target = tun_rs::AsyncDevice;

        fn deref(&self) -> &Self::Target {
            &self.device
        }
    }

    pub fn create(about: &About) -> io::Result<(Device, String)> {
        let builder = DeviceBuilder::new()
            .ipv4(about.ipv4.0, about.ipv4.1, None)
            .ipv6(about.ipv6.0, about.ipv6.1)
            .mtu(MTU as u16);
        // On macOS, it is always "utun" with a number.
        #[cfg(windows)]
        let builder = {
            // The library that comes with this program, and not one from somewhere else.
            let library = std::env::current_exe()?.with_file_name("wintun.dll");
            let library = library.to_str().ok_or(io::ErrorKind::InvalidFilename)?;
            let name = format!("Plymesh {}", about.network);
            builder.name(name).description("Plymesh").wintun_file(library.to_owned())
        };
        let device = builder.build_async()?;
        let name = device.name()?;
        #[cfg(windows)]
        let device = Device { device, _rule: crate::firewall::Rule::new(about) };
        Ok((device, name))
    }

    pub async fn read(device: &Device, r: &mut Reader) -> io::Result<()> {
        r.sizes[0] = device.recv(&mut r.packets[0]).await?;
        r.count = 1;
        while r.count < BATCH
            && let Ok(n) = device.try_recv(&mut r.packets[r.count])
        {
            r.sizes[r.count] = n;
            r.count += 1;
        }
        Ok(())
    }

    pub const ROOM: usize = MTU;
    pub const HEADER: usize = 0;
    pub type More = ();

    pub async fn write(d: &Device, packets: &mut [Vec<u8>], (): &mut More) -> io::Result<()> {
        let mut result = Ok(());
        for packet in packets {
            result = d.send(packet).await.map(|_| ());
        }
        result
    }
}
