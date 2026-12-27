//! Canonical encoding: big-endian integers, fixed-size fields written as is, and
//! variable-size fields with a `u16` length prefix. Only for other crates of this project.

use std::net::IpAddr;

use crate::Error;
pub use crate::handshake::sha256;

#[derive(Default)]
pub struct Writer(Vec<u8>);

impl From<Vec<u8>> for Writer {
    /// Appends to what is there.
    fn from(start: Vec<u8>) -> Self {
        Self(start)
    }
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn fixed(mut self, v: &[u8]) -> Self {
        self.0.extend_from_slice(v);
        self
    }

    pub fn u8(self, v: u8) -> Self {
        self.fixed(&[v])
    }

    pub fn u16(self, v: u16) -> Self {
        self.fixed(&v.to_be_bytes())
    }

    pub fn u32(self, v: u32) -> Self {
        self.fixed(&v.to_be_bytes())
    }

    pub fn u64(self, v: u64) -> Self {
        self.fixed(&v.to_be_bytes())
    }

    /// Callers bound the length of every variable field beforehand.
    pub fn var(self, v: &[u8]) -> Self {
        let len = u16::try_from(v.len()).expect("variable field exceeds u16");
        self.u16(len).fixed(v)
    }

    /// The number of bytes and the address.
    pub fn ip(self, ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(ip) => self.u8(4).fixed(&ip.octets()),
            IpAddr::V6(ip) => self.u8(16).fixed(&ip.octets()),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self(buf)
    }

    pub fn fixed(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(len).ok_or(Error::Decode("truncated"))?;
        self.0 = tail;
        Ok(head)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.fixed(N)?.try_into().expect("length checked"))
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub fn var(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u16()?);
        if len > max {
            return Err(Error::Decode("variable field too long"));
        }
        self.fixed(len)
    }

    pub fn ip(&mut self) -> Result<IpAddr, Error> {
        match self.u8()? {
            4 => Ok(self.array::<4>()?.into()),
            16 => Ok(self.array::<16>()?.into()),
            _ => Err(Error::Decode("bad address length")),
        }
    }

    /// The length of a list.
    pub fn count(&mut self, max: usize) -> Result<usize, Error> {
        let n = usize::from(self.u8()?);
        if n > max { Err(Error::TooLarge) } else { Ok(n) }
    }

    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    pub fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() { Ok(()) } else { Err(Error::Decode("trailing bytes")) }
    }
}
