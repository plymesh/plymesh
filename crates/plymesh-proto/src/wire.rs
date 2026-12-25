//! Canonical encoding: big-endian integers, fixed-size fields written as is, and
//! variable-size fields with a `u16` length prefix.

use crate::Error;

#[derive(Default)]
pub(crate) struct Writer(Vec<u8>);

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

    pub fn finish(self) -> Vec<u8> {
        self.0
    }
}

pub(crate) struct Reader<'a>(&'a [u8]);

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

    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    pub fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() { Ok(()) } else { Err(Error::Decode("trailing bytes")) }
    }
}
