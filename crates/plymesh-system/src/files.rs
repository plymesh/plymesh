//! Files that only the user of a program can read, and secrets.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::Path;

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::fill;

const LOCK_FILE: &str = "lock";

/// Says which file it is about.
pub fn error(path: &Path, e: &io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("{}: {e}", path.display()))
}

/// The user has asked for something that does not work.
pub fn wrong(text: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, text.into())
}

/// Replaces the file in one step, so that a crash leaves the old or the new one. Only the user
/// can read it. On Windows, the directory decides about that.
pub fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension("tmp");
    let result = (|| {
        match fs::remove_file(&temporary) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options.open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    result.map_err(|e| error(path, &e))
}

/// Nothing if there is no such file.
pub fn read(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(path, &e)),
    }
}

/// Creates a directory that other users cannot look into. An existing one stays as it is.
pub fn create_private(directory: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(directory).map_err(|e| error(directory, &e))
}

/// As long as this exists, no other program can use the directory.
pub struct Lock(File);

impl Lock {
    /// `program` is the one that uses such directories.
    pub fn new(directory: &Path, program: &str) -> io::Result<Self> {
        let path = directory.join(LOCK_FILE);
        let lock = File::create(&path).map_err(|e| error(&path, &e))?;
        match lock.try_lock() {
            Ok(()) => Ok(Self(lock)),
            Err(TryLockError::WouldBlock) => {
                let text = format!("{program} is already running");
                Err(io::Error::new(io::ErrorKind::AddrInUse, text))
            }
            Err(TryLockError::Error(e)) => Err(error(&path, &e)),
        }
    }

    /// Otherwise the system does it, which may take a moment.
    pub fn release(&self) {
        let _ = self.0.unlock();
    }
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits: Vec<_> =
        text.chars().map(|c| Some(c.to_digit(16)? as u8)).collect::<Option<_>>()?;
    let is_even = digits.len().is_multiple_of(2);
    is_even.then(|| digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect())
}

pub fn random<const N: usize>() -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    fill(&mut bytes).map_err(|_| io::Error::other("no random numbers available"))?;
    Ok(bytes)
}

/// Something that nobody can guess.
pub fn new_secret() -> io::Result<String> {
    Ok(hex(&random::<32>()?))
}

/// Comparing hashes tells nobody how much of a secret was right.
pub fn hash(secret: &[u8]) -> String {
    hex(digest(&SHA256, secret).as_ref())
}

pub fn is_same(a: &str, b: &str) -> bool {
    hash(a.as_bytes()) == hash(b.as_bytes())
}
