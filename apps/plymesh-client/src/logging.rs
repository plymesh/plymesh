//! Messages for whoever looks after the client.

use std::fs::{self, File, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use tracing_subscriber::EnvFilter;

/// Then a new file is started, and only the last one is kept.
const MAX_SIZE: u64 = 5 << 20;

fn filter(text: &str) -> io::Result<EnvFilter> {
    EnvFilter::try_new(text).map_err(io::Error::other)
}

pub fn to_stderr(level: &str) -> io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(filter(level)?)
        .with_writer(io::stderr)
        .with_ansi(io::stderr().is_terminal())
        .init();
    Ok(())
}

pub fn to_file(level: &str, path: &Path) -> io::Result<()> {
    let file = LogFile::open(path)?;
    tracing_subscriber::fmt()
        .with_env_filter(filter(level)?)
        .with_writer(Mutex::new(file))
        .with_ansi(false)
        .init();
    Ok(())
}

struct LogFile {
    path: PathBuf,
    file: File,
    size: u64,
}

impl LogFile {
    fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { path: path.to_owned(), file, size })
    }
}

impl Write for LogFile {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.size >= MAX_SIZE {
            // It can be renamed while it is open, also on Windows.
            fs::rename(&self.path, self.path.with_extension("old.log"))?;
            *self = Self::open(&self.path)?;
        }
        let written = self.file.write(data)?;
        self.size += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_do_not_grow_forever() {
        let dir = std::env::temp_dir().join(format!("plymesh-client-log-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.log");
        let line = vec![b'x'; 1 << 20];
        for _ in 0..12 {
            // As if the client started again.
            LogFile::open(&path).unwrap().write_all(&line).unwrap();
        }
        let mut sizes: Vec<_> =
            fs::read_dir(&dir).unwrap().map(|f| f.unwrap().metadata().unwrap().len()).collect();
        sizes.sort();
        assert_eq!(sizes, [2 << 20, 5 << 20]);
        fs::remove_dir_all(&dir).unwrap();
    }
}
