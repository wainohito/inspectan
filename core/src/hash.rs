use md5::{Digest, Md5};
use std::cell::RefCell;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

const BUF: usize = 256 * 1024;

thread_local! {
    static BUFFER: RefCell<Vec<u8>> = RefCell::new(vec![0u8; BUF]);
}

pub struct Digests {
    pub blake3: [u8; 32],
    pub md5: Option<[u8; 16]>,
}

fn open(path: &Path) -> io::Result<fs::File> {
    let base = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(base | libc::O_NOATIME)
        .open(path)
    {
        Ok(f) => Ok(f),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => {
            fs::OpenOptions::new().read(true).custom_flags(base).open(path)
        }
        Err(e) => Err(e),
    }
}

/// Hash a regular file (BLAKE3, plus MD5 when needed for dpkg md5sums).
/// The page cache is released afterwards so scans do not evict the user's working set.
pub fn hash_file(path: &Path, want_md5: bool, bytes: &AtomicU64, cancel: &AtomicBool) -> io::Result<Digests> {
    let mut f = open(path)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(io::Error::new(io::ErrorKind::Other, "通常ファイルではありません"));
    }
    let fd = f.as_raw_fd();
    unsafe {
        libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_SEQUENTIAL);
    }
    let mut b3 = blake3::Hasher::new();
    let mut m5 = if want_md5 { Some(Md5::new()) } else { None };
    let r = BUFFER.with(|buf| -> io::Result<()> {
        let mut buf = buf.borrow_mut();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
            }
            let n = match f.read(&mut buf[..]) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            b3.update(&buf[..n]);
            if let Some(m) = m5.as_mut() {
                m.update(&buf[..n]);
            }
            bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    });
    unsafe {
        libc::posix_fadvise(fd, 0, 0, libc::POSIX_FADV_DONTNEED);
    }
    r?;
    Ok(Digests {
        blake3: *b3.finalize().as_bytes(),
        md5: m5.map(|m| m.finalize().into()),
    })
}

pub fn hash_link(target: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"symlink\0");
    h.update(target.as_bytes());
    *h.finalize().as_bytes()
}
