use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;

pub const BASELINE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Meta {
    pub ino: u64,
    pub size: u64,
    pub mtime_ns: i64,
    pub ctime_ns: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_link: bool,
}

impl Meta {
    pub fn from_md(md: &Metadata) -> Meta {
        Meta {
            ino: md.ino(),
            size: md.size(),
            mtime_ns: md.mtime() * 1_000_000_000 + md.mtime_nsec(),
            ctime_ns: md.ctime() * 1_000_000_000 + md.ctime_nsec(),
            mode: md.mode(),
            uid: md.uid(),
            gid: md.gid(),
            is_link: md.file_type().is_symlink(),
        }
    }

    /// Permission / ownership identity (content-independent).
    pub fn perm_eq(&self, o: &Meta) -> bool {
        self.mode == o.mode && self.uid == o.uid && self.gid == o.gid && self.is_link == o.is_link
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Package,
    Alternatives,
    Initial,
    AutoAccepted,
    Approved,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileEntry {
    pub meta: Meta,
    pub hash: [u8; 32],
    pub link: Option<String>,
    pub pkg: Option<String>,
    pub origin: Origin,
    pub seen_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ShellKind {
    Path,
    Preload,
    LibPath,
    Source,
}

impl ShellKind {
    pub fn label(&self) -> &'static str {
        match self {
            ShellKind::Path => "PATH",
            ShellKind::Preload => "LD_PRELOAD",
            ShellKind::LibPath => "LD_LIBRARY_PATH",
            ShellKind::Source => "source",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShellItem {
    pub kind: ShellKind,
    pub value: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ShellEntry {
    pub hash: [u8; 32],
    pub items: Vec<ShellItem>,
    pub seen_at: i64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Baseline {
    pub version: u32,
    pub created_at: i64,
    pub updated_at: i64,
    pub files: HashMap<String, FileEntry>,
    pub shell: HashMap<String, ShellEntry>,
}

impl Baseline {
    pub fn new(now_ns: i64) -> Baseline {
        Baseline {
            version: BASELINE_VERSION,
            created_at: now_ns,
            updated_at: now_ns,
            files: HashMap::new(),
            shell: HashMap::new(),
        }
    }
}
