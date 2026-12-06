use crate::baseline::{Baseline, BASELINE_VERSION};
use crate::util::atomic_write;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

/// Persistent state under /var/lib/inspectan.
pub struct State {
    pub dir: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Status {
    pub last_scan_ns: i64,
    pub last_result: String,
    pub last_report_id: String,
    pub last_origin: String,
}

pub struct Lock {
    _f: fs::File,
}

impl State {
    pub fn new() -> State {
        let dir = std::env::var_os("INSPECTAN_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/inspectan"));
        State { dir }
    }

    pub fn baseline_path(&self) -> PathBuf {
        self.dir.join("baseline.bin")
    }
    pub fn status_path(&self) -> PathBuf {
        self.dir.join("status.json")
    }
    pub fn reports_dir(&self) -> PathBuf {
        self.dir.join("reports")
    }
    pub fn quarantine_dir(&self) -> PathBuf {
        self.dir.join("quarantine")
    }
    pub fn firstboot_marker(&self) -> PathBuf {
        self.dir.join("firstboot-pending")
    }

    pub fn ensure(&self) -> io::Result<()> {
        let mut b = fs::DirBuilder::new();
        b.recursive(true).mode(0o755);
        b.create(&self.dir)?;
        let mut p = fs::DirBuilder::new();
        p.recursive(true).mode(0o700);
        p.create(self.reports_dir())?;
        p.create(self.quarantine_dir())?;
        Ok(())
    }

    /// Exclusive lock for anything that modifies state. `wait=false` returns None when busy.
    pub fn lock(&self, wait: bool) -> io::Result<Option<Lock>> {
        self.ensure()?;
        let f = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(self.dir.join("lock"))?;
        let op = if wait { libc::LOCK_EX } else { libc::LOCK_EX | libc::LOCK_NB };
        let r = unsafe { libc::flock(f.as_raw_fd(), op) };
        if r != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(None);
            }
            return Err(e);
        }
        Ok(Some(Lock { _f: f }))
    }

    pub fn is_busy(&self) -> bool {
        match self.lock(false) {
            Ok(Some(_)) => false,
            Ok(None) => true,
            Err(_) => false,
        }
    }

    pub fn has_baseline(&self) -> bool {
        self.baseline_path().exists()
    }

    pub fn load_baseline(&self) -> Result<Option<Baseline>> {
        let p = self.baseline_path();
        let data = match fs::read(&p) {
            Ok(d) => d,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context("ベースラインを読めません"),
        };
        let b: Baseline = bincode::deserialize(&data).context("ベースラインが破損しています")?;
        if b.version != BASELINE_VERSION {
            bail!("ベースラインの形式が異なります (version {})", b.version);
        }
        Ok(Some(b))
    }

    pub fn save_baseline(&self, b: &Baseline) -> Result<()> {
        self.ensure()?;
        let data = bincode::serialize(b)?;
        atomic_write(&self.baseline_path(), &data, 0o600)?;
        Ok(())
    }

    pub fn load_status(&self) -> Status {
        fs::read(self.status_path())
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .unwrap_or_default()
    }

    pub fn save_status(&self, s: &Status) -> Result<()> {
        self.ensure()?;
        atomic_write(&self.status_path(), &serde_json::to_vec_pretty(s)?, 0o644)?;
        Ok(())
    }

    pub fn save_report(&self, id: &str, report: &serde_json::Value) -> Result<()> {
        self.ensure()?;
        let data = serde_json::to_vec_pretty(report)?;
        let dir = self.reports_dir();
        atomic_write(&dir.join(format!("{}.json", id)), &data, 0o600)?;
        atomic_write(&dir.join("last.json"), &data, 0o600)?;
        // keep the 30 newest
        let mut names: Vec<String> = fs::read_dir(&dir)?
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".json") && n != "last.json")
            .collect();
        names.sort();
        if names.len() > 30 {
            for n in &names[..names.len() - 30] {
                let _ = fs::remove_file(dir.join(n));
            }
        }
        Ok(())
    }

    pub fn last_report(&self) -> Option<serde_json::Value> {
        fs::read(self.reports_dir().join("last.json"))
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
    }

    pub fn write_last_report(&self, report: &serde_json::Value) -> Result<()> {
        let data = serde_json::to_vec_pretty(report)?;
        atomic_write(&self.reports_dir().join("last.json"), &data, 0o600)?;
        if let Some(id) = report.get("id").and_then(|v| v.as_str()) {
            let p = self.reports_dir().join(format!("{}.json", id));
            if p.exists() {
                atomic_write(&p, &data, 0o600)?;
            }
        }
        Ok(())
    }
}

pub fn set_mode(p: &std::path::Path, mode: u32) -> io::Result<()> {
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}
