//! Quarantine store: /var/lib/inspectan/quarantine/<id>/{data,meta.json}, root-only, data mode 000.
use crate::state::{set_mode, State};
use crate::util::{atomic_write, hex, local_time, now_ms, stamp};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct QMeta {
    pub id: String,
    pub orig_path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub is_link: bool,
    pub link_target: Option<String>,
    pub blake3: String,
    pub package: Option<String>,
    pub reason: String,
    pub quarantined_at: i64,
    pub quarantined_at_text: String,
}

fn qdir(st: &State, id: &str) -> Result<PathBuf> {
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        bail!("不正な隔離 ID です");
    }
    Ok(st.quarantine_dir().join(id))
}

fn move_file(from: &Path, to: &Path) -> io::Result<()> {
    match fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
            let md = fs::symlink_metadata(from)?;
            if md.file_type().is_symlink() {
                let t = fs::read_link(from)?;
                std::os::unix::fs::symlink(t, to)?;
            } else {
                fs::copy(from, to)?;
                fs::File::open(to)?.sync_all()?;
            }
            fs::remove_file(from)
        }
        Err(e) => Err(e),
    }
}

pub fn quarantine(st: &State, path: &Path, package: Option<String>, reason: &str) -> Result<QMeta> {
    st.ensure()?;
    let md = fs::symlink_metadata(path).with_context(|| format!("{} が見つかりません", path.display()))?;
    let is_link = md.file_type().is_symlink();
    if !is_link && !md.is_file() {
        bail!("通常ファイル以外は隔離できません");
    }
    let link_target = if is_link {
        Some(fs::read_link(path)?.to_string_lossy().into_owned())
    } else {
        None
    };
    let hash = if is_link {
        hex(&crate::hash::hash_link(link_target.as_deref().unwrap_or("")))
    } else {
        hex(blake3::hash(&fs::read(path)?).as_bytes())
    };
    let now = now_ms();
    let id = format!("{}-{}", stamp(now), &hash[..8]);
    let dir = qdir(st, &id)?;
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let data = dir.join("data");
    move_file(path, &data).with_context(|| format!("{} を移動できません", path.display()))?;
    if !is_link {
        set_mode(&data, 0o000)?;
    }
    let meta = QMeta {
        id: id.clone(),
        orig_path: path.to_string_lossy().into_owned(),
        mode: md.mode(),
        uid: md.uid(),
        gid: md.gid(),
        size: md.size(),
        is_link,
        link_target,
        blake3: hash,
        package,
        reason: reason.to_string(),
        quarantined_at: now,
        quarantined_at_text: local_time(now),
    };
    atomic_write(&dir.join("meta.json"), &serde_json::to_vec_pretty(&meta)?, 0o600)?;
    Ok(meta)
}

pub fn list(st: &State) -> Vec<QMeta> {
    let mut v: Vec<QMeta> = fs::read_dir(st.quarantine_dir())
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| fs::read(e.path().join("meta.json")).ok())
                .filter_map(|d| serde_json::from_slice(&d).ok())
                .collect()
        })
        .unwrap_or_default();
    v.sort_by(|a: &QMeta, b| b.quarantined_at.cmp(&a.quarantined_at));
    v
}

pub fn get(st: &State, id: &str) -> Result<QMeta> {
    let d = qdir(st, id)?;
    let data = fs::read(d.join("meta.json")).context("隔離データが見つかりません")?;
    Ok(serde_json::from_slice(&data)?)
}

pub fn delete(st: &State, id: &str) -> Result<QMeta> {
    let m = get(st, id)?;
    fs::remove_dir_all(qdir(st, id)?)?;
    Ok(m)
}

pub fn restore(st: &State, id: &str) -> Result<QMeta> {
    let m = get(st, id)?;
    let dest = Path::new(&m.orig_path);
    if fs::symlink_metadata(dest).is_ok() {
        bail!("{} に既にファイルがあります", m.orig_path);
    }
    let data = qdir(st, id)?.join("data");
    move_file(&data, dest)?;
    if !m.is_link {
        let c = std::ffi::CString::new(m.orig_path.as_bytes())?;
        unsafe {
            libc::chown(c.as_ptr(), m.uid, m.gid);
        }
        set_mode(dest, m.mode & 0o7777)?;
    }
    fs::remove_dir_all(qdir(st, id)?)?;
    Ok(m)
}
