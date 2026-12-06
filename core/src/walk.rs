//! Parallel directory traversal over the scan roots.
use crate::baseline::Meta;
use crate::config::{Matchers, Mode};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

#[derive(Clone, Debug)]
pub struct Root {
    pub path: PathBuf,
    pub recursive: bool,
    pub mode: Mode,
    pub source: &'static str,
}

pub struct Item {
    pub path: PathBuf,
    pub key: String,
    pub meta: Meta,
    pub link: Option<String>,
}

/// Canonicalise, merge duplicates and drop roots already covered by a recursive one.
pub fn build_roots(raw: Vec<Root>) -> Vec<Root> {
    let mut out: Vec<Root> = Vec::new();
    for mut r in raw {
        let Ok(c) = fs::canonicalize(&r.path) else { continue };
        if !c.is_dir() {
            continue;
        }
        r.path = c;
        if let Some(e) = out.iter_mut().find(|e| e.path == r.path) {
            e.recursive |= r.recursive;
            if r.mode == Mode::All {
                e.mode = Mode::All;
            }
            continue;
        }
        out.push(r);
    }
    let snapshot = out.clone();
    out.retain(|r| {
        !snapshot
            .iter()
            .any(|q| q.recursive && q.path != r.path && r.path.starts_with(&q.path) && covers(q, r))
    });
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// A recursive root `q` fully covers `r` unless `r` wants more files (mode All vs Executables).
fn covers(q: &Root, r: &Root) -> bool {
    q.mode == Mode::All || r.mode == Mode::Executables
}

pub fn root_for<'a>(roots: &'a [Root], p: &Path) -> Option<&'a Root> {
    let mut best: Option<&Root> = None;
    for r in roots {
        let hit = if r.recursive {
            p.starts_with(&r.path) && p != r.path
        } else {
            p.parent() == Some(r.path.as_path())
        };
        if hit && best.map_or(true, |b| r.path.as_os_str().len() > b.path.as_os_str().len()) {
            best = Some(r);
        }
    }
    best
}

pub fn under_any_root(roots: &[Root], p: &str) -> bool {
    let p = Path::new(p);
    roots.iter().any(|r| p.starts_with(&r.path))
}

/// Would a file at `p` with metadata `meta` be tracked under the current roots?
pub fn is_candidate(roots: &[Root], m: &Matchers, p: &Path, meta: &Meta) -> bool {
    let Some(r) = root_for(roots, p) else { return false };
    if m.excluded(p) {
        return false;
    }
    if r.mode == Mode::All {
        return true;
    }
    if p.file_name().map_or(false, |n| m.include_name(n)) {
        return true;
    }
    !meta.is_link && meta.mode & 0o111 != 0
}

pub struct Walker<'a> {
    pub roots: &'a [Root],
    pub m: &'a Matchers,
    pub cancel: &'a AtomicBool,
    pub counter: &'a AtomicU64,
    pub unreadable: AtomicU64,
    out: Mutex<Vec<Item>>,
}

impl<'a> Walker<'a> {
    pub fn new(roots: &'a [Root], m: &'a Matchers, cancel: &'a AtomicBool, counter: &'a AtomicU64) -> Self {
        Walker {
            roots,
            m,
            cancel,
            counter,
            unreadable: AtomicU64::new(0),
            out: Mutex::new(Vec::new()),
        }
    }

    pub fn walk(self) -> (Vec<Item>, u64) {
        rayon::scope(|s| {
            for r in self.roots {
                let dev = match fs::metadata(&r.path) {
                    Ok(m) => m.dev(),
                    Err(_) => continue,
                };
                let me = &self;
                s.spawn(move |s| me.dir(s, r, r.path.clone(), dev));
            }
        });
        let n = self.unreadable.load(Ordering::Relaxed);
        (self.out.into_inner().unwrap(), n)
    }

    fn dir<'s>(&'s self, s: &rayon::Scope<'s>, root: &'s Root, dir: PathBuf, dev: u64) {
        if self.cancel.load(Ordering::Relaxed) {
            return;
        }
        let rd = match fs::read_dir(&dir) {
            Ok(r) => r,
            Err(_) => {
                self.unreadable.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        let mut local = Vec::new();
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            let path = ent.path();
            if ft.is_dir() {
                if !root.recursive || self.m.excluded(&path) {
                    continue;
                }
                match fs::symlink_metadata(&path) {
                    Ok(md) if md.dev() == dev => s.spawn(move |s| self.dir(s, root, path, dev)),
                    _ => {}
                }
                continue;
            }
            if !(ft.is_file() || ft.is_symlink()) {
                continue;
            }
            let by_name = root.mode == Mode::All || self.m.include_name(&ent.file_name());
            if !by_name && ft.is_symlink() {
                continue;
            }
            let md = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => {
                    self.unreadable.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            if !by_name && md.mode() & 0o111 == 0 {
                continue;
            }
            if self.m.excluded(&path) {
                continue;
            }
            let link = if ft.is_symlink() {
                fs::read_link(&path).ok().map(|p| p.to_string_lossy().into_owned())
            } else {
                None
            };
            local.push(Item {
                key: path.to_string_lossy().into_owned(),
                path,
                meta: Meta::from_md(&md),
                link,
            });
        }
        self.counter.fetch_add(local.len() as u64, Ordering::Relaxed);
        self.out.lock().unwrap().extend(local);
    }
}
