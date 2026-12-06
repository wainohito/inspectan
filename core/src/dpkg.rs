//! Index of dpkg-managed files: ownership, md5sums (debsums logic), alternatives, diversions.
use crate::util::unhex16;
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub fn dpkg_dir() -> PathBuf {
    std::env::var_os("INSPECTAN_DPKG_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/dpkg"))
}

pub struct Pkg {
    /// "bash" or "libc6:amd64" — the stem of the info/*.list file
    pub stem: String,
    pub name: String,
    /// ctime of info/<stem>.list: when dpkg last unpacked this package
    pub list_ctime: i64,
}

/// Rewrites paths through top-level directory symlinks (merged /usr: /bin -> /usr/bin).
pub struct Normalizer {
    map: Vec<(String, String)>,
}

impl Normalizer {
    pub fn new() -> Normalizer {
        let mut map = Vec::new();
        if let Ok(rd) = fs::read_dir("/") {
            for e in rd.flatten() {
                let p = e.path();
                let is_link = e.file_type().map(|t| t.is_symlink()).unwrap_or(false);
                if is_link && p.is_dir() {
                    if let Ok(c) = fs::canonicalize(&p) {
                        map.push((p.to_string_lossy().into_owned(), c.to_string_lossy().into_owned()));
                    }
                }
            }
        }
        Normalizer { map }
    }

    pub fn norm<'a>(&self, p: &'a str) -> Cow<'a, str> {
        for (from, to) in &self.map {
            if let Some(rest) = p.strip_prefix(from.as_str()) {
                if rest.is_empty() || rest.starts_with('/') {
                    return Cow::Owned(format!("{}{}", to, rest));
                }
            }
        }
        Cow::Borrowed(p)
    }
}

pub enum Owner {
    None,
    Alternatives,
    Pkgs(Vec<u32>),
}

type Md5Map = HashMap<String, [u8; 16]>;

pub struct DpkgIndex {
    dir: PathBuf,
    pub pkgs: Vec<Pkg>,
    by_stem: HashMap<String, u32>,
    owner: HashMap<String, u32>,
    extra: HashMap<String, Vec<u32>>,
    alternatives: HashSet<String>,
    divert_from: HashMap<String, String>,
    md5cache: Mutex<HashMap<u32, Arc<Md5Map>>>,
    pub norm: Normalizer,
}

impl DpkgIndex {
    /// Load the index, keeping only paths for which `in_scope` is true.
    pub fn load(in_scope: &(dyn Fn(&str) -> bool + Sync)) -> Result<DpkgIndex> {
        let dir = dpkg_dir();
        let norm = Normalizer::new();
        let info = dir.join("info");
        let mut lists: Vec<(String, PathBuf)> = fs::read_dir(&info)
            .with_context(|| format!("{} を読めません", info.display()))?
            .flatten()
            .filter_map(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                n.strip_suffix(".list").map(|s| (s.to_string(), e.path()))
            })
            .collect();
        lists.sort();
        let loaded: Vec<(String, i64, Vec<String>)> = lists
            .par_iter()
            .map(|(stem, p)| {
                let ctime = fs::metadata(p)
                    .map(|m| m.ctime() * 1_000_000_000 + m.ctime_nsec())
                    .unwrap_or(0);
                let data = fs::read(p).unwrap_or_default();
                let text = String::from_utf8_lossy(&data);
                let mut paths = Vec::new();
                for line in text.lines() {
                    if line.is_empty() || line == "/." {
                        continue;
                    }
                    let n = norm.norm(line);
                    if in_scope(&n) {
                        paths.push(n.into_owned());
                    }
                }
                (stem.clone(), ctime, paths)
            })
            .collect();

        let mut idx = DpkgIndex {
            dir: dir.clone(),
            pkgs: Vec::with_capacity(loaded.len()),
            by_stem: HashMap::new(),
            owner: HashMap::new(),
            extra: HashMap::new(),
            alternatives: HashSet::new(),
            divert_from: HashMap::new(),
            md5cache: Mutex::new(HashMap::new()),
            norm,
        };
        for (stem, ctime, paths) in loaded {
            let id = idx.pkgs.len() as u32;
            let name = stem.split(':').next().unwrap_or(&stem).to_string();
            idx.by_stem.insert(stem.clone(), id);
            idx.pkgs.push(Pkg {
                stem,
                name,
                list_ctime: ctime,
            });
            for p in paths {
                idx.insert(p, id);
            }
        }
        idx.load_diversions();
        idx.load_alternatives(in_scope);
        Ok(idx)
    }

    fn insert(&mut self, p: String, id: u32) {
        match self.owner.get(&p) {
            None => {
                self.owner.insert(p, id);
            }
            Some(&o) if o == id => {}
            Some(_) => {
                let v = self.extra.entry(p).or_default();
                if !v.contains(&id) {
                    v.push(id);
                }
            }
        }
    }

    fn take_owners(&mut self, p: &str) -> Vec<u32> {
        let mut v = Vec::new();
        if let Some(o) = self.owner.remove(p) {
            v.push(o);
        }
        if let Some(mut e) = self.extra.remove(p) {
            v.append(&mut e);
        }
        v
    }

    fn load_diversions(&mut self) {
        let Ok(text) = fs::read_to_string(self.dir.join("diversions")) else {
            return;
        };
        let lines: Vec<&str> = text.lines().collect();
        for c in lines.chunks(3) {
            if c.len() < 3 {
                break;
            }
            let from = self.norm.norm(c[0]).into_owned();
            let to = self.norm.norm(c[1]).into_owned();
            let diverter = c[2];
            let owners = self.take_owners(&from);
            if owners.is_empty() {
                continue;
            }
            for o in owners {
                if self.pkgs[o as usize].name == diverter {
                    self.insert(from.clone(), o);
                } else {
                    self.insert(to.clone(), o);
                }
            }
            self.divert_from.insert(to, from);
        }
    }

    fn load_alternatives(&mut self, in_scope: &(dyn Fn(&str) -> bool + Sync)) {
        let Ok(rd) = fs::read_dir(self.dir.join("alternatives")) else {
            return;
        };
        for e in rd.flatten() {
            let Ok(text) = fs::read_to_string(e.path()) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            let mut links = Vec::new();
            if lines.len() >= 2 {
                links.push(lines[1]);
                let mut i = 2;
                while i + 1 < lines.len() && !lines[i].is_empty() {
                    links.push(lines[i + 1]);
                    i += 2;
                }
            }
            for l in links {
                let n = self.norm.norm(l).into_owned();
                if in_scope(&n) {
                    self.alternatives.insert(n);
                }
            }
        }
    }

    pub fn owner(&self, path: &str) -> Owner {
        let mut v = Vec::new();
        if let Some(&o) = self.owner.get(path) {
            v.push(o);
        }
        if let Some(e) = self.extra.get(path) {
            v.extend_from_slice(e);
        }
        if !v.is_empty() {
            Owner::Pkgs(v)
        } else if self.alternatives.contains(path) {
            Owner::Alternatives
        } else {
            Owner::None
        }
    }

    pub fn owned_count(&self) -> usize {
        self.owner.len()
    }

    pub fn pkg_by_stem(&self, stem: &str) -> Option<u32> {
        self.by_stem.get(stem).copied()
    }

    fn md5map(&self, pkg: u32) -> Arc<Md5Map> {
        if let Some(m) = self.md5cache.lock().unwrap().get(&pkg) {
            return m.clone();
        }
        let mut m = Md5Map::new();
        let p = self
            .dir
            .join("info")
            .join(format!("{}.md5sums", self.pkgs[pkg as usize].stem));
        if let Ok(data) = fs::read(&p) {
            for line in String::from_utf8_lossy(&data).lines() {
                if line.len() < 35 {
                    continue;
                }
                let (h, rest) = line.split_at(32);
                let rel = rest.trim_start();
                if let Some(d) = unhex16(h) {
                    let full = format!("/{}", rel);
                    m.insert(self.norm.norm(&full).into_owned(), d);
                }
            }
        }
        let m = Arc::new(m);
        self.md5cache.lock().unwrap().insert(pkg, m.clone());
        m
    }

    /// md5 recorded by `pkg` for the file now living at `path`.
    pub fn expected_md5(&self, pkg: u32, path: &str) -> Option<[u8; 16]> {
        let key = self.divert_from.get(path).map(|s| s.as_str()).unwrap_or(path);
        self.md5map(pkg).get(key).copied()
    }
}

pub fn valid_pkg_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() < 200
        && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+-.:".contains(c))
        && !s.starts_with('-')
}

pub fn path_under(p: &str, root: &Path) -> bool {
    Path::new(p).starts_with(root)
}
