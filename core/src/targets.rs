//! The directories a scan covers on this machine, and why each one is there.
//!
//! `raw_roots` is what the scan itself uses; `describe` turns the same list into the
//! "対象" tab's JSON: the roots after merging, where each came from, the configured
//! directories this OS does not have, and the top-level links (/bin → /usr/bin) that
//! lead into a root.
use crate::baseline::ShellKind;
use crate::config::{config_path, Config, Mode};
use crate::shellcfg::{self, ShellFile};
use crate::walk::{self, Root};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};

/// A root before merging, with the file or setting that asked for it.
pub struct Raw {
    pub root: Root,
    pub from: String,
}

pub fn raw_roots(cfg: &Config, shell_files: &[ShellFile]) -> Vec<Raw> {
    let conf = if config_path().exists() {
        format!("{} または既定の設定", config_path().display())
    } else {
        "既定の設定".to_string()
    };
    let mut raw: Vec<Raw> = cfg
        .roots
        .iter()
        .map(|r| Raw {
            root: Root { path: PathBuf::from(&r.path), recursive: r.recursive, mode: r.mode, source: "config" },
            from: conf.clone(),
        })
        .collect();
    for f in shell_files {
        for it in &f.items {
            if !it.value.starts_with('/') || it.value.contains('$') {
                continue;
            }
            let mode = match it.kind {
                ShellKind::Path => Mode::All,
                ShellKind::LibPath => Mode::Executables,
                _ => continue,
            };
            raw.push(Raw {
                root: Root { path: it.value.clone().into(), recursive: false, mode, source: "shell" },
                from: f.path.clone(),
            });
        }
    }
    if cfg.ldconf {
        for d in shellcfg::ld_dirs() {
            raw.push(Raw {
                root: Root { path: d.into(), recursive: false, mode: Mode::Executables, source: "ldconf" },
                from: "/etc/ld.so.conf".into(),
            });
        }
    }
    raw
}

/// What kind of place a configured root is, for grouping in the GUI.
fn group(r: &Root) -> &'static str {
    match r.source {
        "shell" => "shell",
        "ldconf" => "ldconf",
        _ => {
            let p = r.path.to_string_lossy();
            let gnustep = ["/Applications", "/Library", "/usr/NextSpace", "/usr/GNUstep", "/usr/lib/GNUstep", "/usr/local/lib/GNUstep"];
            let autorun = ["/etc/systemd", "/etc/cron", "/var/spool/cron", "/etc/init.d", "/etc/xdg/autostart"];
            if gnustep.iter().any(|g| p == *g || p.starts_with(&format!("{}/", g))) {
                "gnustep"
            } else if autorun.iter().any(|g| p.starts_with(g)) {
                "autorun"
            } else {
                "system"
            }
        }
    }
}

fn mode_name(m: Mode) -> &'static str {
    match m {
        Mode::All => "all",
        Mode::Executables => "executables",
    }
}

fn os_name() -> String {
    let t = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let field = |k: &str| {
        t.lines()
            .find_map(|l| l.strip_prefix(k))
            .map(|v| v.trim_matches('"').to_string())
    };
    field("PRETTY_NAME=").or_else(|| field("NAME=")).unwrap_or_else(|| "Linux".into())
}

fn push_unique(v: &mut Vec<String>, s: &str) {
    if !v.iter().any(|x| x == s) {
        v.push(s.to_string());
    }
}

/// The root a directory falls under: itself, or the deepest recursive root above it.
fn dir_root<'a>(roots: &'a [Root], d: &Path) -> Option<&'a Root> {
    roots.iter().find(|r| r.path == d).or_else(|| {
        roots
            .iter()
            .filter(|r| r.recursive && d.starts_with(&r.path))
            .max_by_key(|r| r.path.as_os_str().len())
    })
}

/// usrmerge and friends: /bin, /sbin, /lib … are links into /usr.
fn top_links(roots: &[Root]) -> Vec<(String, String)> {
    let Ok(rd) = fs::read_dir("/") else { return Vec::new() };
    let mut v: Vec<(String, String)> = rd
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_symlink()).unwrap_or(false))
        .filter_map(|e| {
            let p = e.path();
            let c = fs::canonicalize(&p).ok()?;
            if !c.is_dir() || dir_root(roots, &c).is_none() {
                return None;
            }
            Some((p.to_string_lossy().into_owned(), c.to_string_lossy().into_owned()))
        })
        .collect();
    v.sort();
    v
}

pub fn describe(cfg: &Config) -> Value {
    let shell_files = shellcfg::collect(&cfg.shell);
    let raw = raw_roots(cfg, &shell_files);
    let roots = walk::build_roots(raw.iter().map(|r| r.root.clone()).collect());

    let links = top_links(&roots);
    let mut out: Vec<Value> = Vec::new();
    for r in &roots {
        let mut from: Vec<String> = Vec::new();
        let mut aliases: Vec<String> = Vec::new();
        let mut covers: Vec<String> = Vec::new();
        for x in &raw {
            let Ok(c) = fs::canonicalize(&x.root.path) else { continue };
            if c == r.path {
                push_unique(&mut from, &x.from);
                if x.root.path != r.path {
                    push_unique(&mut aliases, &x.root.path.to_string_lossy());
                }
            } else if dir_root(&roots, &c).map(|q| q.path == r.path).unwrap_or(false) {
                // asked for separately, but already inside this root
                push_unique(&mut covers, &x.root.path.to_string_lossy());
            }
        }
        for (l, t) in &links {
            if Path::new(t) == r.path {
                push_unique(&mut aliases, l);
            }
        }
        // the first entry that resolved here decides the group (config before shell before ldconf)
        let first = raw
            .iter()
            .find(|x| fs::canonicalize(&x.root.path).map(|c| c == r.path).unwrap_or(false))
            .map(|x| x.root.clone())
            .unwrap_or_else(|| r.clone());
        let g = Root { path: r.path.clone(), ..first };
        out.push(json!({
            "path": r.path.to_string_lossy(),
            "recursive": r.recursive,
            "mode": mode_name(r.mode),
            "group": group(&g),
            "from": from,
            "aliases": aliases,
            "covers": covers,
        }));
    }

    let mut missing: Vec<Value> = Vec::new();
    for x in &raw {
        let ok = fs::canonicalize(&x.root.path).map(|c| c.is_dir()).unwrap_or(false);
        if !ok && !missing.iter().any(|m| m["path"] == x.root.path.to_string_lossy().as_ref()) {
            missing.push(json!({
                "path": x.root.path.to_string_lossy(),
                "group": group(&x.root),
                "from": x.from,
            }));
        }
    }

    json!({
        "type": "targets",
        "os": os_name(),
        "roots": out,
        "missing": missing,
        "links": links.iter().map(|(p, t)| json!({"path": p, "target": t})).collect::<Vec<_>>(),
        "shell_files": shell_files.iter().map(|f| f.path.clone()).collect::<Vec<_>>(),
        "exclude": cfg.exclude,
        "include": cfg.include,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_roots() {
        let rs = vec![root("/usr/bin", "config"), root("/usr", "config"), Root { recursive: false, ..root("/", "config") }];
        assert_eq!(dir_root(&rs, Path::new("/usr/bin")).unwrap().path, Path::new("/usr/bin"));
        assert_eq!(dir_root(&rs, Path::new("/usr/lib/x")).unwrap().path, Path::new("/usr"));
        assert_eq!(dir_root(&rs, Path::new("/")).unwrap().path, Path::new("/"));
        assert!(dir_root(&rs, Path::new("/etc")).is_none());
    }

    fn root(p: &str, source: &'static str) -> Root {
        Root { path: Path::new(p).into(), recursive: true, mode: Mode::All, source }
    }

    #[test]
    fn groups() {
        assert_eq!(group(&root("/Applications", "config")), "gnustep");
        assert_eq!(group(&root("/usr/NextSpace", "config")), "gnustep");
        assert_eq!(group(&root("/etc/cron.daily", "config")), "autorun");
        assert_eq!(group(&root("/etc/systemd/system", "config")), "autorun");
        assert_eq!(group(&root("/usr/bin", "config")), "system");
        assert_eq!(group(&root("/usr/libexec", "config")), "system");
        assert_eq!(group(&root("/home/u/bin", "shell")), "shell");
        assert_eq!(group(&root("/usr/lib/x86_64-linux-gnu", "ldconf")), "ldconf");
    }
}
