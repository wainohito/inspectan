//! Shell / session startup files: extract PATH, LD_PRELOAD, LD_LIBRARY_PATH and sourced files.
use crate::baseline::{ShellItem, ShellKind};
use crate::config::ShellCfg;
use globset::Glob;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_SIZE: u64 = 1 << 20;

pub struct ShellFile {
    pub path: String,
    pub hash: [u8; 32],
    pub items: Vec<ShellItem>,
}

pub struct User {
    pub name: String,
    pub home: String,
}

pub fn users(min_uid: u32, include_root: bool) -> Vec<User> {
    let mut out: Vec<User> = Vec::new();
    let Ok(t) = fs::read_to_string("/etc/passwd") else { return out };
    for l in t.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let Ok(uid) = f[2].parse::<u32>() else { continue };
        let ok = (uid >= min_uid && uid < 65534) || (uid == 0 && include_root);
        if !ok || !Path::new(f[5]).is_dir() || out.iter().any(|u| u.home == f[5]) {
            continue;
        }
        out.push(User {
            name: f[0].to_string(),
            home: f[5].to_string(),
        });
    }
    out
}

/// Expand a pattern whose last component may contain * or ?.
fn expand(pattern: &str) -> Vec<PathBuf> {
    if !pattern.contains(['*', '?', '[']) {
        let p = PathBuf::from(pattern);
        return if p.is_file() { vec![p] } else { vec![] };
    }
    let p = Path::new(pattern);
    let (Some(dir), Some(name)) = (p.parent(), p.file_name()) else { return vec![] };
    let Ok(g) = Glob::new(&name.to_string_lossy()) else { return vec![] };
    let m = g.compile_matcher();
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| m.is_match(e.file_name()))
                .map(|e| e.path())
                .filter(|p| p.is_file())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    for q in ['"', '\''] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            return &s[1..s.len() - 1];
        }
    }
    s
}

fn expand_value(v: &str, home: Option<&str>) -> Option<String> {
    let v = unquote(v);
    if v.is_empty() {
        return None;
    }
    let self_refs = ["$PATH", "${PATH}", "$path", "$LD_LIBRARY_PATH", "${LD_LIBRARY_PATH}", "$LD_PRELOAD", "${LD_PRELOAD}", "$fish_user_paths"];
    if self_refs.contains(&v) {
        return None;
    }
    let mut s = v.to_string();
    if let Some(h) = home {
        if s == "~" {
            s = h.to_string();
        } else if let Some(r) = s.strip_prefix("~/") {
            s = format!("{}/{}", h, r);
        }
        s = s.replace("${HOME}", h).replace("$HOME", h);
    }
    Some(s)
}

fn split_list(v: &str) -> Vec<&str> {
    unquote(v).split(':').collect()
}

fn var_kind(name: &str) -> Option<ShellKind> {
    match name {
        "PATH" | "path" | "fish_user_paths" => Some(ShellKind::Path),
        "LD_PRELOAD" => Some(ShellKind::Preload),
        "LD_LIBRARY_PATH" => Some(ShellKind::LibPath),
        _ => None,
    }
}

/// Value of an assignment that ends at the first unquoted whitespace.
fn take_word(s: &str) -> &str {
    let mut in_q: Option<char> = None;
    for (i, c) in s.char_indices() {
        match in_q {
            Some(q) if c == q => in_q = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => in_q = Some(c),
            None if c.is_whitespace() => return &s[..i],
            None => {}
        }
    }
    s
}

pub fn parse(content: &str, home: Option<&str>) -> Vec<ShellItem> {
    let mut set: BTreeSet<ShellItem> = BTreeSet::new();
    let mut add = |kind: ShellKind, raw: &str| {
        if let Some(v) = expand_value(raw, home) {
            set.insert(ShellItem { kind, value: v });
        }
    };
    for line in content.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            continue;
        }
        for seg in l.split(';').flat_map(|x| x.split("&&")).flat_map(|x| x.split("||")) {
            let mut s = seg.trim();
            for kw in ["then ", "do ", "else "] {
                if let Some(r) = s.strip_prefix(kw) {
                    s = r.trim_start();
                }
            }
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let toks: Vec<&str> = s.split_whitespace().collect();
            // fish: set [-gxU] VAR values...
            if toks[0] == "set" {
                let rest: Vec<&str> = toks[1..].iter().copied().filter(|t| !t.starts_with('-')).collect();
                if let Some((name, vals)) = rest.split_first() {
                    if let Some(k) = var_kind(name) {
                        for v in vals {
                            for p in split_list(v) {
                                add(k, p);
                            }
                        }
                    }
                }
                continue;
            }
            if toks[0] == "fish_add_path" {
                for v in toks[1..].iter().filter(|t| !t.starts_with('-')) {
                    add(ShellKind::Path, v);
                }
                continue;
            }
            // csh: setenv VAR value
            if toks[0] == "setenv" && toks.len() >= 3 {
                if let Some(k) = var_kind(toks[1]) {
                    for p in split_list(toks[2]) {
                        add(k, p);
                    }
                }
                continue;
            }
            if (toks[0] == "source" || toks[0] == ".") && toks.len() >= 2 {
                add(ShellKind::Source, toks[1]);
                continue;
            }
            // pam_env: PATH DEFAULT=... OVERRIDE=...
            if let Some(k) = var_kind(toks[0]) {
                if toks.len() >= 2 && (toks[1].starts_with("DEFAULT=") || toks[1].starts_with("OVERRIDE=")) {
                    for t in &toks[1..] {
                        if let Some((_, v)) = t.split_once('=') {
                            for p in split_list(v) {
                                add(k, p);
                            }
                        }
                    }
                    continue;
                }
            }
            // [export|declare -x|typeset|local|readonly] VAR[+]=value
            let mut body = s;
            loop {
                let t = body.split_whitespace().next().unwrap_or("");
                let skip = ["export", "declare", "typeset", "local", "readonly", "env"].contains(&t) || (t.starts_with('-') && t.len() > 1);
                if !skip {
                    break;
                }
                body = body[t.len()..].trim_start();
            }
            let Some(eq) = body.find('=') else { continue };
            let name = body[..eq].trim_end_matches('+');
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            let Some(k) = var_kind(name) else { continue };
            let rhs = &body[eq + 1..];
            if name == "path" && rhs.starts_with('(') {
                let inner = rhs.trim_start_matches('(');
                let inner = inner.split(')').next().unwrap_or("");
                for v in inner.split_whitespace() {
                    add(k, v);
                }
                continue;
            }
            let word = take_word(rhs);
            if name == "LD_PRELOAD" {
                for p in unquote(word).split([':', ' ']) {
                    add(k, p);
                }
            } else {
                for p in split_list(word) {
                    add(k, p);
                }
            }
        }
    }
    set.into_iter().collect()
}

fn read_limited(p: &Path) -> Option<Vec<u8>> {
    let md = fs::metadata(p).ok()?;
    if !md.is_file() || md.len() > MAX_SIZE {
        return None;
    }
    fs::read(p).ok()
}

fn file_entry(p: &Path, home: Option<&str>) -> Option<ShellFile> {
    let data = read_limited(p)?;
    let text = String::from_utf8_lossy(&data);
    let items = parse(&text, home);
    Some(ShellFile {
        path: p.to_string_lossy().into_owned(),
        hash: *blake3::hash(&data).as_bytes(),
        items,
    })
}

/// /etc/ld.so.preload: every listed library is preloaded into every process.
fn ld_preload() -> Option<ShellFile> {
    let p = Path::new("/etc/ld.so.preload");
    let data = read_limited(p)?;
    let text = String::from_utf8_lossy(&data);
    let items = text
        .split_whitespace()
        .filter(|t| !t.starts_with('#'))
        .map(|t| ShellItem {
            kind: ShellKind::Preload,
            value: t.to_string(),
        })
        .collect();
    Some(ShellFile {
        path: p.to_string_lossy().into_owned(),
        hash: *blake3::hash(&data).as_bytes(),
        items,
    })
}

pub fn collect(cfg: &ShellCfg) -> Vec<ShellFile> {
    let mut out: Vec<ShellFile> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut push = |out: &mut Vec<ShellFile>, p: PathBuf, home: Option<&str>| {
        if seen.insert(p.clone()) {
            if let Some(f) = file_entry(&p, home) {
                out.push(f);
            }
        }
    };
    for pat in &cfg.system {
        for p in expand(pat) {
            push(&mut out, p, None);
        }
    }
    let us = users(cfg.min_uid, cfg.include_root);
    for u in &us {
        for rel in &cfg.user {
            for p in expand(&format!("{}/{}", u.home, rel)) {
                push(&mut out, p, Some(&u.home));
            }
        }
    }
    // follow `source` one level
    let mut extra: Vec<(PathBuf, Option<String>)> = Vec::new();
    for f in &out {
        let home = us
            .iter()
            .find(|u| Path::new(&f.path).starts_with(&u.home))
            .map(|u| u.home.clone());
        for it in &f.items {
            if it.kind == ShellKind::Source && it.value.starts_with('/') && !it.value.contains('$') {
                extra.push((PathBuf::from(&it.value), home.clone()));
            }
        }
    }
    for (p, h) in extra {
        push(&mut out, p, h.as_deref());
    }
    if let Some(f) = ld_preload() {
        out.push(f);
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Library directories from /etc/ld.so.conf (+ include globs).
pub fn ld_dirs() -> Vec<String> {
    fn walk(p: &Path, out: &mut Vec<String>, depth: u32) {
        if depth > 4 {
            return;
        }
        let Ok(t) = fs::read_to_string(p) else { return };
        for l in t.lines() {
            let l = l.split('#').next().unwrap_or("").trim();
            if l.is_empty() {
                continue;
            }
            if let Some(inc) = l.strip_prefix("include") {
                let inc = inc.trim();
                let pat = if inc.starts_with('/') {
                    inc.to_string()
                } else {
                    format!("/etc/{}", inc)
                };
                for f in expand(&pat) {
                    walk(&f, out, depth + 1);
                }
            } else if l.starts_with('/') {
                out.push(l.to_string());
            }
        }
    }
    let mut v = Vec::new();
    walk(Path::new("/etc/ld.so.conf"), &mut v, 0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vals(t: &str) -> Vec<(ShellKind, String)> {
        parse(t, Some("/home/u")).into_iter().map(|i| (i.kind, i.value)).collect()
    }

    #[test]
    fn bash_forms() {
        let v = vals("export PATH=\"$HOME/.local/bin:$PATH\"\nPATH=/opt/x/bin:${PATH}\nif [ -d ~/bin ]; then PATH=~/bin:$PATH; fi\n");
        assert!(v.contains(&(ShellKind::Path, "/home/u/.local/bin".into())));
        assert!(v.contains(&(ShellKind::Path, "/opt/x/bin".into())));
        assert!(v.contains(&(ShellKind::Path, "/home/u/bin".into())));
        assert_eq!(v.len(), 3);
    }

    #[test]
    fn others() {
        let v = vals("path+=(/z/bin $path)\nset -gx PATH /f/bin $PATH\nfish_add_path /g/bin\nexport LD_PRELOAD=/tmp/evil.so\n. \"$HOME/.cargo/env\"\nPATH DEFAULT=/p/bin:${PATH}\n# PATH=/no\n");
        for want in [
            (ShellKind::Path, "/z/bin"),
            (ShellKind::Path, "/f/bin"),
            (ShellKind::Path, "/g/bin"),
            (ShellKind::Preload, "/tmp/evil.so"),
            (ShellKind::Source, "/home/u/.cargo/env"),
            (ShellKind::Path, "/p/bin"),
        ] {
            assert!(v.contains(&(want.0, want.1.to_string())), "missing {:?} in {:?}", want, v);
        }
        assert!(!v.iter().any(|x| x.1 == "/no"));
        let v = vals("[ -n \"$X\" ] && export LD_PRELOAD=/tmp/e.so || true\n");
        assert_eq!(v, vec![(ShellKind::Preload, "/tmp/e.so".to_string())]);
    }
}
