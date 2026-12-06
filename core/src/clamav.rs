//! ClamAV integration: clamdscan --fdpass when clamd is up, otherwise one clamscan run.
use crate::config::ClamCfg;
use crate::util::which;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Debug)]
pub enum Tool {
    Clamd(PathBuf),
    Clamscan(PathBuf),
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct ClamSummary {
    pub available: bool,
    pub version: String,
    pub used: String,
    pub scanned: u64,
    pub infected: u64,
    pub errors: u64,
}

pub struct ClamEnv {
    pub clamd: Option<PathBuf>,
    pub clamscan: Option<PathBuf>,
    pub version: String,
}

#[derive(Clone, Debug)]
pub enum Verdict {
    Clean,
    Infected(String),
    Error(String),
}

fn clamd_socket() -> Option<PathBuf> {
    let mut sock = PathBuf::from("/run/clamav/clamd.ctl");
    if let Ok(t) = fs::read_to_string("/etc/clamav/clamd.conf") {
        for l in t.lines() {
            let l = l.trim();
            if let Some(v) = l.strip_prefix("LocalSocket") {
                let v = v.trim();
                if !v.is_empty() {
                    sock = PathBuf::from(v);
                }
            }
        }
    }
    if UnixStream::connect(&sock).is_ok() {
        Some(sock)
    } else {
        None
    }
}

pub fn detect(cfg: &ClamCfg) -> ClamEnv {
    let clamscan = which("clamscan");
    let clamd = if cfg.prefer_clamd {
        which("clamdscan").filter(|_| clamd_socket().is_some())
    } else {
        None
    };
    let vbin = clamscan.clone().or_else(|| clamd.clone());
    let version = vbin
        .and_then(|b| Command::new(b).arg("--version").stderr(Stdio::null()).output().ok())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    ClamEnv {
        clamd,
        clamscan,
        version,
    }
}

impl ClamEnv {
    pub fn available(&self) -> bool {
        self.clamd.is_some() || self.clamscan.is_some()
    }
}

fn parse_line(line: &str) -> Option<(String, Verdict)> {
    if let Some(rest) = line.strip_suffix(" FOUND") {
        let i = rest.rfind(": ")?;
        return Some((rest[..i].to_string(), Verdict::Infected(rest[i + 2..].to_string())));
    }
    if let Some(p) = line.strip_suffix(": OK") {
        return Some((p.to_string(), Verdict::Clean));
    }
    let i = line.rfind(": ")?;
    let (p, msg) = (&line[..i], &line[i + 2..]);
    if !p.starts_with('/') {
        return None;
    }
    let benign = ["Empty file", "Excluded", "Symbolic link"];
    if benign.iter().any(|b| msg.contains(b)) {
        Some((p.to_string(), Verdict::Clean))
    } else {
        Some((p.to_string(), Verdict::Error(msg.to_string())))
    }
}

fn run(
    tool: &Tool,
    cfg: &ClamCfg,
    list: &Path,
    done: &AtomicU64,
    cancel: &AtomicBool,
    out: &mut HashMap<String, Verdict>,
) -> Result<()> {
    let mut cmd = match tool {
        Tool::Clamd(b) => {
            let mut c = Command::new(b);
            c.args(["--fdpass", "--no-summary", "--stdout"]);
            c
        }
        Tool::Clamscan(b) => {
            let mut c = Command::new(b);
            c.args(["--no-summary", "--stdout"])
                .arg(format!("--max-filesize={}", cfg.max_filesize))
                .arg(format!("--max-scansize={}", cfg.max_scansize));
            c
        }
    };
    cmd.arg(format!("--file-list={}", list.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut stderr = child.stderr.take().unwrap();
    let err_thread = std::thread::spawn(move || {
        let mut s = String::new();
        let _ = stderr.read_to_string(&mut s);
        s
    });
    let stdout = child.stdout.take().unwrap();
    let mut rd = BufReader::new(stdout);
    let mut raw = Vec::new();
    let before = out.len();
    loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill();
            let _ = child.wait();
            bail!("cancelled");
        }
        raw.clear();
        let n = rd.read_until(b'\n', &mut raw)?;
        if n == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&raw);
        if let Some((p, v)) = parse_line(line.trim_end_matches(['\n', '\r'])) {
            out.insert(p, v);
            done.fetch_add(1, Ordering::Relaxed);
        }
    }
    let status = child.wait()?;
    let err = err_thread.join().unwrap_or_default();
    if status.code() == Some(2) && out.len() == before {
        let msg = err.lines().filter(|l| !l.trim().is_empty()).last().unwrap_or("").to_string();
        bail!("ClamAV がエラー終了しました: {}", msg);
    }
    Ok(())
}

/// Scan `files`; returns path -> verdict. Files missing from ClamAV's output get Verdict::Error.
pub fn scan(
    env: &ClamEnv,
    cfg: &ClamCfg,
    files: &[PathBuf],
    done: &AtomicU64,
    cancel: &AtomicBool,
) -> Result<(HashMap<String, Verdict>, String)> {
    let mut out = HashMap::new();
    if files.is_empty() {
        return Ok((out, String::new()));
    }
    let list = std::env::temp_dir().join(format!("inspectan-{}.list", std::process::id()));
    {
        let mut f = fs::File::create(&list)?;
        for p in files {
            writeln!(f, "{}", p.display())?;
        }
    }
    let mut used = String::new();
    let mut last_err = None;
    let mut tools = Vec::new();
    if let Some(b) = &env.clamd {
        tools.push(Tool::Clamd(b.clone()));
    }
    if let Some(b) = &env.clamscan {
        tools.push(Tool::Clamscan(b.clone()));
    }
    for t in tools {
        match run(&t, cfg, &list, done, cancel, &mut out) {
            Ok(()) => {
                used = match t {
                    Tool::Clamd(_) => "clamdscan".into(),
                    Tool::Clamscan(_) => "clamscan".into(),
                };
                last_err = None;
                break;
            }
            Err(e) => {
                if cancel.load(Ordering::Relaxed) {
                    let _ = fs::remove_file(&list);
                    return Err(e);
                }
                last_err = Some(e);
            }
        }
    }
    let _ = fs::remove_file(&list);
    if let Some(e) = last_err {
        return Err(e);
    }
    for p in files {
        let k = p.to_string_lossy().into_owned();
        out.entry(k).or_insert_with(|| Verdict::Error("検査結果がありません".into()));
    }
    Ok((out, used))
}
