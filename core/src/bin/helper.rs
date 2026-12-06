//! inspectan-helper — privileged actions, run through pkexec after the user confirms.
use inspectan_core::baseline::{FileEntry, Meta, Origin, ShellEntry};
use inspectan_core::config::Config;
use inspectan_core::dpkg::{valid_pkg_name, DpkgIndex, Owner};
use inspectan_core::hash::hash_link;
use inspectan_core::quarantine;
use inspectan_core::scan::{self, Options, ScanKind};
use inspectan_core::shellcfg;
use inspectan_core::state::State;
use inspectan_core::util::now_ns;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;

const USAGE: &str = "使い方 (root 権限が必要):
  inspectan-helper accept PATH...        現在の状態を正として登録
  inspectan-helper quarantine PATH...    隔離
  inspectan-helper delete QID...         隔離ファイルを消去
  inspectan-helper restore QID...        隔離ファイルを元に戻す
  inspectan-helper reinstall PKG...      パッケージを再インストール
  inspectan-helper rebaseline            比較用データを作り直す";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("root 権限が必要です (pkexec 経由で実行してください)");
        std::process::exit(126);
    }
    // pkexec gives a minimal environment; make sure tools are found
    std::env::set_var("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    let r = match (args.first().map(|s| s.as_str()), &args.get(1..).unwrap_or(&[])) {
        (Some("accept"), rest) if !rest.is_empty() => accept(rest),
        (Some("quarantine"), rest) if !rest.is_empty() => each(rest, quarantine_one),
        (Some("delete"), rest) if !rest.is_empty() => each(rest, |st, id| {
            let m = quarantine::delete(st, id)?;
            println!("消去しました: {}", m.orig_path);
            Ok(())
        }),
        (Some("restore"), rest) if !rest.is_empty() => each(rest, |st, id| {
            let m = quarantine::restore(st, id)?;
            println!("復元しました: {}", m.orig_path);
            Ok(())
        }),
        (Some("reinstall"), rest) if !rest.is_empty() => reinstall(rest),
        (Some("rebaseline"), _) => rebaseline(),
        _ => {
            eprintln!("{}", USAGE);
            std::process::exit(2);
        }
    };
    if let Err(e) = r {
        eprintln!("エラー: {:#}", e);
        std::process::exit(1);
    }
}

fn each(items: &[String], f: impl Fn(&State, &str) -> Result<()>) -> Result<()> {
    let st = State::new();
    let _g = st.lock(true)?;
    let mut failed = 0;
    for i in items {
        if let Err(e) = f(&st, i) {
            eprintln!("{}: {:#}", i, e);
            failed += 1;
        }
    }
    if failed > 0 {
        bail!("{} 件失敗しました", failed);
    }
    Ok(())
}

/// Mark findings for these paths in the last report.
fn mark_report(st: &State, paths: &HashSet<String>, status: &str) {
    let Some(mut r) = st.last_report() else { return };
    let mut changed = false;
    if let Some(fs) = r.get_mut("findings").and_then(|v| v.as_array_mut()) {
        for f in fs.iter_mut() {
            let hit = f.get("path").and_then(|p| p.as_str()).map_or(false, |p| paths.contains(p));
            if hit {
                f["status"] = Value::String(status.into());
                changed = true;
            }
        }
    }
    if changed {
        let open = r["findings"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|f| f["status"].is_null() && f["severity"].as_str() != Some("info"))
                    .count()
            })
            .unwrap_or(0);
        if open == 0 && r["result"] == "problems" {
            r["result"] = Value::String("resolved".into());
        }
        let _ = st.write_last_report(&r);
    }
}

fn find_report_finding(st: &State, path: &str) -> (Option<String>, String) {
    let r = st.last_report();
    let f = r.as_ref().and_then(|r| {
        r["findings"]
            .as_array()?
            .iter()
            .find(|f| f["path"].as_str() == Some(path))
            .cloned()
    });
    match f {
        Some(f) => (
            f["package"].as_str().map(|s| s.to_string()),
            format!("{} {}", f["title"].as_str().unwrap_or(""), f["signature"].as_str().unwrap_or("")).trim().to_string(),
        ),
        None => (None, "手動".into()),
    }
}

fn quarantine_one(st: &State, path: &str) -> Result<()> {
    let (pkg, reason) = find_report_finding(st, path);
    let m = quarantine::quarantine(st, Path::new(path), pkg.clone(), &reason)?;
    if let Some(mut b) = st.load_baseline()? {
        if b.files.get(path).map_or(false, |e| e.pkg.is_none()) {
            b.files.remove(path);
            st.save_baseline(&b)?;
        }
    }
    mark_report(st, &[path.to_string()].into_iter().collect(), "quarantined");
    println!("隔離しました: {} (ID {})", path, m.id);
    if let Some(p) = pkg {
        println!("パッケージ {} の再インストールを推奨します", p);
    }
    Ok(())
}

fn accept(paths: &[String]) -> Result<()> {
    let st = State::new();
    let _g = st.lock(true)?;
    let mut b = st.load_baseline()?.context("比較用データがありません")?;
    let cfg = Config::load()?;
    let set: HashSet<String> = paths.iter().cloned().collect();
    let dpkg = DpkgIndex::load(&|p: &str| set.contains(p))?;
    let shell_now = shellcfg::collect(&cfg.shell);
    let now = now_ns();
    for p in paths {
        if let Some(sf) = shell_now.iter().find(|f| &f.path == p) {
            b.shell.insert(p.clone(), ShellEntry { hash: sf.hash, items: sf.items.clone(), seen_at: now });
            println!("登録しました (シェル設定): {}", p);
            continue;
        }
        let md = match fs::symlink_metadata(p) {
            Ok(m) => m,
            Err(_) => {
                b.files.remove(p);
                b.shell.remove(p);
                println!("削除を承認しました: {}", p);
                continue;
            }
        };
        let meta = Meta::from_md(&md);
        let (hash, link) = if meta.is_link {
            let t = fs::read_link(p)?.to_string_lossy().into_owned();
            (hash_link(&t), Some(t))
        } else if md.is_file() {
            (*blake3::hash(&fs::read(p)?).as_bytes(), None)
        } else {
            bail!("{} は通常ファイルではありません", p);
        };
        let pkg = match dpkg.owner(p) {
            Owner::Pkgs(v) => Some(dpkg.pkgs[v[0] as usize].stem.clone()),
            _ => None,
        };
        b.files.insert(p.clone(), FileEntry { meta, hash, link, pkg, origin: Origin::Approved, seen_at: now });
        println!("登録しました: {}", p);
    }
    b.updated_at = now;
    st.save_baseline(&b)?;
    mark_report(&st, &set, "accepted");
    Ok(())
}

fn reinstall(pkgs: &[String]) -> Result<()> {
    for p in pkgs {
        if !valid_pkg_name(p) {
            bail!("不正なパッケージ名: {}", p);
        }
    }
    let status = Command::new("apt-get")
        .env("DEBIAN_FRONTEND", "noninteractive")
        .args(["install", "--reinstall", "-y", "-o", "Dpkg::Options::=--force-confold"])
        .args(pkgs)
        .status()
        .context("apt-get を実行できません")?;
    if !status.success() {
        bail!("apt-get が失敗しました ({})", status);
    }
    let st = State::new();
    // findings belonging to these packages
    if let Some(r) = st.last_report() {
        let set: HashSet<String> = r["findings"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter(|f| f["package"].as_str().map_or(false, |x| pkgs.iter().any(|p| p == x)))
                    .filter_map(|f| f["path"].as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        mark_report(&st, &set, "reinstalled");
    }
    println!("再インストールしました: {}", pkgs.join(" "));
    Ok(())
}

fn rebaseline() -> Result<()> {
    let st = State::new();
    let _g = st.lock(true)?.context("lock")?;
    let cfg = Config::load()?;
    let cancel = AtomicBool::new(false);
    let emit = |v: Value| println!("{}", v);
    let r = scan::run(
        &Options { kind: ScanKind::Init, origin: "rebaseline".into(), ack: vec![], requested_by: None, force: true },
        &cfg,
        &st,
        &emit,
        &cancel,
    )?;
    println!("{}", serde_json::json!({"type": "result", "report": r}));
    Ok(())
}
