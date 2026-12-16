//! Scan orchestration: walk → diff against baseline → verify (dpkg md5sums / package events)
//! → ClamAV for everything not explained by a package → report + baseline update.
use crate::baseline::{Baseline, FileEntry, Meta, Origin, ShellEntry, ShellItem, ShellKind};
use crate::clamav::{self, ClamSummary, Verdict};
use crate::config::{Config, Matchers, Policy};
use crate::dpkg::{DpkgIndex, Owner};
use crate::hash::{hash_file, hash_link};
use crate::mac;
use crate::report::{Finding, Report, Severity, Stats};
use crate::shellcfg;
use crate::state::{State, Status};
use crate::targets;
use crate::util::{fmt_duration, hex, hostname, local_time, now_ms, now_ns, short_id, stamp};
use crate::walk::{self, Item, Root, Walker};
use anyhow::{bail, Result};
use rayon::prelude::*;
use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScanKind {
    Init,
    Scan,
}

pub struct Options {
    pub kind: ScanKind,
    pub origin: String,
    pub ack: Vec<String>,
    pub requested_by: Option<u32>,
    pub force: bool,
}

pub type Emit = dyn Fn(serde_json::Value) + Send + Sync;

const PHASES: [(&str, &str, f32); 5] = [
    ("prepare", "準備中", 5.0),
    ("walk", "ファイル一覧を取得中", 30.0),
    ("hash", "変更されたファイルを検証中", 40.0),
    ("clamav", "ClamAV で検査中", 20.0),
    ("finalize", "結果を保存中", 5.0),
];

#[derive(Default)]
struct Prog {
    phase: AtomicU8,
    walk_done: AtomicU64,
    walk_total: AtomicU64,
    hash_done: AtomicU64,
    hash_total: AtomicU64,
    clam_done: AtomicU64,
    clam_total: AtomicU64,
}

fn ratio(d: &AtomicU64, t: &AtomicU64) -> f32 {
    let t = t.load(Ordering::Relaxed);
    if t == 0 {
        0.0
    } else {
        (d.load(Ordering::Relaxed) as f32 / t as f32).min(0.99)
    }
}

impl Prog {
    fn set(&self, p: usize) {
        self.phase.store(p as u8, Ordering::Relaxed);
    }
    fn percent(&self) -> (usize, f32) {
        let ph = (self.phase.load(Ordering::Relaxed) as usize).min(PHASES.len() - 1);
        let base: f32 = PHASES[..ph].iter().map(|p| p.2).sum();
        let frac = match ph {
            1 => ratio(&self.walk_done, &self.walk_total),
            2 => ratio(&self.hash_done, &self.hash_total),
            3 => ratio(&self.clam_done, &self.clam_total),
            _ => 0.0,
        };
        (ph, (base + PHASES[ph].2 * frac).min(99.9))
    }
    fn detail(&self, ph: usize) -> String {
        match ph {
            1 => format!("{} 件", self.walk_done.load(Ordering::Relaxed)),
            2 => format!(
                "{:.1} / {:.1} MB",
                self.hash_done.load(Ordering::Relaxed) as f64 / 1e6,
                self.hash_total.load(Ordering::Relaxed) as f64 / 1e6
            ),
            3 => format!(
                "{} / {} 件",
                self.clam_done.load(Ordering::Relaxed),
                self.clam_total.load(Ordering::Relaxed)
            ),
            _ => String::new(),
        }
    }
}

pub fn run(opts: &Options, cfg: &Config, state: &State, emit: &Emit, cancel: &AtomicBool) -> Result<Report> {
    let started_ms = now_ms();
    let started_ns = now_ns();
    let kind = if opts.kind == ScanKind::Init { "init" } else { "scan" };
    emit(json!({
        "type": "started", "kind": kind, "origin": opts.origin,
        "started_at": started_ms, "started_at_text": local_time(started_ms),
    }));
    let prog = Prog::default();
    let stop = AtomicBool::new(false);
    let t0 = Instant::now();
    let res = std::thread::scope(|sc| {
        sc.spawn(|| {
            let mut last = -1.0f32;
            let mut ticks = 0u32;
            while !stop.load(Ordering::Relaxed) {
                let (ph, pct) = prog.percent();
                if (pct - last).abs() >= 0.1 || ticks % 4 == 0 {
                    let el = t0.elapsed().as_millis() as i64;
                    emit(json!({
                        "type": "progress", "phase": PHASES[ph].0, "label": PHASES[ph].1,
                        "percent": ((pct as f64) * 10.0).round() / 10.0, "detail": prog.detail(ph),
                        "elapsed_ms": el, "elapsed_text": fmt_duration(el),
                    }));
                    last = pct;
                }
                ticks += 1;
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        let r = inner(opts, cfg, state, cancel, &prog, started_ms, started_ns);
        stop.store(true, Ordering::Relaxed);
        r
    });
    let finished_ms = now_ms();
    let mut report = match res {
        Ok(r) => r,
        Err(e) => {
            let cancelled = cancel.load(Ordering::Relaxed);
            Report {
                result: if cancelled { "cancelled".into() } else { "error".into() },
                error: Some(if cancelled { "中止されました".into() } else { format!("{:#}", e) }),
                ..Default::default()
            }
        }
    };
    report.id = format!("{}-{}", stamp(started_ms), kind);
    report.kind = kind.into();
    report.origin = opts.origin.clone();
    report.requested_by = opts.requested_by;
    report.host = hostname();
    report.started_at = started_ms;
    report.finished_at = finished_ms;
    report.elapsed_ms = finished_ms - started_ms;
    report.started_at_text = local_time(started_ms);
    report.finished_at_text = local_time(finished_ms);
    report.elapsed_text = fmt_duration(report.elapsed_ms);
    if report.result.is_empty() {
        report.result = if report.problem_count() > 0 { "problems".into() } else { "ok".into() };
    }
    let value = serde_json::to_value(&report)?;
    if report.result != "cancelled" {
        state.save_report(&report.id, &value)?;
        let mut st = state.load_status();
        if report.result != "error" {
            st.last_scan_ns = started_ns;
        }
        st.last_result = report.result.clone();
        st.last_report_id = report.id.clone();
        st.last_origin = report.origin.clone();
        state.save_status(&st)?;
    }
    Ok(report)
}

/// What a ClamAV verdict decides for a candidate.
enum CandKind {
    /// already has a finding (index); upgrade it to "infected" if ClamAV agrees
    Finding(usize),
    /// not owned by any package; accept or report depending on verdict + policy
    Unowned { entry: FileEntry, existed: bool, policy: Policy },
}

struct Cand {
    key: String,
    scan_path: Option<PathBuf>,
    kind: CandKind,
}

fn finding(
    sev: Severity,
    kind: &str,
    title: &str,
    path: Option<&str>,
    package: Option<&str>,
    detail: String,
    hash: Option<&[u8; 32]>,
    actions: &[&str],
) -> Finding {
    Finding {
        id: short_id(&[kind, path.unwrap_or("")]),
        severity: sev,
        kind: kind.into(),
        title: title.into(),
        path: path.map(|s| s.to_string()),
        package: package.map(|s| s.to_string()),
        detail,
        signature: None,
        hash: hash.map(|h| hex(h)),
        actions: actions.iter().map(|s| s.to_string()).collect(),
        status: None,
    }
}

/// /etc/systemd/system/<rel> was enabled by a package (deb-systemd-helper keeps a record).
/// Image prefix ("vmlinuz-", "initrd.img-" ...) for the kernel symlinks the kernel
/// packages' hooks keep up to date: `/vmlinuz`, `/initrd.img` and their `.old`
/// (Debian), or the same names in /boot (Ubuntu, `link_in_boot = yes`).
/// `vmlinux` is the name on some architectures (ppc64el, ...).
fn kernel_link_prefix(path: &str) -> Option<&'static str> {
    let name = path.strip_prefix("/boot/").or_else(|| path.strip_prefix('/'))?;
    match name.strip_suffix(".old").unwrap_or(name) {
        "vmlinuz" => Some("vmlinuz-"),
        "vmlinux" => Some("vmlinux-"),
        "initrd.img" => Some("initrd.img-"),
        _ => None,
    }
}

/// Kernel version of a symlink target such as `boot/vmlinuz-6.12.1-amd64`,
/// when it is an image in /boot (relative to the link's directory or absolute).
fn kernel_link_version(link: &str, target: &Path, prefix: &str) -> Option<String> {
    let base = Path::new(link).parent()?;
    let target = if target.is_absolute() { target.to_path_buf() } else { base.join(target) };
    if target.parent()? != Path::new("/boot") {
        return None;
    }
    match target.file_name()?.to_str()?.strip_prefix(prefix) {
        Some(v) if !v.is_empty() && !v.contains('/') && v != "." && v != ".." => Some(v.to_string()),
        _ => None,
    }
}

/// A kernel symlink that points at the image of an installed kernel
/// (the image is in /boot and the kernel's modules directory exists).
fn kernel_link(path: &str) -> bool {
    let Some(prefix) = kernel_link_prefix(path) else { return false };
    let Ok(target) = fs::read_link(path) else { return false };
    let Some(ver) = kernel_link_version(path, &target, prefix) else { return false };
    Path::new("/boot").join(format!("{prefix}{ver}")).is_file()
        && ["/usr/lib/modules", "/lib/modules"].iter().any(|d| Path::new(d).join(&ver).is_dir())
}

fn deb_systemd_enabled(path: &str) -> bool {
    match path.strip_prefix("/etc/systemd/system/") {
        Some(rel) if !rel.contains("..") => {
            Path::new("/var/lib/systemd/deb-systemd-helper-enabled").join(rel).exists()
        }
        _ => false,
    }
}

fn mode_str(m: &Meta) -> String {
    format!("mode {:o} uid {} gid {}", m.mode & 0o7777, m.uid, m.gid)
}

fn shell_item_text(i: &ShellItem) -> String {
    format!("{}: {}", i.kind.label(), i.value)
}

fn inner(
    opts: &Options,
    cfg: &Config,
    state: &State,
    cancel: &AtomicBool,
    prog: &Prog,
    _started_ms: i64,
    started_ns: i64,
) -> Result<Report> {
    let mut phase_t = Instant::now();
    let mut phase_ms: Vec<(String, i64)> = Vec::new();
    let mut mark = |name: &str, t: &mut Instant| {
        phase_ms.push((name.to_string(), t.elapsed().as_millis() as i64));
        *t = Instant::now();
    };
    let check_cancel = || -> Result<()> {
        if cancel.load(Ordering::Relaxed) {
            bail!("cancelled");
        }
        Ok(())
    };

    prog.set(0);
    let init = opts.kind == ScanKind::Init;
    let m = Matchers::new(cfg)?;
    let loaded = state.load_baseline()?;
    let mut base = match (init, loaded) {
        (false, None) => bail!("比較用データ(ベースライン)がありません。初回検査を実行してください"),
        (true, Some(_)) if !opts.force => bail!("比較用データは既に存在します"),
        (true, _) => Baseline::new(started_ns),
        (false, Some(b)) => b,
    };
    let status: Status = state.load_status();
    let since_new = if status.last_scan_ns > 0 { status.last_scan_ns } else { base.updated_at };

    let mut stats = Stats::default();
    let mut findings: Vec<Finding> = Vec::new();
    let mut unowned_initial: Vec<String> = Vec::new();

    // --- MAC
    let macst = mac::check();
    if !opts.ack.iter().any(|a| a == "mac") {
        if !macst.protected() {
            let (kind, title) = if macst.apparmor == "enabled" {
                ("mac-no-profiles", "AppArmor は有効ですがプロファイルが読み込まれていません")
            } else {
                ("mac-disabled", "AppArmor / SELinux が無効です")
            };
            findings.push(finding(Severity::Warning, kind, title, None, None, macst.summary(), None, &["ack-mac"]));
        }
    }

    // --- shell startup files and the extra roots they define
    let shell_files = shellcfg::collect(&cfg.shell);
    stats.shell_files = shell_files.len() as u64;
    let raw: Vec<Root> = targets::raw_roots(cfg, &shell_files).into_iter().map(|r| r.root).collect();
    let roots = walk::build_roots(raw);
    stats.roots = roots.len() as u64;

    // --- dpkg index
    let in_scope = |p: &str| walk::under_any_root(&roots, p);
    let dpkg = DpkgIndex::load(&in_scope)?;
    mark("prepare", &mut phase_t);
    check_cancel()?;

    // --- walk
    prog.set(1);
    let est = if init { dpkg.owned_count() / 2 } else { base.files.len() };
    prog.walk_total.store(est.max(1) as u64, Ordering::Relaxed);
    let (items, unreadable) = Walker::new(&roots, &m, cancel, &prog.walk_done).walk();
    check_cancel()?;
    stats.files = items.len() as u64;
    stats.unreadable = unreadable;
    mark("walk", &mut phase_t);

    // --- diff
    let mut present: HashSet<String> = HashSet::with_capacity(items.len());
    let mut work: Vec<Item> = Vec::new();
    for it in items {
        present.insert(it.key.clone());
        match base.files.get(&it.key) {
            Some(e) if !init && e.meta == it.meta && e.link == it.link => stats.unchanged += 1,
            _ => work.push(it),
        }
    }
    let mut updates: Vec<(String, FileEntry)> = Vec::new();
    let mut removes: Vec<String> = Vec::new();
    if !init {
        let mut missing: Vec<String> = Vec::new();
        for k in base.files.keys() {
            if present.contains(k) {
                continue;
            }
            let p = Path::new(k);
            match fs::symlink_metadata(p) {
                Ok(md) => {
                    let meta = Meta::from_md(&md);
                    if walk::is_candidate(&roots, &m, p, &meta) {
                        let link = if meta.is_link {
                            fs::read_link(p).ok().map(|t| t.to_string_lossy().into_owned())
                        } else {
                            None
                        };
                        work.push(Item { path: p.to_path_buf(), key: k.clone(), meta, link });
                    } else {
                        removes.push(k.clone());
                    }
                }
                Err(_) => {
                    if walk::root_for(&roots, p).is_some() {
                        missing.push(k.clone());
                    } else {
                        removes.push(k.clone());
                    }
                }
            }
        }
        missing.sort();
        for k in missing {
            let e = &base.files[&k];
            let gone_ok = match (&e.origin, &e.pkg) {
                (Origin::Alternatives, _) => true,
                // removed together with an old kernel
                (_, None) if kernel_link_prefix(&k).is_some() => true,
                (_, Some(stem)) => match dpkg.pkg_by_stem(stem) {
                    None => true,
                    Some(id) => dpkg.pkgs[id as usize].list_ctime > e.seen_at,
                },
                (_, None) => false,
            };
            if gone_ok {
                removes.push(k);
                stats.deleted += 1;
            } else if let Some(pkg) = &e.pkg {
                findings.push(finding(
                    Severity::Warning, "deleted", "パッケージのファイルが削除されています",
                    Some(&k), Some(pkg),
                    "パッケージの更新・削除の記録がないまま、パッケージに含まれるファイルが消えています。".into(),
                    Some(&e.hash), &["reinstall", "accept"],
                ));
            } else {
                findings.push(finding(
                    Severity::Info, "unowned-deleted", "パッケージ外のファイルが削除されました",
                    Some(&k), None, "以前登録されていたファイルが見つかりません。".into(), Some(&e.hash), &[],
                ));
                removes.push(k);
                stats.deleted += 1;
            }
        }
    }
    stats.examined = work.len() as u64;

    // --- hash changed / new files
    prog.set(2);
    let total: u64 = work.iter().filter(|i| !i.meta.is_link).map(|i| i.meta.size).sum();
    prog.hash_total.store(total, Ordering::Relaxed);
    struct Res {
        item: Item,
        owner: Owner,
        expected: Vec<(u32, [u8; 16])>,
        digest: std::result::Result<([u8; 32], Option<[u8; 16]>), std::io::Error>,
    }
    let results: Vec<Res> = work
        .into_par_iter()
        .map(|item| {
            let owner = dpkg.owner(&item.key);
            let expected: Vec<(u32, [u8; 16])> = match &owner {
                Owner::Pkgs(v) if !item.meta.is_link => v
                    .iter()
                    .filter_map(|&p| dpkg.expected_md5(p, &item.key).map(|h| (p, h)))
                    .collect(),
                _ => Vec::new(),
            };
            let digest = match &item.link {
                Some(t) if item.meta.is_link => Ok((hash_link(t), None)),
                _ => hash_file(&item.path, !expected.is_empty(), &prog.hash_done, cancel).map(|d| (d.blake3, d.md5)),
            };
            Res { item, owner, expected, digest }
        })
        .collect();
    check_cancel()?;
    stats.hashed_bytes = prog.hash_done.load(Ordering::Relaxed);
    mark("hash", &mut phase_t);

    // --- classify
    let mut cands: Vec<Cand> = Vec::new();
    let mut updated_pkgs: BTreeSet<String> = BTreeSet::new();
    for r in results {
        let key = r.item.key.clone();
        let meta = r.item.meta;
        let (h, md5) = match r.digest {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                findings.push(finding(
                    Severity::Warning, "unreadable", "ファイルを読み取れません",
                    Some(&key), None, e.to_string(), None, &[],
                ));
                continue;
            }
        };
        let old = base.files.get(&key);
        let mk = |pkg: Option<String>, origin: Origin| FileEntry {
            meta,
            hash: h,
            link: r.item.link.clone(),
            pkg,
            origin,
            seen_at: started_ns,
        };
        // content unchanged, only metadata differs
        let meta_check = |old: &FileEntry, pkg: Option<String>, findings: &mut Vec<Finding>, updates: &mut Vec<(String, FileEntry)>, stats: &mut Stats| {
            if old.meta.perm_eq(&meta) {
                stats.meta_only += 1;
                updates.push((key.clone(), mk(pkg.or(old.pkg.clone()), old.origin)));
                return;
            }
            let added = meta.mode & 0o6000 & !old.meta.mode;
            let (sev, kind, title) = if added != 0 {
                (Severity::Critical, "setuid-added", "setuid / setgid ビットが追加されました")
            } else {
                (Severity::Warning, "meta-changed", "権限・所有者が変更されました")
            };
            let mut actions = vec!["accept"];
            if pkg.is_some() {
                actions.push("reinstall");
            }
            findings.push(finding(
                sev, kind, title, Some(&key), pkg.as_deref(),
                format!("{} → {}", mode_str(&old.meta), mode_str(&meta)),
                Some(&h), &actions,
            ));
        };
        match &r.owner {
            Owner::Alternatives => {
                updates.push((key.clone(), mk(None, Origin::Alternatives)));
            }
            Owner::Pkgs(ids) => {
                let since = old.map(|e| e.seen_at).unwrap_or(since_new);
                let event = ids.iter().any(|&i| dpkg.pkgs[i as usize].list_ctime > since);
                let matched = r.expected.iter().find(|(_, e)| Some(*e) == md5).map(|(p, _)| *p);
                let primary = matched.unwrap_or(ids[0]);
                let stem = dpkg.pkgs[primary as usize].stem.clone();
                let regular = !meta.is_link;
                if !r.expected.is_empty() && matched.is_none() {
                    findings.push(finding(
                        Severity::Critical, "pkg-modified", "パッケージのファイルが改変されています",
                        Some(&key), Some(&stem),
                        "dpkg に記録された md5 と内容が一致しません (debsums 不一致)。".into(),
                        Some(&h), &["reinstall", "quarantine"],
                    ));
                    cands.push(Cand { key: key.clone(), scan_path: Some(r.item.path.clone()), kind: CandKind::Finding(findings.len() - 1) });
                } else if init || event {
                    if !init {
                        stats.pkg_updated += 1;
                        updated_pkgs.insert(dpkg.pkgs[primary as usize].name.clone());
                    }
                    updates.push((key.clone(), mk(Some(stem), Origin::Package)));
                } else if old.is_none() && meta.ctime_ns < since_new {
                    // existed before the last scan but was outside the scope then (roots changed)
                    stats.newly_tracked += 1;
                    updates.push((key.clone(), mk(Some(stem), Origin::Package)));
                } else if let Some(o) = old.filter(|o| o.hash == h) {
                    meta_check(o, Some(stem), &mut findings, &mut updates, &mut stats);
                } else {
                    let detail = if r.expected.is_empty() {
                        "パッケージの更新記録がないまま内容が変わりました (md5 記録なし)。"
                    } else {
                        "md5 は一致しますが、パッケージの更新記録がないまま内容が変わりました。"
                    };
                    findings.push(finding(
                        Severity::Warning, "pkg-unverified", "パッケージ更新以外で変更されています",
                        Some(&key), Some(&stem), detail.into(), Some(&h), &["reinstall", "accept"],
                    ));
                    if regular {
                        cands.push(Cand { key: key.clone(), scan_path: Some(r.item.path.clone()), kind: CandKind::Finding(findings.len() - 1) });
                    }
                }
            }
            Owner::None => {
                if let Some(o) = old.filter(|o| !init && o.hash == h) {
                    meta_check(o, None, &mut findings, &mut updates, &mut stats);
                } else if !init && meta.is_link && kernel_link(&key) {
                    // /vmlinuz, /initrd.img (.old), also in /boot: re-pointed by the kernel packages' hooks
                    stats.pkg_updated += 1;
                    updated_pkgs.insert("(カーネルのリンク)".into());
                    updates.push((key.clone(), mk(None, Origin::Package)));
                } else if !init && meta.is_link && deb_systemd_enabled(&key) {
                    // unit enablement done by a package's maintainer script (deb-systemd-helper)
                    stats.pkg_updated += 1;
                    updated_pkgs.insert("(systemd 有効化)".into());
                    updates.push((key.clone(), mk(None, Origin::Package)));
                } else {
                    let scan_path = if meta.is_link {
                        fs::canonicalize(&r.item.path).ok().filter(|p| p.is_file())
                    } else {
                        Some(r.item.path.clone())
                    };
                    let policy = m.policy(&r.item.path);
                    cands.push(Cand {
                        key: key.clone(),
                        scan_path,
                        kind: CandKind::Unowned { entry: mk(None, if init { Origin::Initial } else { Origin::AutoAccepted }), existed: old.is_some(), policy },
                    });
                }
            }
        }
    }
    check_cancel()?;

    // --- ClamAV
    prog.set(3);
    let cenv = clamav::detect(&cfg.clamav);
    let mut clam = ClamSummary { available: cenv.available(), version: cenv.version.clone(), ..Default::default() };
    let mut scan_list: Vec<PathBuf> = cands.iter().filter_map(|c| c.scan_path.clone()).collect();
    scan_list.sort();
    scan_list.dedup();
    prog.clam_total.store(scan_list.len() as u64, Ordering::Relaxed);
    let verdicts: HashMap<String, Verdict> = if scan_list.is_empty() {
        HashMap::new()
    } else if !cenv.available() {
        findings.push(finding(
            Severity::Warning, "clamav-missing", "ClamAV が見つかりません",
            None, None, format!("{} 件のファイルをウイルス検査できませんでした。clamav パッケージを導入してください。", scan_list.len()),
            None, &[],
        ));
        HashMap::new()
    } else {
        match clamav::scan(&cenv, &cfg.clamav, &scan_list, &prog.clam_done, cancel) {
            Ok((v, used)) => {
                clam.used = used;
                clam.scanned = scan_list.len() as u64;
                v
            }
            Err(e) => {
                check_cancel()?;
                findings.push(finding(
                    Severity::Warning, "clamav-error", "ClamAV の実行に失敗しました",
                    None, None, format!("{:#}", e), None, &[],
                ));
                HashMap::new()
            }
        }
    };
    mark("clamav", &mut phase_t);

    let mut auto_listed = 0usize;
    for c in cands {
        let v = match &c.scan_path {
            None => Some(Verdict::Clean),
            Some(p) => verdicts.get(&*p.to_string_lossy()).cloned(),
        };
        match v {
            Some(Verdict::Infected(_)) => clam.infected += 1,
            Some(Verdict::Error(_)) => clam.errors += 1,
            _ => {}
        }
        match c.kind {
            CandKind::Finding(i) => {
                if let Some(Verdict::Infected(sig)) = v {
                    let f = &mut findings[i];
                    f.severity = Severity::Critical;
                    f.kind = "infected".into();
                    f.title = "マルウェアを検出しました".into();
                    f.detail = format!("ClamAV: {}。{}", sig, f.detail);
                    f.signature = Some(sig);
                    f.actions = vec!["quarantine".into(), "reinstall".into()];
                }
            }
            CandKind::Unowned { entry, existed, policy } => match v {
                Some(Verdict::Infected(sig)) => {
                    let mut f = finding(
                        Severity::Critical, "infected", "マルウェアを検出しました",
                        Some(&c.key), None, format!("ClamAV: {}", sig), Some(&entry.hash), &["quarantine"],
                    );
                    f.signature = Some(sig);
                    findings.push(f);
                }
                other => {
                    let unscanned = !matches!(other, Some(Verdict::Clean));
                    if init {
                        unowned_initial.push(c.key.clone());
                        updates.push((c.key, entry));
                    } else if unscanned {
                        let why = match other {
                            Some(Verdict::Error(e)) => e,
                            _ => "ClamAV で検査できませんでした".into(),
                        };
                        findings.push(finding(
                            Severity::Warning, "unscanned", "パッケージ外のファイル (未検査)",
                            Some(&c.key), None, why, Some(&entry.hash), &["accept", "quarantine"],
                        ));
                    } else if policy == Policy::AcceptIfClean {
                        stats.auto_accepted += 1;
                        if auto_listed < 200 {
                            auto_listed += 1;
                            findings.push(finding(
                                Severity::Info, "unowned-accepted",
                                if existed { "パッケージ外のファイルが更新されました (自動登録)" } else { "パッケージ外のファイルが追加されました (自動登録)" },
                                Some(&c.key), None, "ClamAV で問題なし。設定により自動で登録しました。".into(),
                                Some(&entry.hash), &["quarantine"],
                            ));
                        }
                        updates.push((c.key, entry));
                    } else {
                        let (kind, title) = if existed {
                            ("unowned-changed", "パッケージ外のファイルが変更されています")
                        } else {
                            ("unowned-new", "パッケージ外のファイルが追加されています")
                        };
                        findings.push(finding(
                            Severity::Warning, kind, title, Some(&c.key), None,
                            "どのパッケージにも属していません。ClamAV では問題は検出されませんでした。心当たりがあれば承認してください。".into(),
                            Some(&entry.hash), &["accept", "quarantine"],
                        ));
                    }
                }
            },
        }
    }
    if !updated_pkgs.is_empty() {
        let names: Vec<&str> = updated_pkgs.iter().map(|s| s.as_str()).take(30).collect();
        let more = if updated_pkgs.len() > 30 { format!(" ほか {} 件", updated_pkgs.len() - 30) } else { String::new() };
        findings.push(finding(
            Severity::Info, "pkg-updates", "パッケージ更新による変更を確認しました",
            None, None,
            format!("{} ファイル / {} パッケージ: {}{}", stats.pkg_updated, updated_pkgs.len(), names.join(", "), more),
            None, &[],
        ));
    }
    check_cancel()?;

    // --- shell diff
    prog.set(4);
    let mut shell_updates: Vec<(String, ShellEntry)> = Vec::new();
    let mut shell_removes: Vec<String> = Vec::new();
    let mut shell_seen: HashSet<&str> = HashSet::new();
    for f in &shell_files {
        shell_seen.insert(&f.path);
        let rec = ShellEntry { hash: f.hash, items: f.items.clone(), seen_at: started_ns };
        if init {
            if f.path == "/etc/ld.so.preload" && !f.items.is_empty() {
                findings.push(finding(
                    Severity::Warning, "ldpreload", "/etc/ld.so.preload が使われています",
                    Some(&f.path), None,
                    f.items.iter().map(shell_item_text).collect::<Vec<_>>().join("\n"),
                    Some(&f.hash), &["accept"],
                ));
            }
            shell_updates.push((f.path.clone(), rec));
            continue;
        }
        let old = base.shell.get(&f.path);
        if old.map_or(false, |o| o.hash == f.hash) {
            continue;
        }
        let oldset: HashSet<&ShellItem> = old.map(|o| o.items.iter().collect()).unwrap_or_default();
        let added: Vec<&ShellItem> = f.items.iter().filter(|i| !oldset.contains(i)).collect();
        let text = added.iter().map(|i| shell_item_text(i)).collect::<Vec<_>>().join("\n");
        if added.iter().any(|i| i.kind == ShellKind::Preload) {
            findings.push(finding(
                Severity::Critical, "shell-preload", "LD_PRELOAD が追加されました",
                Some(&f.path), None, text, Some(&f.hash), &["accept"],
            ));
        } else if !added.is_empty() {
            findings.push(finding(
                Severity::Warning, "shell-path-added",
                if old.is_none() { "実行パスを設定する起動ファイルが追加されました" } else { "シェル設定に実行パスが追加されました" },
                Some(&f.path), None, text, Some(&f.hash), &["accept"],
            ));
        } else {
            findings.push(finding(
                Severity::Info, "shell-changed",
                if old.is_none() { "シェル設定ファイルが追加されました" } else { "シェル設定ファイルが変更されました" },
                Some(&f.path), None, "実行パスの追加はありません。".into(), Some(&f.hash), &[],
            ));
            shell_updates.push((f.path.clone(), rec));
        }
    }
    if !init {
        for k in base.shell.keys() {
            if !shell_seen.contains(k.as_str()) {
                findings.push(finding(
                    Severity::Info, "shell-removed", "シェル設定ファイルが削除されました",
                    Some(k), None, String::new(), None, &[],
                ));
                shell_removes.push(k.clone());
            }
        }
    }

    // --- persist
    let dirty = init || !updates.is_empty() || !removes.is_empty() || !shell_updates.is_empty() || !shell_removes.is_empty();
    for (k, e) in updates {
        base.files.insert(k, e);
    }
    for k in removes {
        base.files.remove(&k);
    }
    for (k, e) in shell_updates {
        base.shell.insert(k, e);
    }
    for k in shell_removes {
        base.shell.remove(&k);
    }
    if dirty {
        base.updated_at = started_ns;
        state.save_baseline(&base)?;
    }
    mark("finalize", &mut phase_t);

    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.path.cmp(&b.path)));
    unowned_initial.sort();
    stats.phase_ms = phase_ms;
    Ok(Report {
        stats,
        mac: macst,
        clamav: clam,
        findings,
        unowned_initial,
        roots: roots
            .iter()
            .map(|r| format!("{}{} ({})", r.path.display(), if r.recursive { "/**" } else { "/*" }, r.source))
            .collect(),
        ..Default::default()
    })
}

#[cfg(test)]
mod kernel_link_tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(kernel_link_prefix("/vmlinuz"), Some("vmlinuz-"));
        assert_eq!(kernel_link_prefix("/initrd.img.old"), Some("initrd.img-"));
        assert_eq!(kernel_link_prefix("/boot/vmlinuz.old"), Some("vmlinuz-"));
        assert_eq!(kernel_link_prefix("/boot/vmlinux"), Some("vmlinux-"));
        assert_eq!(kernel_link_prefix("/usr/vmlinuz"), None);
        assert_eq!(kernel_link_prefix("/vmlinuz-6.1"), None);
    }

    #[test]
    fn versions() {
        let v = |l: &str, t: &str, p: &str| kernel_link_version(l, Path::new(t), p);
        assert_eq!(v("/vmlinuz", "boot/vmlinuz-6.12.1-amd64", "vmlinuz-").as_deref(), Some("6.12.1-amd64"));
        assert_eq!(v("/boot/vmlinuz", "vmlinuz-6.8.0-45-generic", "vmlinuz-").as_deref(), Some("6.8.0-45-generic"));
        assert_eq!(v("/initrd.img", "/boot/initrd.img-6.1.0-9-686", "initrd.img-").as_deref(), Some("6.1.0-9-686"));
        assert_eq!(v("/vmlinuz", "tmp/vmlinuz-6.1", "vmlinuz-"), None);
        assert_eq!(v("/vmlinuz", "boot/../tmp/vmlinuz-6.1", "vmlinuz-"), None);
        assert_eq!(v("/vmlinuz", "boot/initrd.img-6.1", "vmlinuz-"), None);
        assert_eq!(v("/vmlinuz", "boot/vmlinuz-", "vmlinuz-"), None);
    }
}
