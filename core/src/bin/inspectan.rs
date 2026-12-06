//! inspectan — scanner CLI and socket service entry point.
use inspectan_core::config::Config;
use inspectan_core::report::Severity;
use inspectan_core::scan::{self, Options, ScanKind};
use inspectan_core::serve;
use inspectan_core::state::State;
use serde_json::Value;
use std::io::Write;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const USAGE: &str = "使い方:
  inspectan scan [--init [--force]] [--origin NAME] [--ack mac] [--json]
  inspectan status | report
  inspectan targets [--json]  このマシンでの検査対象ディレクトリ
  inspectan firstboot      初回起動時の検査 (firstboot-pending がある場合のみ)
  inspectan serve          ソケット接続 1 件を処理 (systemd から起動)";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match args.first().map(|s| s.as_str()) {
        Some("serve") => serve::serve(),
        Some("scan") => cmd_scan(&args[1..]),
        Some("firstboot") => cmd_firstboot(),
        Some("status") => {
            println!("{}", serve::status_json(&State::new()));
            0
        }
        Some("targets") => cmd_targets(&args[1..]),
        Some("report") => {
            match State::new().last_report() {
                Some(r) => println!("{}", serde_json::to_string_pretty(&r).unwrap()),
                None => eprintln!("レポートはまだありません"),
            }
            0
        }
        _ => {
            eprintln!("{}", USAGE);
            2
        }
    };
    std::process::exit(code);
}

fn human_emit(v: Value) {
    let t = v["type"].as_str().unwrap_or("");
    let mut e = std::io::stderr();
    match t {
        "started" => {
            let _ = writeln!(e, "開始: {}", v["started_at_text"].as_str().unwrap_or(""));
        }
        "progress" => {
            let _ = write!(
                e,
                "\r\x1b[K[{:5.1}%] {} {}  経過 {}",
                v["percent"].as_f64().unwrap_or(0.0),
                v["label"].as_str().unwrap_or(""),
                v["detail"].as_str().unwrap_or(""),
                v["elapsed_text"].as_str().unwrap_or("")
            );
            let _ = e.flush();
        }
        _ => {}
    }
}

fn run_scan(opts: Options, json: bool) -> i32 {
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("設定エラー: {:#}", e);
            return 2;
        }
    };
    if cfg.hash_threads > 0 {
        let _ = rayon::ThreadPoolBuilder::new().num_threads(cfg.hash_threads).build_global();
    }
    let st = State::new();
    let _guard = match st.lock(false) {
        Ok(Some(g)) => g,
        Ok(None) => {
            eprintln!("別の検査を実行中です");
            return 3;
        }
        Err(e) => {
            eprintln!("{}: {}", st.dir.display(), e);
            return 2;
        }
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let emit: Box<scan::Emit> = if json {
        Box::new(|v: Value| println!("{}", v))
    } else {
        Box::new(human_emit)
    };
    let r = match scan::run(&opts, &cfg, &st, &*emit, &cancel) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("\nエラー: {:#}", e);
            return 2;
        }
    };
    if json {
        println!("{}", serde_json::json!({"type": "result", "report": r}));
    } else {
        eprintln!("\r\x1b[K");
        println!("結果: {}", match r.result.as_str() {
            "ok" => "OK",
            "problems" => "問題あり",
            "cancelled" => "中止",
            _ => "エラー",
        });
        println!("開始 {} / 終了 {} / 所要時間 {}", r.started_at_text, r.finished_at_text, r.elapsed_text);
        if let Some(e) = &r.error {
            println!("エラー: {}", e);
        }
        let s = &r.stats;
        println!(
            "対象 {} 件 (未変更 {} / 検証 {} / {:.1} MB) パッケージ更新 {} 自動登録 {} 削除 {} 読めない {}",
            s.files, s.unchanged, s.examined, s.hashed_bytes as f64 / 1e6, s.pkg_updated, s.auto_accepted, s.deleted, s.unreadable
        );
        println!("ClamAV: {} ({}) 検査 {} 件 検出 {} 件", if r.clamav.available { "あり" } else { "なし" }, r.clamav.used, r.clamav.scanned, r.clamav.infected);
        println!("{}", r.mac.summary());
        if r.kind == "init" {
            println!("パッケージ外として登録: {} 件", r.unowned_initial.len());
        }
        for f in &r.findings {
            let sev = match f.severity {
                Severity::Critical => "重大",
                Severity::Warning => "警告",
                Severity::Info => "情報",
            };
            println!(
                "  [{}] {} {}{}",
                sev,
                f.title,
                f.path.as_deref().unwrap_or(""),
                f.package.as_ref().map(|p| format!(" ({})", p)).unwrap_or_default()
            );
            if !f.detail.is_empty() {
                for l in f.detail.lines() {
                    println!("        {}", l);
                }
            }
        }
    }
    match r.result.as_str() {
        "ok" => 0,
        "problems" => 1,
        _ => 2,
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut opts = Options {
        kind: ScanKind::Scan,
        origin: "cli".into(),
        ack: vec![],
        requested_by: Some(unsafe { libc::getuid() }),
        force: false,
    };
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--init" => opts.kind = ScanKind::Init,
            "--force" => opts.force = true,
            "--json" => json = true,
            "--origin" => {
                i += 1;
                opts.origin = args.get(i).cloned().unwrap_or_default();
            }
            "--ack" => {
                i += 1;
                opts.ack.push(args.get(i).cloned().unwrap_or_default());
            }
            a => {
                eprintln!("不明な引数: {}\n{}", a, USAGE);
                return 2;
            }
        }
        i += 1;
    }
    run_scan(opts, json)
}

fn cmd_firstboot() -> i32 {
    let st = State::new();
    let marker = st.firstboot_marker();
    if !marker.exists() {
        return 0;
    }
    let code = if st.has_baseline() {
        0
    } else {
        run_scan(
            Options {
                kind: ScanKind::Init,
                origin: "firstboot".into(),
                ack: vec![],
                requested_by: None,
                force: false,
            },
            false,
        )
    };
    if code <= 1 {
        let _ = std::fs::remove_file(&marker);
    }
    code
}

fn cmd_targets(args: &[String]) -> i32 {
    let cfg = match Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("設定エラー: {:#}", e);
            return 2;
        }
    };
    let v = inspectan_core::targets::describe(&cfg);
    if args.iter().any(|a| a == "--json") {
        println!("{}", v);
        return 0;
    }
    println!("{} の検査対象", v["os"].as_str().unwrap_or(""));
    for r in v["roots"].as_array().into_iter().flatten() {
        let range = if r["recursive"].as_bool().unwrap_or(false) { "以下すべて" } else { "直下のみ" };
        let files = if r["mode"] == "all" { "全ファイル" } else { "実行ファイル・ライブラリ" };
        let mut line = format!("  {}  [{} / {}]", r["path"].as_str().unwrap_or(""), range, files);
        let aliases: Vec<&str> = r["aliases"].as_array().into_iter().flatten().filter_map(|a| a.as_str()).collect();
        if !aliases.is_empty() {
            line.push_str(&format!("  ← {}", aliases.join(", ")));
        }
        println!("{}", line);
    }
    let links: Vec<String> = v["links"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|l| format!("{} → {}", l["path"].as_str().unwrap_or(""), l["target"].as_str().unwrap_or("")))
        .collect();
    if !links.is_empty() {
        println!("リンク: {}", links.join(", "));
    }
    let missing: Vec<&str> = v["missing"].as_array().into_iter().flatten().filter_map(|m| m["path"].as_str()).collect();
    if !missing.is_empty() {
        println!("このマシンに無いため対象外: {}", missing.join(", "));
    }
    if unsafe { libc::geteuid() } != 0 {
        eprintln!("(一般ユーザーで実行したため、読めないホームのシェル設定は含まれていません)");
    }
    0
}
