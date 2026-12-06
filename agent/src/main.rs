//! inspectan-agent — runs in the user's session: asks the system service for a scan, shows a
//! "running" indicator with progress in the menu bar / tray / dock, then shows the result.
mod client;
mod host;
mod icon;
mod notify;
mod settings;
mod sni;
mod x11;

use icon::{fmt_elapsed, Phase, Ui};
use serde_json::Value;
use std::os::unix::process::CommandExt;
use std::process::Command;
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

pub enum Cmd {
    Event(Value),
    Closed,
    OpenGui,
    Cancel,
}

const USAGE: &str = "使い方:
  inspectan-agent scan [--scheduled]   検査を実行して結果を表示
  inspectan-agent init                 初回検査 (比較用データの作成)
  inspectan-agent login                ログイン時の処理 (自動起動から呼ばれます)
  inspectan-agent status               サービスの状態を表示
  inspectan-agent open                 結果の画面を開く (実行中の検査があればその画面)
  inspectan-agent cancel               実行中の検査を中止
  オプション: --indicator auto|menubar|sni|xembed|dockapp|window|notify";

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut indicator: Option<String> = None;
    if let Some(i) = args.iter().position(|a| a == "--indicator") {
        indicator = args.get(i + 1).cloned();
        args.drain(i..(i + 2).min(args.len()));
    }
    let scheduled = args.iter().any(|a| a == "--scheduled");
    let code = match args.first().map(|s| s.as_str()) {
        Some("scan") => run_scan(false, if scheduled { "scheduled" } else { "manual" }, indicator),
        Some("init") => run_scan(true, "manual", indicator),
        // hidden: animate a fake scan without the service, for checking indicators
        Some("demo") => {
            let outcome = args.get(1).cloned().unwrap_or_else(|| "ok".into());
            let secs: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(10);
            std::env::set_var("INSPECTAN_DEMO", format!("{}:{}", outcome, secs));
            run_scan(false, "demo", indicator)
        }
        Some("login") => login(),
        Some("open") => {
            if !host::call("Open") {
                launch_gui(&[]);
            }
            0
        }
        Some("cancel") => {
            if host::call("Cancel") {
                0
            } else {
                eprintln!("実行中の検査はありません");
                1
            }
        }
        Some("status") => {
            match client::query("status") {
                Some(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default()),
                None => eprintln!("サービスに接続できません ({})", client::socket_path()),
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

/// GUI to open: $INSPECTAN_GUI, else Inspectan.app under GNUstep (WindowMaker / NeXTSPACE, or when
/// the GTK GUI is not installed), else inspectan-gui.
fn gui_path() -> String {
    if let Ok(g) = std::env::var("INSPECTAN_GUI") {
        return g;
    }
    let gtk = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join("inspectan-gui").is_file()))
        .unwrap_or(false);
    if !gtk || x11::windowmaker_running() {
        let home = std::env::var("HOME").unwrap_or_default();
        let dirs = [
            format!("{}/GNUstep/Applications", home),
            "/Applications".into(),
            "/usr/local/lib/GNUstep/Applications".into(),
            "/usr/lib/GNUstep/Applications".into(),
            "/Library/Applications".into(),
            "/usr/NextSpace/Apps".into(),
        ];
        for d in dirs {
            let p = format!("{}/Inspectan.app/Inspectan", d);
            if std::path::Path::new(&p).is_file() {
                return p;
            }
        }
    }
    "inspectan-gui".into()
}

pub fn launch_gui(args: &[&str]) {
    let mut c = Command::new(gui_path());
    c.args(args);
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    if let Err(e) = c.spawn() {
        eprintln!("inspectan-gui を起動できません: {}", e);
    }
}

enum Front {
    /// the desktop's own menu bar draws it (ZacOS 9 JA), told over org.inspectan.Agent1
    Host,
    Sni(ksni::blocking::Handle<sni::SniTray>),
    X11(mpsc::Sender<Ui>),
    Notify,
}

impl Front {
    fn update(&self, ui: &Ui) {
        match self {
            Front::Sni(h) => {
                let u = ui.clone();
                h.update(move |t| t.ui = u);
            }
            Front::X11(tx) => {
                let _ = tx.send(ui.clone());
            }
            Front::Host | Front::Notify => {}
        }
    }
    fn shutdown(self) {
        match self {
            Front::Sni(h) => h.shutdown().wait(),
            Front::X11(tx) => drop(tx),
            Front::Host | Front::Notify => {}
        }
    }
}

fn choose_front(
    pref: &str,
    ui: &Ui,
    tx: &Sender<Cmd>,
    bus: &Option<zbus::blocking::Connection>,
    host: &Option<host::Host>,
) -> Front {
    // A menu bar that shows the scan itself attaches as soon as the name appears. Only ZacOS
    // has one, so elsewhere nothing waits for it.
    if let Some(h) = host {
        let zacos = std::env::var("XDG_CURRENT_DESKTOP").map(|d| d.contains("ZacOS")).unwrap_or(false);
        let wait = match pref {
            "menubar" => Duration::from_secs(2),
            "auto" if zacos => Duration::from_millis(600),
            _ => Duration::ZERO,
        };
        if h.wait_attached(wait) {
            return Front::Host;
        }
    }
    let try_sni = |need_host: bool| -> Option<Front> {
        let b = bus.as_ref()?;
        if !sni::available(b, need_host) {
            return None;
        }
        sni::spawn(ui.clone(), tx.clone()).map(Front::Sni)
    };
    let try_x = |mode: x11::XMode| -> Option<Front> {
        let (utx, urx) = mpsc::channel();
        x11::spawn(mode, ui.clone(), urx, tx.clone()).map(|_| Front::X11(utx))
    };
    let order: Vec<&str> = match pref {
        "sni" => vec!["sni!"],
        "xembed" => vec!["xembed"],
        "dockapp" => vec!["dockapp"],
        "window" => vec!["window"],
        "notify" => vec![],
        _ => {
            let mut v = vec!["sni", "xembed"];
            if x11::windowmaker_running() {
                v.push("dockapp");
            } else if !notifications_available(bus) {
                v.push("window");
            }
            v
        }
    };
    for o in order {
        let f = match o {
            "sni" => try_sni(true),
            "sni!" => try_sni(false),
            "xembed" if x11::tray_available() => try_x(x11::XMode::Tray),
            "dockapp" => try_x(x11::XMode::Dockapp),
            "window" if x11::display_available() => try_x(x11::XMode::Window),
            _ => None,
        };
        if let Some(f) = f {
            return f;
        }
    }
    Front::Notify
}

fn notifications_available(bus: &Option<zbus::blocking::Connection>) -> bool {
    let Some(b) = bus else { return false };
    let Ok(p) = zbus::blocking::fdo::DBusProxy::new(b) else { return false };
    let Ok(name) = zbus::names::BusName::try_from("org.freedesktop.Notifications") else { return false };
    if p.name_has_owner(name.clone()).unwrap_or(false) {
        return true;
    }
    p.list_activatable_names()
        .map(|v| v.iter().any(|n| n.as_str() == "org.freedesktop.Notifications"))
        .unwrap_or(false)
}

fn run_scan(init: bool, origin: &str, indicator: Option<String>) -> i32 {
    let mut st = settings::load();
    let ack: Vec<String> = if st.ack_mac { vec!["mac".into()] } else { vec![] };
    let bus = match zbus::blocking::Connection::session() {
        Ok(c) => Some(c),
        Err(e) => {
            if std::env::var_os("INSPECTAN_DEBUG").is_some() {
                eprintln!("session bus: {}", e);
            }
            None
        }
    };
    let mut note = notify::Notifier::new(bus.clone());
    let (tx, rx) = mpsc::channel::<Cmd>();
    let mut stream = None;
    if let Ok(d) = std::env::var("INSPECTAN_DEMO") {
        demo_events(&d, tx.clone());
    } else {
    let mut cl = match client::Client::request(if init { "init" } else { "scan" }, &ack, origin) {
        Ok(c) => c,
        Err(e) => {
            note.show(
                "Inspectan: 検査を開始できません",
                &format!("検査サービスに接続できません ({}): {}", client::socket_path(), e),
                "dialog-error",
                1,
                -1,
            );
            return 2;
        }
    };
    stream = cl.stream.try_clone().ok();
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            while let Some(v) = cl.next() {
                if tx.send(Cmd::Event(v)).is_err() {
                    return;
                }
            }
            let _ = tx.send(Cmd::Closed);
        });
    }
    }

    let mut ui = Ui::new(init);
    let pref = indicator.unwrap_or_else(|| st.indicator.clone());
    let mut host = host::Host::start(&ui, tx.clone());
    let front = choose_front(&pref, &ui, &tx, &bus, &host);
    let notify_progress = matches!(front, Front::Notify);
    let t0 = Instant::now();
    let mut last_notified = -100.0f32;
    let mut last_push = Instant::now() - Duration::from_secs(1);
    let mut report: Option<Value> = None;
    let mut failure: Option<String> = None;

    loop {
        match rx.recv_timeout(Duration::from_millis(250)) {
            Ok(Cmd::Event(v)) => match v["type"].as_str().unwrap_or("") {
                "progress" => {
                    ui.percent = v["percent"].as_f64().unwrap_or(0.0) as f32;
                    ui.label = v["label"].as_str().unwrap_or("").into();
                    ui.detail = v["detail"].as_str().unwrap_or("").into();
                    ui.elapsed_ms = v["elapsed_ms"].as_i64().unwrap_or(0);
                }
                "result" => {
                    report = Some(v["report"].clone());
                    break;
                }
                "busy" => {
                    failure = Some("別の検査を実行中です。終了後にもう一度お試しください。".into());
                    break;
                }
                "error" => {
                    failure = Some(v["message"].as_str().unwrap_or("不明なエラー").into());
                    break;
                }
                _ => {}
            },
            Ok(Cmd::Closed) => {
                failure.get_or_insert_with(|| "検査サービスとの接続が切れました".into());
                break;
            }
            Ok(Cmd::OpenGui) => launch_gui(&[]),
            Ok(Cmd::Cancel) => {
                if let Some(s) = &stream {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
                failure = Some("検査を中止しました".into());
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        if t0.elapsed().as_millis() as i64 > ui.elapsed_ms {
            ui.elapsed_ms = t0.elapsed().as_millis() as i64;
        }
        if last_push.elapsed() >= Duration::from_millis(250) {
            ui.tick = ui.tick.wrapping_add(1);
            front.update(&ui);
            if let Some(h) = host.as_mut() {
                h.update(&ui);
            }
            last_push = Instant::now();
        }
        if notify_progress && (ui.percent - last_notified >= 10.0) {
            note.show(
                &format!("Inspectan: {}中 {:.0}%", if init { "初回検査" } else { "検査" }, ui.percent),
                &format!("{}  経過 {}", ui.label, ui.elapsed_text()),
                "system-search",
                0,
                0,
            );
            last_notified = ui.percent;
        }
    }

    let code;
    let mut hold = Duration::from_secs(st.ok_seconds.max(1) as u64);
    match (&report, &failure) {
        (Some(r), _) => {
            let result = r["result"].as_str().unwrap_or("error").to_string();
            ui.elapsed_ms = r["elapsed_ms"].as_i64().unwrap_or(ui.elapsed_ms);
            ui.problems = r["findings"]
                .as_array()
                .map(|a| a.iter().filter(|f| f["severity"] != "info" && f["status"].is_null()).count())
                .unwrap_or(0);
            let when = format!(
                "開始 {}  終了 {}\n所要時間 {}",
                r["started_at_text"].as_str().unwrap_or(""),
                r["finished_at_text"].as_str().unwrap_or(""),
                fmt_elapsed(ui.elapsed_ms)
            );
            if origin != "demo" {
                st.seen_report = r["id"].as_str().unwrap_or("").into();
                settings::save(&st);
            }
            match result.as_str() {
                "ok" => {
                    ui.phase = Phase::Ok;
                    let files = r["stats"]["files"].as_u64().unwrap_or(0);
                    note.show(
                        &format!("Inspectan: {}完了 — OK", if init { "初回検査" } else { "検査" }),
                        &format!("{}\n対象 {} ファイル、問題は見つかりませんでした。", when, files),
                        "security-high",
                        0,
                        (st.ok_seconds.max(1) * 1000) as i32,
                    );
                    code = 0;
                }
                "problems" => {
                    ui.phase = Phase::Problems;
                    note.show(
                        &format!("Inspectan: 問題が見つかりました ({} 件)", ui.problems),
                        &format!("{}\n内容を確認して対処してください。", when),
                        "dialog-warning",
                        2,
                        0,
                    );
                    launch_gui(&["--alert"]);
                    hold = Duration::from_secs(3);
                    code = 1;
                }
                _ => {
                    ui.phase = Phase::Error;
                    note.show(
                        "Inspectan: 検査できませんでした",
                        &format!("{}\n{}", when, r["error"].as_str().unwrap_or("")),
                        "dialog-error",
                        1,
                        -1,
                    );
                    code = 2;
                }
            }
        }
        (None, f) => {
            ui.phase = Phase::Error;
            ui.elapsed_ms = t0.elapsed().as_millis() as i64;
            note.show(
                "Inspectan",
                &format!("{}\n経過 {}", f.clone().unwrap_or_default(), ui.elapsed_text()),
                "dialog-information",
                1,
                -1,
            );
            code = 2;
        }
    }
    front.update(&ui);
    if let Some(h) = host.as_mut() {
        h.update(&ui);
    }
    // keep the result visible for a while, then exit
    let until = Instant::now() + hold;
    while Instant::now() < until {
        if let Ok(Cmd::OpenGui) = rx.recv_timeout(Duration::from_millis(200)) {
            launch_gui(&[]);
            break;
        }
    }
    front.shutdown();
    code
}

/// Session start: make the session environment visible to systemd --user timers, then handle
/// "no baseline yet" (first-run dialog) and an unseen first-boot report.
fn login() -> i32 {
    let _ = Command::new("systemctl")
        .args(["--user", "import-environment", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_CURRENT_DESKTOP", "XDG_SESSION_TYPE", "DBUS_SESSION_BUS_ADDRESS"])
        .status();
    let Some(s) = client::query("status") else { return 0 };
    let mut st = settings::load();
    if s["baseline"] == false {
        if s["running"] == true || s["firstboot_pending"] == true {
            return 0;
        }
        launch_gui(&["--first-run"]);
        return 0;
    }
    let id = s["last_report_id"].as_str().unwrap_or("");
    if !id.is_empty() && id != st.seen_report && s["last_origin"] == "firstboot" {
        st.seen_report = id.to_string();
        settings::save(&st);
        if s["last_result"] == "ok" {
            let mut n = notify::Notifier::new(zbus::blocking::Connection::session().ok());
            n.show(
                "Inspectan: 初回起動時の検査 — OK",
                &format!("{} に完了しました。問題は見つかりませんでした。", s["last_scan_at_text"].as_str().unwrap_or("")),
                "security-high",
                0,
                (st.ok_seconds.max(1) * 1000) as i32,
            );
        } else {
            launch_gui(&["--alert"]);
        }
    }
    0
}

fn demo_events(spec: &str, tx: Sender<Cmd>) {
    let (outcome, secs) = spec.split_once(':').unwrap_or(("ok", "10"));
    let outcome = outcome.to_string();
    let secs: u64 = secs.parse().unwrap_or(10);
    std::thread::spawn(move || {
        let t0 = Instant::now();
        let total = Duration::from_secs(secs.max(1));
        let labels = ["ファイル一覧を取得中", "変更されたファイルを検証中", "ClamAV で検査中"];
        while t0.elapsed() < total {
            let p = t0.elapsed().as_secs_f64() / total.as_secs_f64() * 100.0;
            let l = labels[((p / 34.0) as usize).min(2)];
            let el = t0.elapsed().as_millis() as i64;
            let v = serde_json::json!({"type": "progress", "percent": (p * 10.0).round() / 10.0, "label": l, "detail": "", "elapsed_ms": el});
            if tx.send(Cmd::Event(v)).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let el = t0.elapsed().as_millis() as i64;
        let problems = outcome == "problems";
        let findings = if problems {
            serde_json::json!([{"severity": "critical", "status": null}, {"severity": "warning", "status": null}])
        } else {
            serde_json::json!([])
        };
        let r = serde_json::json!({"type": "result", "report": {
            "id": "demo", "result": if problems { "problems" } else { "ok" }, "elapsed_ms": el,
            "started_at_text": "-", "finished_at_text": "-", "stats": {"files": 12345}, "findings": findings}});
        let _ = tx.send(Cmd::Event(r));
    });
}
