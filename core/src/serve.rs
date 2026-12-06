//! One request per connection on the systemd-activated socket (Accept=yes):
//! the request is one JSON line on stdin, events are JSON lines on stdout.
use crate::config::Config;
use crate::quarantine;
use crate::scan::{self, Options, ScanKind};
use crate::state::State;
use crate::util::local_time;
use serde::Deserialize;
use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[derive(Deserialize, Default)]
struct Request {
    cmd: String,
    #[serde(default)]
    ack: Vec<String>,
    #[serde(default)]
    origin: Option<String>,
}

pub fn peer_uid() -> Option<u32> {
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = libc::getsockopt(
            0,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut _ as *mut libc::c_void,
            &mut len,
        );
        if r == 0 {
            Some(cred.uid)
        } else {
            None
        }
    }
}

pub fn status_json(st: &State) -> Value {
    let s = st.load_status();
    let created = std::fs::metadata(st.baseline_path()).ok().map(|_| ());
    let last_ms = s.last_scan_ns / 1_000_000;
    json!({
        "type": "status",
        "baseline": created.is_some(),
        "running": st.is_busy(),
        "firstboot_pending": st.firstboot_marker().exists(),
        "last_scan_at": last_ms,
        "last_scan_at_text": if last_ms > 0 { local_time(last_ms) } else { String::new() },
        "last_result": s.last_result,
        "last_report_id": s.last_report_id,
        "last_origin": s.last_origin,
    })
}

pub fn serve() -> i32 {
    let out = Arc::new(Mutex::new(io::stdout()));
    let cancel = Arc::new(AtomicBool::new(false));
    let emit = {
        let out = out.clone();
        let cancel = cancel.clone();
        move |v: Value| {
            let mut o = out.lock().unwrap();
            if writeln!(o, "{}", v).and_then(|_| o.flush()).is_err() {
                cancel.store(true, Ordering::Relaxed);
            }
        }
    };
    let mut line = String::new();
    let stdin = io::stdin();
    let mut lock = stdin.lock();
    if lock.by_ref().take(65536).read_line(&mut line).is_err() {
        return 1;
    }
    drop(lock);
    let req: Request = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            emit(json!({"type": "error", "message": format!("不正な要求: {}", e)}));
            return 1;
        }
    };
    let st = State::new();
    match req.cmd.as_str() {
        "status" => emit(status_json(&st)),
        "report" => emit(json!({"type": "report", "report": st.last_report()})),
        "targets" => match Config::load() {
            Ok(cfg) => emit(crate::targets::describe(&cfg)),
            Err(e) => {
                emit(json!({"type": "error", "message": format!("{:#}", e)}));
                return 1;
            }
        },
        "quarantine-list" => emit(json!({"type": "quarantine", "items": quarantine::list(&st)})),
        "scan" | "init" => {
            let cfg = match Config::load() {
                Ok(c) => c,
                Err(e) => {
                    emit(json!({"type": "error", "message": format!("{:#}", e)}));
                    return 1;
                }
            };
            let guard = match st.lock(false) {
                Ok(Some(g)) => g,
                Ok(None) => {
                    emit(json!({"type": "busy", "message": "別の検査を実行中です"}));
                    return 0;
                }
                Err(e) => {
                    emit(json!({"type": "error", "message": e.to_string()}));
                    return 1;
                }
            };
            // client hang-up (EOF on the socket) cancels the scan
            {
                let cancel = cancel.clone();
                std::thread::spawn(move || {
                    let mut buf = [0u8; 256];
                    loop {
                        match io::stdin().read(&mut buf) {
                            Ok(0) | Err(_) => {
                                cancel.store(true, Ordering::Relaxed);
                                break;
                            }
                            Ok(_) => {}
                        }
                    }
                });
            }
            let kind = if req.cmd == "init" { ScanKind::Init } else { ScanKind::Scan };
            let opts = Options {
                kind,
                origin: req.origin.unwrap_or_else(|| "manual".into()),
                ack: req.ack,
                requested_by: peer_uid(),
                force: false,
            };
            let rayon_threads = cfg.hash_threads;
            if rayon_threads > 0 {
                let _ = rayon::ThreadPoolBuilder::new().num_threads(rayon_threads).build_global();
            }
            match scan::run(&opts, &cfg, &st, &emit, &cancel) {
                Ok(r) => emit(json!({"type": "result", "report": r})),
                Err(e) => emit(json!({"type": "error", "message": format!("{:#}", e)})),
            }
            drop(guard);
        }
        other => {
            emit(json!({"type": "error", "message": format!("不明なコマンド: {}", other)}));
            return 1;
        }
    }
    0
}
