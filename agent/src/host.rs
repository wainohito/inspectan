//! `org.inspectan.Agent1` on the session bus, so a desktop's own menu bar can show the scan.
//!
//! ZacOS 9 JA's menu bar watches for this name. When it appears, the menu bar calls `Attach()`.
//! From then on the agent draws nothing of its own: it sends `Changed(json)` on every update,
//! and answers `GetStatus()` with the same JSON. The menu bar's items call `Open()` and `Cancel()`
//! (through `inspectan-agent open|cancel`). The name goes away when the agent exits, and the
//! menu bar's item with it.
use crate::icon::{Phase, Ui};
use crate::Cmd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const NAME: &str = "org.inspectan.Agent1";
pub const PATH: &str = "/org/inspectan/Agent1";

struct Agent {
    status: Arc<Mutex<String>>,
    attached: Arc<AtomicBool>,
    tx: Mutex<Sender<Cmd>>,
}

#[zbus::interface(name = "org.inspectan.Agent1")]
impl Agent {
    fn get_status(&self) -> String {
        self.status.lock().map(|s| s.clone()).unwrap_or_default()
    }
    fn attach(&self) {
        self.attached.store(true, Ordering::SeqCst);
    }
    fn cancel(&self) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(Cmd::Cancel);
        }
    }
    fn open(&self) {
        if let Ok(tx) = self.tx.lock() {
            let _ = tx.send(Cmd::OpenGui);
        }
    }
}

pub struct Host {
    conn: zbus::blocking::Connection,
    status: Arc<Mutex<String>>,
    attached: Arc<AtomicBool>,
    last: String,
}

/// What the menu bar reads. `percent` is the scan's 0..100; `elapsed_ms` counts from its start.
pub fn status_json(ui: &Ui) -> String {
    let phase = match ui.phase {
        Phase::Running => "running",
        Phase::Ok => "ok",
        Phase::Problems => "problems",
        Phase::Error => "error",
    };
    serde_json::json!({
        "phase": phase,
        "percent": if matches!(ui.phase, Phase::Running) { (ui.percent as f64 * 10.0).round() / 10.0 } else { 100.0 },
        "elapsed_ms": ui.elapsed_ms,
        "problems": ui.problems,
        "init": ui.init,
        "label": ui.label,
    })
    .to_string()
}

impl Host {
    /// Takes the name; None when the bus is missing or another agent already has it.
    pub fn start(ui: &Ui, tx: Sender<Cmd>) -> Option<Host> {
        let status = Arc::new(Mutex::new(status_json(ui)));
        let attached = Arc::new(AtomicBool::new(false));
        let agent = Agent { status: status.clone(), attached: attached.clone(), tx: Mutex::new(tx) };
        let conn = zbus::blocking::connection::Builder::session()
            .ok()?
            .name(NAME)
            .ok()?
            .serve_at(PATH, agent)
            .ok()?
            .build()
            .map_err(|e| {
                if std::env::var_os("INSPECTAN_DEBUG").is_some() {
                    eprintln!("{}: {}", NAME, e);
                }
            })
            .ok()?;
        Some(Host { conn, status, attached, last: String::new() })
    }

    /// Whether a menu bar attached within `wait`.
    pub fn wait_attached(&self, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        while Instant::now() < until {
            if self.attached.load(Ordering::SeqCst) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        self.attached.load(Ordering::SeqCst)
    }

    pub fn update(&mut self, ui: &Ui) {
        let json = status_json(ui);
        if json == self.last {
            return;
        }
        if let Ok(mut s) = self.status.lock() {
            *s = json.clone();
        }
        let _ = self.conn.emit_signal(None::<zbus::names::BusName<'_>>, PATH, NAME, "Changed", &(json.as_str(),));
        self.last = json;
    }
}

/// `inspectan-agent open|cancel`: ask the running agent. False when none runs.
pub fn call(method: &str) -> bool {
    let Ok(conn) = zbus::blocking::Connection::session() else { return false };
    conn.call_method(Some(NAME), PATH, Some(NAME), method, &()).is_ok()
}
