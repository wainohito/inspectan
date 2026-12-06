//! org.freedesktop.Notifications client.
use std::collections::HashMap;
use zbus::zvariant::Value;

pub struct Notifier {
    conn: Option<zbus::blocking::Connection>,
    id: u32,
}

impl Notifier {
    pub fn new(conn: Option<zbus::blocking::Connection>) -> Notifier {
        Notifier { conn, id: 0 }
    }

    /// urgency: 0 low, 1 normal, 2 critical. timeout_ms: -1 default, 0 never.
    pub fn show(&mut self, summary: &str, body: &str, icon: &str, urgency: u8, timeout_ms: i32) {
        let Some(c) = &self.conn else {
            eprintln!("{}: {}", summary, body);
            return;
        };
        let mut hints: HashMap<&str, Value> = HashMap::new();
        hints.insert("urgency", Value::U8(urgency));
        hints.insert("desktop-entry", Value::from("inspectan"));
        let r = c.call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &("Inspectan", self.id, icon, summary, body, Vec::<&str>::new(), hints, timeout_ms),
        );
        match r.and_then(|m| m.body().deserialize::<u32>()) {
            Ok(id) => self.id = id,
            Err(_) => eprintln!("{}: {}", summary, body),
        }
    }
}
