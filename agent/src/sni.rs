//! StatusNotifierItem front end (ZacOS9 menu bar, KDE Plasma, Xfce, GNOME + AppIndicator extension).
use crate::icon::{render, to_sni_bytes, Phase, Ui};
use crate::Cmd;
use ksni::blocking::{Handle, TrayMethods};
use ksni::menu::{MenuItem, StandardItem};
use std::sync::mpsc::Sender;

pub struct SniTray {
    pub ui: Ui,
    pub tx: Sender<Cmd>,
}

impl ksni::Tray for SniTray {
    fn id(&self) -> String {
        "inspectan".into()
    }
    fn title(&self) -> String {
        "Inspectan".into()
    }
    fn category(&self) -> ksni::Category {
        ksni::Category::SystemServices
    }
    fn status(&self) -> ksni::Status {
        match self.ui.phase {
            Phase::Problems => ksni::Status::NeedsAttention,
            _ => ksni::Status::Active,
        }
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        [22u32, 32, 48]
            .iter()
            .map(|&s| ksni::Icon {
                width: s as i32,
                height: s as i32,
                data: to_sni_bytes(&render(&self.ui, s)),
            })
            .collect()
    }
    fn attention_icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon_pixmap()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Inspectan".into(),
            description: format!("{}\n{} {}", self.ui.headline(), self.ui.label, self.ui.detail),
            ..Default::default()
        }
    }
    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(Cmd::OpenGui);
    }
    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut v: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: self.ui.headline(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Inspectan を開く".into(),
                activate: Box::new(|t: &mut Self| {
                    let _ = t.tx.send(Cmd::OpenGui);
                }),
                ..Default::default()
            }
            .into(),
        ];
        if self.ui.phase == Phase::Running {
            v.push(
                StandardItem {
                    label: "検査を中止".into(),
                    activate: Box::new(|t: &mut Self| {
                        let _ = t.tx.send(Cmd::Cancel);
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        v
    }
    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        true
    }
}

pub fn spawn(ui: Ui, tx: Sender<Cmd>) -> Option<Handle<SniTray>> {
    // Some menu bars (ZacOS9) run the watcher but never set IsStatusNotifierHostRegistered.
    match (SniTray { ui, tx }).assume_sni_available(true).spawn() {
        Ok(h) => Some(h),
        Err(e) => {
            if std::env::var_os("INSPECTAN_DEBUG").is_some() {
                eprintln!("sni: {}", e);
            }
            None
        }
    }
}

/// A watcher is running. With `need_host`, also require a registered host that draws items
/// (ZacOS9's menu bar runs a watcher only to read the input method's state).
pub fn available(conn: &zbus::blocking::Connection, need_host: bool) -> bool {
    let Ok(p) = zbus::blocking::fdo::DBusProxy::new(conn) else { return false };
    let Ok(name) = zbus::names::BusName::try_from("org.kde.StatusNotifierWatcher") else { return false };
    if !p.name_has_owner(name).unwrap_or(false) {
        return false;
    }
    if !need_host {
        return true;
    }
    let host: zbus::Result<bool> = zbus::blocking::Proxy::new(
        conn,
        "org.kde.StatusNotifierWatcher",
        "/StatusNotifierWatcher",
        "org.kde.StatusNotifierWatcher",
    )
    .and_then(|px| px.get_property("IsStatusNotifierHostRegistered"));
    host.unwrap_or(false)
}
