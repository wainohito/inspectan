//! X11 front ends: XEmbed system tray icon (wmsystemtray, stalonetray, …) and a WindowMaker /
//! NeXTSPACE dockapp (withdrawn window with an icon window).
use crate::icon::{flatten, render, render_dockapp, render_panel, Ui};
use crate::Cmd;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;
use x11rb::connection::Connection;
use x11rb::protocol::xproto::*;
use x11rb::protocol::Event;
use x11rb::rust_connection::RustConnection;
use x11rb::wrapper::ConnectionExt as _;
use x11rb::{COPY_DEPTH_FROM_PARENT, CURRENT_TIME};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum XMode {
    Tray,
    Dockapp,
    /// small always-on-top window: for desktops with neither a tray nor notifications
    Window,
}

fn atom(c: &RustConnection, name: &str) -> Option<Atom> {
    c.intern_atom(false, name.as_bytes()).ok()?.reply().ok().map(|r| r.atom)
}

fn tray_owner(c: &RustConnection, screen: usize) -> Option<Window> {
    let a = atom(c, &format!("_NET_SYSTEM_TRAY_S{}", screen))?;
    let o = c.get_selection_owner(a).ok()?.reply().ok()?.owner;
    (o != x11rb::NONE).then_some(o)
}

pub fn tray_available() -> bool {
    if std::env::var_os("DISPLAY").is_none() {
        return false;
    }
    match x11rb::connect(None) {
        Ok((c, s)) => tray_owner(&c, s).is_some(),
        Err(_) => false,
    }
}

/// Is the running window manager WindowMaker (or NeXTSPACE's Workspace, which is built on it)?
pub fn windowmaker_running() -> bool {
    if std::env::var_os("DISPLAY").is_none() {
        return false;
    }
    let Ok((c, s)) = x11rb::connect(None) else { return false };
    let root = c.setup().roots[s].root;
    let Some(a) = atom(&c, "_WINDOWMAKER_WM_PROTOCOLS") else { return false };
    c.get_property(false, root, a, AtomEnum::ANY, 0, 1)
        .ok()
        .and_then(|r| r.reply().ok())
        .map_or(false, |r| r.type_ != x11rb::NONE)
}

struct Painter {
    depth: u8,
    gc: Gcontext,
}

impl Painter {
    fn put(&self, c: &RustConnection, win: Window, x: i16, y: i16, w: u16, h: u16, px: &[u32]) {
        let data: Vec<u8> = px.iter().flat_map(|p| p.to_le_bytes()).collect();
        let _ = c.put_image(ImageFormat::Z_PIXMAP, win, self.gc, w, h, x, y, 0, self.depth, &data);
    }
}

fn draw_tray(c: &RustConnection, p: &Painter, win: Window, ui: &Ui, w: u16, h: u16) {
    let size = w.min(h).max(8);
    let s = (size as f32 * 0.86) as u32;
    let ox = (w as u32 - s) / 2;
    let oy = (h as u32 - s) / 2;
    let px = render(ui, s);
    let flat = flatten(&px, 0x808080);
    let _ = c.clear_area(false, win, 0, 0, w, h);
    // only opaque runs, so the tray's (ParentRelative) background shows around the shield
    for y in 0..s {
        let mut x = 0;
        while x < s {
            if (px[(y * s + x) as usize] >> 24) < 96 {
                x += 1;
                continue;
            }
            let start = x;
            while x < s && (px[(y * s + x) as usize] >> 24) >= 96 {
                x += 1;
            }
            let row = &flat[(y * s + start) as usize..(y * s + x) as usize];
            p.put(c, win, (ox + start) as i16, (oy + y) as i16, (x - start) as u16, 1, row);
        }
    }
    let _ = c.flush();
}

fn draw_panel(c: &RustConnection, p: &Painter, win: Window, ui: &Ui, name: Atom, utf8: Atom) {
    let px = render_panel(ui);
    p.put(c, win, 0, 0, 240, 64, &px);
    let title = format!("Inspectan — {}", ui.headline());
    let _ = c.change_property8(PropMode::REPLACE, win, name, utf8, title.as_bytes());
    let _ = c.flush();
}

pub fn display_available() -> bool {
    std::env::var_os("DISPLAY").is_some() && x11rb::connect(None).is_ok()
}

fn draw_dock(c: &RustConnection, p: &Painter, win: Window, ui: &Ui) {
    let px = render_dockapp(ui);
    p.put(c, win, 0, 0, 64, 64, &px);
    let _ = c.flush();
}

/// Start the X11 front end in its own thread. Returns None when it cannot be set up
/// (no display, no tray). Updates arrive on `rx`; clicks are sent as Cmd::OpenGui.
pub fn spawn(mode: XMode, first: Ui, rx: Receiver<Ui>, tx: Sender<Cmd>) -> Option<std::thread::JoinHandle<()>> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<bool>();
    let h = std::thread::spawn(move || {
        let r = run(mode, first, rx, tx, &ready_tx);
        if let Err(e) = r {
            eprintln!("inspectan-agent: X11 表示エラー: {}", e);
            let _ = ready_tx.send(false);
        }
    });
    match ready_rx.recv_timeout(Duration::from_secs(3)) {
        Ok(true) => Some(h),
        _ => None,
    }
}

fn run(mode: XMode, mut ui: Ui, rx: Receiver<Ui>, tx: Sender<Cmd>, ready: &Sender<bool>) -> Result<(), Box<dyn std::error::Error>> {
    let (c, sn) = x11rb::connect(None)?;
    let screen = c.setup().roots[sn].clone();
    let depth = screen.root_depth;
    let mask = EventMask::EXPOSURE | EventMask::STRUCTURE_NOTIFY | EventMask::BUTTON_PRESS;
    let wm_class = b"inspectan\0Inspectan\0";
    let (main, draw_win, mut w, mut h) = match mode {
        XMode::Tray => {
            let owner = tray_owner(&c, sn).ok_or("システムトレイが見つかりません")?;
            let win = c.generate_id()?;
            c.create_window(
                COPY_DEPTH_FROM_PARENT, win, screen.root, 0, 0, 24, 24, 0,
                WindowClass::INPUT_OUTPUT, 0,
                &CreateWindowAux::new().background_pixmap(BackPixmap::PARENT_RELATIVE).event_mask(mask),
            )?;
            c.change_property8(PropMode::REPLACE, win, AtomEnum::WM_CLASS, AtomEnum::STRING, wm_class)?;
            c.change_property8(PropMode::REPLACE, win, AtomEnum::WM_NAME, AtomEnum::STRING, b"Inspectan")?;
            let xi = atom(&c, "_XEMBED_INFO").ok_or("atom")?;
            c.change_property32(PropMode::REPLACE, win, xi, xi, &[0, 1])?;
            let op = atom(&c, "_NET_SYSTEM_TRAY_OPCODE").ok_or("atom")?;
            let ev = ClientMessageEvent::new(32, owner, op, [CURRENT_TIME, 0, win, 0, 0]);
            c.send_event(false, owner, EventMask::NO_EVENT, ev)?;
            (win, win, 24u16, 24u16)
        }
        XMode::Dockapp => {
            let main = c.generate_id()?;
            let icon = c.generate_id()?;
            for (win, ev) in [(main, EventMask::STRUCTURE_NOTIFY), (icon, mask)] {
                c.create_window(
                    COPY_DEPTH_FROM_PARENT, win, screen.root, 0, 0, 64, 64, 0,
                    WindowClass::INPUT_OUTPUT, 0,
                    &CreateWindowAux::new().background_pixel(screen.black_pixel).event_mask(ev),
                )?;
            }
            c.change_property8(PropMode::REPLACE, main, AtomEnum::WM_CLASS, AtomEnum::STRING, b"inspectan\0DockApp\0")?;
            c.change_property8(PropMode::REPLACE, main, AtomEnum::WM_NAME, AtomEnum::STRING, b"Inspectan")?;
            // WM_HINTS: Input|State|IconWindow|WindowGroup, initial_state = Withdrawn
            let hints: [u32; 9] = [1 | 2 | 8 | 64, 0, 0, 0, icon, 0, 0, 0, main];
            c.change_property32(PropMode::REPLACE, main, AtomEnum::WM_HINTS, AtomEnum::WM_HINTS, &hints)?;
            (main, icon, 64u16, 64u16)
        }
        XMode::Window => {
            let win = c.generate_id()?;
            let (ww, wh) = (240u16, 64u16);
            let x = (screen.width_in_pixels as i32 - ww as i32 - 24).max(0) as i16;
            c.create_window(
                COPY_DEPTH_FROM_PARENT, win, screen.root, x, 40, ww, wh, 0,
                WindowClass::INPUT_OUTPUT, 0,
                &CreateWindowAux::new().background_pixel(screen.white_pixel).event_mask(mask),
            )?;
            c.change_property8(PropMode::REPLACE, win, AtomEnum::WM_CLASS, AtomEnum::STRING, wm_class)?;
            c.change_property8(PropMode::REPLACE, win, AtomEnum::WM_NAME, AtomEnum::STRING, b"Inspectan")?;
            // WM_NORMAL_HINTS: program position + fixed size
            let mut hints = [0u32; 18];
            hints[0] = 4 | 16 | 32; // PPosition | PMinSize | PMaxSize
            hints[1] = x as u32;
            hints[2] = 40;
            hints[5] = ww as u32;
            hints[6] = wh as u32;
            hints[7] = ww as u32;
            hints[8] = wh as u32;
            c.change_property32(PropMode::REPLACE, win, AtomEnum::WM_NORMAL_HINTS, AtomEnum::WM_SIZE_HINTS, &hints)?;
            if let (Some(st), Some(above), Some(ty), Some(util)) = (
                atom(&c, "_NET_WM_STATE"),
                atom(&c, "_NET_WM_STATE_ABOVE"),
                atom(&c, "_NET_WM_WINDOW_TYPE"),
                atom(&c, "_NET_WM_WINDOW_TYPE_UTILITY"),
            ) {
                c.change_property32(PropMode::REPLACE, win, st, AtomEnum::ATOM, &[above])?;
                c.change_property32(PropMode::REPLACE, win, ty, AtomEnum::ATOM, &[util])?;
            }
            (win, win, ww, wh)
        }
    };
    let net_wm_name = atom(&c, "_NET_WM_NAME").unwrap_or(AtomEnum::WM_NAME.into());
    let utf8 = atom(&c, "UTF8_STRING").unwrap_or(AtomEnum::STRING.into());
    let gc = c.generate_id()?;
    c.create_gc(gc, draw_win, &CreateGCAux::new())?;
    let painter = Painter { depth, gc };
    // XEmbed: the tray maps the icon itself (XEMBED_MAPPED); a dockapp maps its leader window
    if mode != XMode::Tray {
        c.map_window(main)?;
    }
    c.flush()?;
    if std::env::var_os("INSPECTAN_DEBUG").is_some() {
        eprintln!("x11: mode {:?} window 0x{:x} depth {}", mode, draw_win, depth);
    }
    let _ = ready.send(true);

    let redraw = |ui: &Ui, w: u16, h: u16| match mode {
        XMode::Tray => draw_tray(&c, &painter, draw_win, ui, w, h),
        XMode::Dockapp => draw_dock(&c, &painter, draw_win, ui),
        XMode::Window => draw_panel(&c, &painter, draw_win, ui, net_wm_name, utf8),
    };
    loop {
        while let Some(ev) = c.poll_for_event()? {
            if std::env::var_os("INSPECTAN_DEBUG").is_some() {
                eprintln!("x11 event: {:?}", ev);
            }
            match ev {
                Event::Expose(e) if e.count == 0 => redraw(&ui, w, h),
                Event::ConfigureNotify(e) if e.window == draw_win && mode == XMode::Tray => {
                    if e.width != w || e.height != h {
                        w = e.width;
                        h = e.height;
                        redraw(&ui, w, h);
                    }
                }
                Event::ButtonPress(_) => {
                    let _ = tx.send(Cmd::OpenGui);
                }
                _ => {}
            }
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(u) => {
                ui = u;
                redraw(&ui, w, h);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let _ = c.destroy_window(main);
    if draw_win != main {
        let _ = c.destroy_window(draw_win);
    }
    let _ = c.flush();
    Ok(())
}
