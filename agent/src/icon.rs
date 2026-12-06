//! Self-drawn status icon: a shield that fills up with progress; green check = OK, red "!" = problems.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Running,
    Ok,
    Problems,
    Error,
}

#[derive(Clone, Debug)]
pub struct Ui {
    pub phase: Phase,
    pub percent: f32,
    pub label: String,
    pub detail: String,
    pub elapsed_ms: i64,
    pub tick: u32,
    pub problems: usize,
    pub init: bool,
}

impl Ui {
    pub fn new(init: bool) -> Ui {
        Ui {
            phase: Phase::Running,
            percent: 0.0,
            label: "開始しています".into(),
            detail: String::new(),
            elapsed_ms: 0,
            tick: 0,
            problems: 0,
            init,
        }
    }

    pub fn elapsed_text(&self) -> String {
        fmt_elapsed(self.elapsed_ms)
    }

    pub fn headline(&self) -> String {
        let what = if self.init { "初回検査" } else { "検査" };
        match self.phase {
            Phase::Running => format!("{}中 {:.1}%  経過 {}", what, self.percent, self.elapsed_text()),
            Phase::Ok => format!("{}完了: OK  所要時間 {}", what, self.elapsed_text()),
            Phase::Problems => format!("問題が見つかりました ({} 件)  所要時間 {}", self.problems, self.elapsed_text()),
            Phase::Error => format!("{}できませんでした  経過 {}", what, self.elapsed_text()),
        }
    }
}

pub fn fmt_elapsed(ms: i64) -> String {
    let ms = ms.max(0);
    let m = ms / 60_000;
    let s = (ms % 60_000) as f64 / 1000.0;
    if m > 0 {
        format!("{}分{:.1}秒", m, s)
    } else {
        format!("{:.1}秒", s)
    }
}

#[derive(Clone, Copy)]
struct Rgba(f32, f32, f32, f32);

fn hexc(c: u32) -> Rgba {
    Rgba(((c >> 16) & 255) as f32 / 255.0, ((c >> 8) & 255) as f32 / 255.0, (c & 255) as f32 / 255.0, 1.0)
}

fn over(dst: Rgba, src: Rgba) -> Rgba {
    let a = src.3 + dst.3 * (1.0 - src.3);
    if a <= 0.0 {
        return Rgba(0.0, 0.0, 0.0, 0.0);
    }
    let mix = |s: f32, d: f32| (s * src.3 + d * dst.3 * (1.0 - src.3)) / a;
    Rgba(mix(src.0, dst.0), mix(src.1, dst.1), mix(src.2, dst.2), a)
}

fn shield(x: f32, y: f32) -> bool {
    let (y0, y1, y2, w) = (0.05, 0.50, 0.96, 0.40);
    if !(y0..=y2).contains(&y) {
        return false;
    }
    let dx = (x - 0.5).abs();
    if y <= y1 {
        // softly rounded top corners
        let r = 0.08;
        if y < y0 + r && dx > w - r {
            let cx = w - r;
            let cy = y0 + r;
            return (dx - cx).powi(2) + (y - cy).powi(2) <= r * r;
        }
        return dx <= w;
    }
    let t = (y - y1) / (y2 - y1);
    dx <= w * (1.0 - t.powf(1.7)).max(0.0).sqrt()
}

fn seg_dist(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let (vx, vy) = (b.0 - a.0, b.1 - a.1);
    let (wx, wy) = (px - a.0, py - a.1);
    let t = ((wx * vx + wy * vy) / (vx * vx + vy * vy)).clamp(0.0, 1.0);
    ((wx - t * vx).powi(2) + (wy - t * vy).powi(2)).sqrt()
}

fn sample(ui: &Ui, x: f32, y: f32) -> Rgba {
    let mut c = Rgba(0.0, 0.0, 0.0, 0.0);
    if !shield(x, y) {
        return c;
    }
    let inner = shield((x - 0.5) / 0.84 + 0.5, (y - 0.5) / 0.86 + 0.5);
    let (base, fill) = match ui.phase {
        Phase::Running => (hexc(0x1e3a5f), hexc(0x3b82f6)),
        Phase::Ok => (hexc(0x15803d), hexc(0x22c55e)),
        Phase::Problems => (hexc(0xb91c1c), hexc(0xef4444)),
        Phase::Error => (hexc(0x4b5563), hexc(0x6b7280)),
    };
    let level = match ui.phase {
        Phase::Running => 0.96 - 0.91 * (ui.percent / 100.0).clamp(0.0, 1.0),
        _ => 0.0,
    };
    let body = if y >= level { fill } else { base };
    c = if inner { body } else { Rgba(base.0 * 0.6, base.1 * 0.6, base.2 * 0.6, 1.0) };
    let white = Rgba(1.0, 1.0, 1.0, 1.0);
    let on = match ui.phase {
        Phase::Running => {
            // 8-dot spinner
            let (cx, cy, r) = (0.5, 0.45, 0.17);
            let mut hit = None;
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::PI / 4.0;
                let (dx, dy) = (cx + r * a.cos(), cy + r * a.sin());
                if (x - dx).powi(2) + (y - dy).powi(2) <= 0.05f32.powi(2) {
                    let age = (i + 8 - (ui.tick % 8)) % 8;
                    hit = Some(1.0 - age as f32 / 9.0);
                }
            }
            hit
        }
        Phase::Ok => {
            let d = seg_dist(x, y, (0.31, 0.47), (0.45, 0.62)).min(seg_dist(x, y, (0.45, 0.62), (0.70, 0.32)));
            (d <= 0.07).then_some(1.0)
        }
        Phase::Problems => {
            let d = seg_dist(x, y, (0.5, 0.22), (0.5, 0.50));
            let dot = ((x - 0.5).powi(2) + (y - 0.66).powi(2)).sqrt();
            (d <= 0.075 || dot <= 0.065).then_some(1.0)
        }
        Phase::Error => (seg_dist(x, y, (0.34, 0.46), (0.66, 0.46)) <= 0.07).then_some(1.0),
    };
    if let Some(a) = on {
        c = over(c, Rgba(white.0, white.1, white.2, a));
    }
    c
}

/// Render the shield at `size`×`size`; returns non-premultiplied ARGB pixels (0xAARRGGBB).
pub fn render(ui: &Ui, size: u32) -> Vec<u32> {
    const SS: u32 = 3;
    let mut out = vec![0u32; (size * size) as usize];
    for py in 0..size {
        for px in 0..size {
            let (mut r, mut g, mut b, mut a) = (0.0f32, 0.0f32, 0.0f32, 0.0f32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = (px as f32 + (sx as f32 + 0.5) / SS as f32) / size as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / SS as f32) / size as f32;
                    let c = sample(ui, x, y);
                    r += c.0 * c.3;
                    g += c.1 * c.3;
                    b += c.2 * c.3;
                    a += c.3;
                }
            }
            let n = (SS * SS) as f32;
            let pix = if a > 0.0 {
                let to = |v: f32| ((v / a) * 255.0).round().clamp(0.0, 255.0) as u32;
                (((a / n) * 255.0).round() as u32) << 24 | to(r) << 16 | to(g) << 8 | to(b)
            } else {
                0
            };
            out[(py * size + px) as usize] = pix;
        }
    }
    out
}

/// ARGB32 in network byte order, as StatusNotifierItem wants.
pub fn to_sni_bytes(px: &[u32]) -> Vec<u8> {
    px.iter().flat_map(|p| p.to_be_bytes()).collect()
}

/// Composite onto an opaque background colour (0xRRGGBB).
pub fn flatten(px: &[u32], bg: u32) -> Vec<u32> {
    px.iter()
        .map(|&p| {
            let a = (p >> 24) as f32 / 255.0;
            let ch = |s: u32| -> u32 {
                let fg = ((p >> s) & 255) as f32;
                let bk = ((bg >> s) & 255) as f32;
                (fg * a + bk * (1.0 - a)).round() as u32
            };
            0xff00_0000 | ch(16) << 16 | ch(8) << 8 | ch(0)
        })
        .collect()
}

// ---- 5x7 bitmap font for the dockapp
fn glyph(c: char) -> [u8; 7] {
    match c {
        '0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        '1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        '2' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
        '3' => [0x1f, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0e],
        '4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        '5' => [0x1f, 0x10, 0x1e, 0x01, 0x01, 0x11, 0x0e],
        '6' => [0x06, 0x08, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        '7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        '9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x02, 0x0c],
        '%' => [0x18, 0x19, 0x02, 0x04, 0x08, 0x13, 0x03],
        ':' => [0x00, 0x0c, 0x0c, 0x00, 0x0c, 0x0c, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '-' => [0x00, 0x00, 0x00, 0x1f, 0x00, 0x00, 0x00],
        'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        _ => [0; 7],
    }
}

fn text_width(s: &str, scale: u32) -> u32 {
    let n = s.chars().count() as u32;
    if n == 0 {
        0
    } else {
        n * 6 * scale - scale
    }
}

fn draw_text(buf: &mut [u32], w: u32, x0: u32, y0: u32, s: &str, scale: u32, color: u32) {
    let mut x = x0;
    for c in s.chars() {
        let g = glyph(c);
        for (row, bits) in g.iter().enumerate() {
            for col in 0..5u32 {
                if bits & (0x10 >> col) != 0 {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = x + col * scale + dx;
                            let py = y0 + row as u32 * scale + dy;
                            if px < w && (py * w + px) < buf.len() as u32 {
                                buf[(py * w + px) as usize] = color;
                            }
                        }
                    }
                }
            }
        }
        x += 6 * scale;
    }
}

/// WindowMaker / NeXTSPACE dockapp face (64×64, opaque).
pub fn render_dockapp(ui: &Ui) -> Vec<u32> {
    const W: u32 = 64;
    let bg = 0x202020;
    let mut buf = vec![0xff00_0000 | bg; (W * W) as usize];
    // bevel
    for i in 0..W {
        buf[i as usize] = 0xff505050;
        buf[(i * W) as usize] = 0xff505050;
        buf[((W - 1) * W + i) as usize] = 0xff000000;
        buf[(i * W + W - 1) as usize] = 0xff000000;
    }
    let icon = flatten(&render(ui, 32), bg);
    for y in 0..32u32 {
        for x in 0..32u32 {
            buf[((y + 3) * W + x + 16) as usize] = icon[(y * 32 + x) as usize];
        }
    }
    let (big, color) = match ui.phase {
        Phase::Running => (format!("{}%", ui.percent.floor() as u32), 0xff9ecbff),
        Phase::Ok => ("OK".to_string(), 0xff7ee787),
        Phase::Problems => (format!("!{}", ui.problems.min(99)), 0xffff7b72),
        Phase::Error => ("NG".to_string(), 0xffc0c0c0),
    };
    let bw = text_width(&big, 2);
    draw_text(&mut buf, W, (W - bw) / 2, 37, &big, 2, color);
    let secs = ui.elapsed_ms / 1000;
    let small = format!("{}:{:02}", secs / 60, secs % 60);
    let sw = text_width(&small, 1);
    draw_text(&mut buf, W, (W - sw) / 2, 54, &small, 1, 0xffb0b0b0);
    buf
}

/// Small floating progress window face (240×64): shield, big percent, bar, elapsed time.
pub fn render_panel(ui: &Ui) -> Vec<u32> {
    const W: u32 = 240;
    const H: u32 = 64;
    let bg = 0xeeeeee;
    let mut buf = vec![0xff00_0000 | bg; (W * H) as usize];
    let icon = flatten(&render(ui, 52), bg);
    for y in 0..52u32 {
        for x in 0..52u32 {
            buf[((y + 6) * W + x + 6) as usize] = icon[(y * 52 + x) as usize];
        }
    }
    let (big, color) = match ui.phase {
        Phase::Running => (format!("{}%", ui.percent.floor() as u32), 0xff1e3a5f),
        Phase::Ok => ("OK".to_string(), 0xff15803d),
        Phase::Problems => (format!("!{}", ui.problems.min(99)), 0xffb91c1c),
        Phase::Error => ("NG".to_string(), 0xff4b5563),
    };
    draw_text(&mut buf, W, 70, 8, &big, 3, color);
    // progress bar
    let (bx, by, bw, bh) = (70u32, 36u32, 160u32, 8u32);
    let frac = match ui.phase {
        Phase::Running => (ui.percent / 100.0).clamp(0.0, 1.0),
        _ => 1.0,
    };
    let fill = match ui.phase {
        Phase::Running => 0xff3b82f6,
        Phase::Ok => 0xff22c55e,
        Phase::Problems => 0xffef4444,
        Phase::Error => 0xff9ca3af,
    };
    for y in by..by + bh {
        for x in bx..bx + bw {
            let inside = (x - bx) as f32 <= frac * bw as f32;
            let border = y == by || y == by + bh - 1 || x == bx || x == bx + bw - 1;
            buf[(y * W + x) as usize] = if border { 0xff9a9a9a } else if inside { fill } else { 0xffffffff };
        }
    }
    let secs = ui.elapsed_ms / 1000;
    let t = format!("{}:{:02}", secs / 60, secs % 60);
    draw_text(&mut buf, W, 70, 48, &t, 2, 0xff555555);
    buf
}
