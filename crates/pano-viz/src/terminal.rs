//! Pure-Rust inline terminal preview renderer (`pano-viz::terminal`).
//!
//! Zero external image or font crates:
//! - Software RGBA8 rasterizer with built-in 5x7 ASCII bitmap font.
//! - Valid RFC 2083 PNG encoder (stored DEFLATE zlib + CRC-32 + Adler-32).
//! - Auto-detects Kitty (`KITTY_WINDOW_ID`), iTerm2 (`ITERM_SESSION_ID`), Sixel, or SSH/tmux
//!   ANSI 24-bit Unicode half-block (`▀`) + box-drawing fallback so `v` / `pano viz --inline`
//!   never fails in any terminal.

use std::fmt::Write as _;

use crate::ir::{
    DiffStatus, LayoutRect, Palette, ThemeMode, VizGraph, parse_hex_rgb,
};
use crate::layout::layout_graph;

/// Terminal graphics output protocol supported by [`render_terminal_preview`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalProtocol {
    Kitty,
    ITerm2,
    Sixel,
    UnicodeHalfBlock,
}

/// Configuration for inline terminal rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalRenderOptions {
    pub protocol: TerminalProtocol,
    pub theme: ThemeMode,
    /// Target pixel width for Kitty/iTerm2/Sixel (clamped to `160..=1200`).
    pub pixel_width: u32,
    /// Target pixel height for Kitty/iTerm2/Sixel (clamped to `100..=800`).
    pub pixel_height: u32,
    /// Target terminal columns for Unicode half-block fallback (`40..=160`).
    pub cols: u32,
    /// Target terminal rows for Unicode half-block fallback (`12..=56`).
    pub rows: u32,
    /// Strip ANSI RGB escape codes when `NO_COLOR=1`.
    pub no_color: bool,
}

impl Default for TerminalRenderOptions {
    fn default() -> Self {
        Self {
            protocol: detect_terminal_protocol(),
            theme: ThemeMode::Dark,
            pixel_width: 640,
            pixel_height: 360,
            cols: 80,
            rows: 24,
            no_color: std::env::var_os("NO_COLOR").is_some(),
        }
    }
}

/// Auto-detect the best inline graphics protocol from the current process environment.
#[must_use]
pub fn detect_terminal_protocol() -> TerminalProtocol {
    detect_terminal_protocol_with(|k| std::env::var(k).ok())
}

/// Deterministic protocol detector taking an environment lookup closure (for unit testing).
#[must_use]
pub fn detect_terminal_protocol_with<F>(get_env: F) -> TerminalProtocol
where
    F: Fn(&str) -> Option<String>,
{
    let in_tmux = get_env("TMUX").is_some();
    let in_ssh = get_env("SSH_CONNECTION").is_some() || get_env("SSH_TTY").is_some();
    if in_tmux || in_ssh {
        return TerminalProtocol::UnicodeHalfBlock;
    }

    if get_env("KITTY_WINDOW_ID").is_some() {
        return TerminalProtocol::Kitty;
    }
    if let Some(tp) = get_env("TERM_PROGRAM") {
        let low = tp.to_ascii_lowercase();
        if low.contains("wezterm") || low.contains("ghostty") || low.contains("kitty") {
            return TerminalProtocol::Kitty;
        }
        if low.contains("iterm") {
            return TerminalProtocol::ITerm2;
        }
    }
    if get_env("ITERM_SESSION_ID").is_some() {
        return TerminalProtocol::ITerm2;
    }
    if let Some(term) = get_env("TERM") {
        let low = term.to_ascii_lowercase();
        if low.contains("kitty") {
            return TerminalProtocol::Kitty;
        }
        if low.contains("sixel") || low.contains("foot") || low.contains("mlterm") || low.contains("mintty") {
            return TerminalProtocol::Sixel;
        }
    }

    TerminalProtocol::UnicodeHalfBlock
}

/// Render an inline terminal preview string ready to write directly to stdout.
#[must_use]
pub fn render_terminal_preview(graph: &VizGraph, options: TerminalRenderOptions) -> String {
    let mut laid_out = graph.clone();
    if laid_out.stats.canvas_width <= 0.0 || laid_out.packages.iter().any(|p| p.rect.is_none()) {
        layout_graph(&mut laid_out);
    }

    match options.protocol {
        TerminalProtocol::Kitty => {
            let png = render_graph_png(
                &laid_out,
                options.theme,
                options.pixel_width.clamp(160, 1200),
                options.pixel_height.clamp(100, 800),
            );
            encode_kitty_png(&png)
        }
        TerminalProtocol::ITerm2 => {
            let png = render_graph_png(
                &laid_out,
                options.theme,
                options.pixel_width.clamp(160, 1200),
                options.pixel_height.clamp(100, 800),
            );
            encode_iterm2_png(&png)
        }
        TerminalProtocol::Sixel => {
            let buf = rasterize_graph(
                &laid_out,
                options.theme,
                options.pixel_width.clamp(160, 960),
                options.pixel_height.clamp(100, 600),
            );
            encode_sixel(&buf, options.theme)
        }
        TerminalProtocol::UnicodeHalfBlock => render_unicode_half_block(&laid_out, options),
    }
}

/// Rasterize `graph` into a valid RFC 2083 PNG byte buffer (pure Rust, zero external crates).
#[must_use]
pub fn render_graph_png(graph: &VizGraph, theme: ThemeMode, width: u32, height: u32) -> Vec<u8> {
    let buf = rasterize_graph(graph, theme, width, height);
    encode_png_rgba(buf.width, buf.height, &buf.pixels)
}

/// Software RGBA8 framebuffer.
#[derive(Debug, Clone)]
pub struct RasterBuffer {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

impl RasterBuffer {
    #[must_use]
    pub fn new(width: u32, height: u32, bg: [u8; 3]) -> Self {
        let mut pixels = vec![0u8; (width as usize) * (height as usize) * 4];
        for px in pixels.chunks_exact_mut(4) {
            px[0] = bg[0];
            px[1] = bg[1];
            px[2] = bg[2];
            px[3] = 255;
        }
        Self {
            width,
            height,
            pixels,
        }
    }

    pub fn set_pixel(&mut self, x: i32, y: i32, rgb: [u8; 3]) {
        if x < 0 || y < 0 || x >= self.width as i32 || y >= self.height as i32 {
            return;
        }
        let idx = ((y as u32) * self.width + (x as u32)) as usize * 4;
        self.pixels[idx] = rgb[0];
        self.pixels[idx + 1] = rgb[1];
        self.pixels[idx + 2] = rgb[2];
        self.pixels[idx + 3] = 255;
    }

    #[must_use]
    pub fn get_pixel(&self, x: u32, y: u32) -> [u8; 3] {
        let idx = (y * self.width + x) as usize * 4;
        [self.pixels[idx], self.pixels[idx + 1], self.pixels[idx + 2]]
    }

    pub fn fill_rect(&mut self, x0: i32, y0: i32, w: i32, h: i32, rgb: [u8; 3]) {
        let x1 = (x0 + w).min(self.width as i32);
        let y1 = (y0 + h).min(self.height as i32);
        let sx = x0.max(0);
        let sy = y0.max(0);
        for y in sy..y1 {
            for x in sx..x1 {
                self.set_pixel(x, y, rgb);
            }
        }
    }

    pub fn stroke_rect(&mut self, x0: i32, y0: i32, w: i32, h: i32, rgb: [u8; 3], dashed: bool) {
        if w <= 1 || h <= 1 {
            return;
        }
        let x1 = x0 + w - 1;
        let y1 = y0 + h - 1;
        self.draw_line(x0, y0, x1, y0, rgb, dashed);
        self.draw_line(x0, y1, x1, y1, rgb, dashed);
        self.draw_line(x0, y0, x0, y1, rgb, dashed);
        self.draw_line(x1, y0, x1, y1, rgb, dashed);
    }

    pub fn fill_circle(&mut self, cx: i32, cy: i32, r: i32, rgb: [u8; 3]) {
        let r2 = r * r;
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r2 {
                    self.set_pixel(cx + dx, cy + dy, rgb);
                }
            }
        }
    }

    pub fn draw_line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, rgb: [u8; 3], dashed: bool) {
        let dx = (x1 - x0).abs();
        let dy = -(y1 - y0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let mut x = x0;
        let mut y = y0;
        let mut step = 0i32;

        loop {
            if !dashed || (step / 4) % 2 == 0 {
                self.set_pixel(x, y, rgb);
            }
            if x == x1 && y == y1 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
            step += 1;
        }
    }

    pub fn draw_text(&mut self, x: i32, y: i32, text: &str, rgb: [u8; 3]) {
        let mut cx = x;
        for ch in text.chars() {
            let glyph = bitmap_5x7(ch);
            for (row, bits) in glyph.iter().enumerate() {
                for col in 0..5i32 {
                    if (bits >> (4 - col)) & 1 != 0 {
                        self.set_pixel(cx + col, y + row as i32, rgb);
                    }
                }
            }
            cx += 6;
        }
    }
}

/// Rasterize a laid-out [`VizGraph`] into an RGBA8 [`RasterBuffer`].
#[must_use]
pub fn rasterize_graph(graph: &VizGraph, theme: ThemeMode, width: u32, height: u32) -> RasterBuffer {
    let pal = Palette::for_theme(theme);
    let bg = parse_hex_rgb(pal.bg_base);
    let elev = parse_hex_rgb(pal.bg_elev);
    let sel = parse_hex_rgb(pal.bg_sel);
    let hot = parse_hex_rgb(pal.bg_hot);
    let fg = parse_hex_rgb(pal.fg_primary);
    let rule = parse_hex_rgb(pal.ui_rule);
    let card_fill = parse_hex_rgb(pal.card_fill);
    let card_stroke = parse_hex_rgb(pal.card_stroke);
    let acc = parse_hex_rgb(pal.accent_primary);

    let mut buf = RasterBuffer::new(width, height, bg);
    let cw = graph.stats.canvas_width.max(480.0);
    let ch = graph.stats.canvas_height.max(260.0);
    let sx = (width as f32 - 8.0) / cw;
    let sy = (height as f32 - 8.0) / ch;
    let scale = sx.min(sy).max(0.05);
    let ox = ((width as f32) - cw * scale) * 0.5;
    let oy = ((height as f32) - ch * scale) * 0.5;

    let map_x = |x: f32| -> i32 { (ox + x * scale).round() as i32 };
    let map_y = |y: f32| -> i32 { (oy + y * scale).round() as i32 };
    let map_rect = |r: LayoutRect| -> (i32, i32, i32, i32) {
        let x0 = map_x(r.x);
        let y0 = map_y(r.y);
        let x1 = map_x(r.right());
        let y1 = map_y(r.bottom());
        (x0, y0, (x1 - x0).max(2), (y1 - y0).max(2))
    };

    // 1. Packages.
    for pkg in &graph.packages {
        if let Some(r) = pkg.rect {
            let (x, y, w, h) = map_rect(r);
            let border = if pkg.diff_status.is_changed() {
                parse_hex_rgb(pal.diff_color(pkg.diff_status))
            } else {
                rule
            };
            buf.fill_rect(x, y, w, h, if pkg.collapsed { sel } else { elev });
            buf.stroke_rect(x, y, w, h, border, pkg.is_generated);
            if width >= 300 && w > 36 {
                let max_ch = ((w - 8) / 6).max(1) as usize;
                let lbl: String = pkg.name.chars().take(max_ch).collect();
                buf.draw_text(x + 4, y + 4, &lbl, fg);
            }
        }
    }

    // 2. Edges.
    for pill in &graph.pills {
        if pill.hidden_transitive {
            continue;
        }
        if let Some(route) = &pill.route {
            let col = if pill.diff_status.is_changed() {
                parse_hex_rgb(pal.diff_color(pill.diff_status))
            } else {
                parse_hex_rgb(pal.port_color(pill.port_kind))
            };
            let dashed = pill.is_back_edge || pill.synthesized_by.is_some() || pill.confidence_min < 0.6;
            for pair in route.waypoints.windows(2) {
                buf.draw_line(
                    map_x(pair[0].x),
                    map_y(pair[0].y),
                    map_x(pair[1].x),
                    map_y(pair[1].y),
                    col,
                    dashed,
                );
            }
        }
    }

    // 3. Cards + ports.
    for card in &graph.cards {
        if !card.is_active() {
            continue;
        }
        if let Some(r) = card.rect {
            let (x, y, w, h) = map_rect(r);
            let border = if card.diff_status.is_changed() {
                parse_hex_rgb(pal.diff_color(card.diff_status))
            } else {
                card_stroke
            };
            buf.fill_rect(
                x,
                y,
                w,
                h,
                if card.diff_status == DiffStatus::Broken {
                    hot
                } else {
                    card_fill
                },
            );
            buf.stroke_rect(x, y, w, h, border, false);
            if width >= 300 && w > 30 && h > 12 {
                let max_ch = ((w - 8) / 6).max(1) as usize;
                let lbl: String = card.title.chars().take(max_ch).collect();
                buf.draw_text(x + 4, y + 4, &lbl, fg);
            }
            for port in &card.ports {
                if let Some(a) = port.anchor {
                    let pcol = parse_hex_rgb(pal.port_color(port.kind));
                    buf.fill_circle(map_x(a.x), map_y(a.y), if width >= 320 { 2 } else { 1 }, pcol);
                }
            }
        }
    }

    // 4. Dynamic boundary caps.
    for b in &graph.boundaries {
        if let Some(r) = b.rect {
            let (x, y, w, h) = map_rect(r);
            buf.fill_rect(x, y, w, h, hot);
            buf.stroke_rect(x, y, w, h, acc, true);
        }
    }

    // 5. Pills.
    for pill in &graph.pills {
        if pill.hidden_transitive {
            continue;
        }
        if let Some(route) = &pill.route {
            let (x, y, w, h) = map_rect(route.pill_rect);
            let col = if pill.diff_status.is_changed() {
                parse_hex_rgb(pal.diff_color(pill.diff_status))
            } else {
                parse_hex_rgb(pal.port_color(pill.port_kind))
            };
            buf.fill_rect(x, y, w, h, bg);
            buf.stroke_rect(x, y, w, h, col, false);
            if width >= 400 && w >= 28 && h >= 9 {
                let lbl = pill.ascii_label();
                let max_ch = ((w - 4) / 6).max(1) as usize;
                let cut: String = lbl.chars().take(max_ch).collect();
                buf.draw_text(x + 2, y + ((h - 7).max(0) / 2), &cut, col);
            }
        }
    }

    buf
}

fn render_unicode_half_block(graph: &VizGraph, options: TerminalRenderOptions) -> String {
    let cols = options.cols.clamp(40, 160);
    let rows = options.rows.clamp(12, 56);
    let pix_h = rows * 2;
    let buf = rasterize_graph(graph, options.theme, cols, pix_h);

    let mut out = String::with_capacity((cols as usize) * (rows as usize) * 24);
    let _ = writeln!(
        &mut out,
        "┌─ PANO VIZ · {} ({}) · {}/{} cards · {} pills ─┐",
        graph.repo_name,
        graph.mode.label(),
        graph.stats.visible_cards,
        graph.stats.total_cards_raw,
        graph.stats.bundled_pills
    );

    if options.no_color {
        let pal = Palette::for_theme(options.theme);
        let bg = parse_hex_rgb(pal.bg_base);
        for row in 0..rows {
            out.push('│');
            for col in 0..cols {
                let top = buf.get_pixel(col, row * 2);
                let bot = buf.get_pixel(col, row * 2 + 1);
                let t_on = top != bg;
                let b_on = bot != bg;
                out.push(match (t_on, b_on) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                });
            }
            out.push_str("│\n");
        }
    } else {
        for row in 0..rows {
            for col in 0..cols {
                let [tr, tg, tb] = buf.get_pixel(col, row * 2);
                let [br, bg_c, bb] = buf.get_pixel(col, row * 2 + 1);
                let _ = write!(
                    &mut out,
                    "\x1b[38;2;{tr};{tg};{tb}m\x1b[48;2;{br};{bg_c};{bb}m▀"
                );
            }
            out.push_str("\x1b[0m\n");
        }
    }

    // Compact readable legend underneath the half-block canvas.
    let _ = writeln!(
        &mut out,
        "└─ {} packages · {} folded · {} shortcuts hidden ─┘",
        graph.packages.len(),
        graph.stats.folded_packages,
        graph.stats.hidden_shortcuts_count
    );
    out
}

/// Encode PNG bytes into Kitty Graphics Protocol escape chunks (`4096`-byte base64 slices).
#[must_use]
pub fn encode_kitty_png(png: &[u8]) -> String {
    let b64 = encode_base64(png);
    let bytes = b64.as_bytes();
    let mut out = String::with_capacity(b64.len() + 256);
    let chunk_size = 4096;
    let total_chunks = bytes.len().div_ceil(chunk_size).max(1);
    for (idx, chunk) in bytes.chunks(chunk_size).enumerate() {
        let more = usize::from(idx + 1 < total_chunks);
        let chunk_str = std::str::from_utf8(chunk).unwrap_or("");
        if idx == 0 {
            let _ = write!(&mut out, "\x1b_Gf=100,a=T,m={more};{chunk_str}\x1b\\");
        } else {
            let _ = write!(&mut out, "\x1b_Gm={more};{chunk_str}\x1b\\");
        }
    }
    out
}

/// Encode PNG bytes into iTerm2 `OSC 1337` inline image escape sequence.
#[must_use]
pub fn encode_iterm2_png(png: &[u8]) -> String {
    let b64 = encode_base64(png);
    format!("\x1b]1337;File=inline=1;width=auto;preserveAspectRatio=1:{b64}\x07")
}

/// Encode a [`RasterBuffer`] into a compact Sixel image using the WCAG AA palette registers.
#[must_use]
pub fn encode_sixel(buf: &RasterBuffer, theme: ThemeMode) -> String {
    let pal = Palette::for_theme(theme);
    let regs: [[u8; 3]; 12] = [
        parse_hex_rgb(pal.bg_base),
        parse_hex_rgb(pal.bg_elev),
        parse_hex_rgb(pal.fg_primary),
        parse_hex_rgb(pal.ui_rule),
        parse_hex_rgb(pal.accent_primary),
        parse_hex_rgb(pal.port_http),
        parse_hex_rgb(pal.port_rpc),
        parse_hex_rgb(pal.port_sql),
        parse_hex_rgb(pal.port_event),
        parse_hex_rgb(pal.diff_broken),
        parse_hex_rgb(pal.card_fill),
        parse_hex_rgb(pal.card_stroke),
    ];

    let mut out = String::with_capacity((buf.width as usize) * (buf.height as usize) / 2);
    out.push_str("\x1bPq");
    for (idx, [r, g, b]) in regs.iter().enumerate() {
        let _ = write!(
            &mut out,
            "#{idx};2;{};{};{}",
            (u32::from(*r) * 100) / 255,
            (u32::from(*g) * 100) / 255,
            (u32::from(*b) * 100) / 255
        );
    }

    let nearest = |rgb: [u8; 3]| -> usize {
        let mut best_i = 0usize;
        let mut best_d = u32::MAX;
        for (i, reg) in regs.iter().enumerate() {
            let dr = i32::from(rgb[0]) - i32::from(reg[0]);
            let dg = i32::from(rgb[1]) - i32::from(reg[1]);
            let db = i32::from(rgb[2]) - i32::from(reg[2]);
            let d = (dr * dr + dg * dg + db * db) as u32;
            if d < best_d {
                best_d = d;
                best_i = i;
            }
        }
        best_i
    };

    let mut band_y = 0u32;
    while band_y < buf.height {
        for color_idx in 0..regs.len() {
            let mut any_set = false;
            let mut row_chars = Vec::with_capacity(buf.width as usize);
            for x in 0..buf.width {
                let mut mask = 0u8;
                for bit in 0..6u32 {
                    let y = band_y + bit;
                    if y < buf.height && nearest(buf.get_pixel(x, y)) == color_idx {
                        mask |= 1 << bit;
                    }
                }
                if mask != 0 {
                    any_set = true;
                }
                row_chars.push((mask + 63) as char);
            }
            if any_set {
                let _ = write!(&mut out, "#{color_idx}");
                for ch in row_chars {
                    out.push(ch);
                }
                out.push('$');
            }
        }
        out.push('-');
        band_y += 6;
    }
    out.push_str("\x1b\\");
    out
}

/// Pure-Rust valid RFC 2083 PNG encoder (RGBA8 color type 6, stored DEFLATE zlib blocks).
#[must_use]
pub fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let row_bytes = (width as usize) * 4;
    let mut raw = Vec::with_capacity((height as usize) * (row_bytes + 1));
    for y in 0..height as usize {
        raw.push(0u8); // Filter type 0 (None)
        let start = y * row_bytes;
        let end = (start + row_bytes).min(rgba.len());
        raw.extend_from_slice(&rgba[start..end]);
    }

    // Wrap raw scanlines in RFC 1950 zlib stream with uncompressed stored DEFLATE blocks.
    let mut zlib = Vec::with_capacity(raw.len() + 64);
    zlib.push(0x78); // CMF: deflate, 32K window
    zlib.push(0x01); // FLG: no dict, check bits valid (0x7801 % 31 == 0)
    let max_block = 65_535usize;
    let mut offset = 0usize;
    while offset < raw.len() {
        let len = (raw.len() - offset).min(max_block);
        let is_final = u8::from(offset + len >= raw.len());
        zlib.push(is_final); // BFINAL | BTYPE=00 (stored)
        let len_u16 = len as u16;
        let nlen_u16 = !len_u16;
        zlib.extend_from_slice(&len_u16.to_le_bytes());
        zlib.extend_from_slice(&nlen_u16.to_le_bytes());
        zlib.extend_from_slice(&raw[offset..offset + len]);
        offset += len;
    }
    if raw.is_empty() {
        zlib.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    }
    zlib.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut png = Vec::with_capacity(zlib.len() + 64);
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]); // PNG signature

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = 8; // bit depth
    ihdr[9] = 6; // RGBA
    ihdr[10] = 0; // compression
    ihdr[11] = 0; // filter
    ihdr[12] = 0; // interlace
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &zlib);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    crc = crc32_update(crc, chunk_type);
    crc = crc32_update(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

fn adler32(bytes: &[u8]) -> u32 {
    let mut s1 = 1u32;
    let mut s2 = 0u32;
    for &b in bytes {
        s1 = (s1 + u32::from(b)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    (s2 << 16) | s1
}

/// Pure-Rust RFC 4648 Base64 encoder.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Minimal 5x7 ASCII bitmap font (uppercase + digits + common punctuation) for crisp raster text.
fn bitmap_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04],
        '+' => [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00],
        _ => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    }
}
