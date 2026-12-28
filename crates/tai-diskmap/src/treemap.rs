//! Renderizador Treemap **SpaceMonger Pro 100% PLANO** (CERO degradados de cojín tipo WinDirStat).
//!
//! - Renderizado 1:1 a la resolución física HiDPI real (`width * scale`, `height * scale`) sin reescalado.
//! - Doble fuente nativa Windows (`Segoe UI Semibold` + `Segoe UI Regular`) con `baseline_y.round()`,
//!   `pen_x.round()`, micro-sombra plana `1px` y compensación gamma perceptual (`cov^0.74`) para nitidez cristalina.
//! - Iconos planos de carpeta dibujados en CPU, borde interior `1px` plano de alta separación,
//!   bloque sintético `ESPACIO LIBRE` (estilo SpaceMonger) y atenuación interactiva al filtrar por categoría.

use std::sync::OnceLock;

use ab_glyph::{Font, FontArc, PxScale, ScaleFont};

use crate::scanner::{format_bytes, DiskTree, ExtCategory};

pub const NODE_IDX_FREE_SPACE: u32 = u32::MAX - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreemapPalette {
    /// Clásico SpaceMonger modernizado por profundidad de carpeta (oscuro, plano, alta legibilidad).
    ByDepth,
    /// Por tipo de archivo (destacando Modelos IA .gguf/.safetensors, Vídeo, Juegos, Comprimidos/ISO).
    ByFileType,
}

#[derive(Debug, Clone, Copy)]
pub struct TreemapRenderOptions {
    pub width: u32,
    pub height: u32,
    pub scale: f32,
    pub palette: TreemapPalette,
    pub show_free_space: bool,
    pub filter_category: Option<ExtCategory>,
}

#[derive(Debug, Clone, Copy)]
pub struct TreemapHitRect {
    pub node_idx: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
    pub is_dir: bool,
}

#[derive(Debug, Clone)]
pub struct TreemapRenderResult {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    pub hit_rects: Vec<TreemapHitRect>,
}

static FONT_BOLD: OnceLock<Option<FontArc>> = OnceLock::new();
static FONT_REGULAR: OnceLock<Option<FontArc>> = OnceLock::new();

fn load_font_from_candidates(candidates: &[&str]) -> Option<FontArc> {
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            if let Ok(font) = FontArc::try_from_vec(bytes) {
                return Some(font);
            }
        }
    }
    None
}

fn font_bold() -> Option<&'static FontArc> {
    FONT_BOLD
        .get_or_init(|| {
            load_font_from_candidates(&[
                r"C:\Windows\Fonts\seguisb.ttf",
                r"C:\Windows\Fonts\segoeuib.ttf",
                r"C:\Windows\Fonts\segoeui.ttf",
                r"C:\Windows\Fonts\arialbd.ttf",
            ])
        })
        .as_ref()
}

fn font_regular() -> Option<&'static FontArc> {
    FONT_REGULAR
        .get_or_init(|| {
            load_font_from_candidates(&[
                r"C:\Windows\Fonts\segoeui.ttf",
                r"C:\Windows\Fonts\seguisb.ttf",
                r"C:\Windows\Fonts\arial.ttf",
            ])
        })
        .as_ref()
}

#[inline]
fn brighten(rgb: [u8; 3], delta: u8) -> [u8; 3] {
    [
        rgb[0].saturating_add(delta),
        rgb[1].saturating_add(delta),
        rgb[2].saturating_add(delta),
    ]
}

#[inline]
fn dim_color(rgb: [u8; 3]) -> [u8; 3] {
    [
        ((rgb[0] as u16 * 30) / 100) as u8,
        ((rgb[1] as u16 * 30) / 100) as u8,
        ((rgb[2] as u16 * 30) / 100) as u8,
    ]
}

struct Canvas<'a> {
    w: usize,
    h: usize,
    buf: &'a mut [u8],
}

impl<'a> Canvas<'a> {
    fn clear(&mut self, rgb: [u8; 3]) {
        for px in self.buf.chunks_exact_mut(4) {
            px[0] = rgb[0];
            px[1] = rgb[1];
            px[2] = rgb[2];
            px[3] = 255;
        }
    }

    #[inline]
    fn fill_rect(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: [u8; 3]) {
        if w == 0 || h == 0 {
            return;
        }
        let x0 = (x as usize).min(self.w);
        let y0 = (y as usize).min(self.h);
        let x1 = (x as usize + w as usize).min(self.w);
        let y1 = (y as usize + h as usize).min(self.h);
        for yy in y0..y1 {
            let row = yy * self.w * 4;
            for xx in x0..x1 {
                let i = row + xx * 4;
                self.buf[i] = rgb[0];
                self.buf[i + 1] = rgb[1];
                self.buf[i + 2] = rgb[2];
                self.buf[i + 3] = 255;
            }
        }
    }

    #[inline]
    fn stroke_rect(&mut self, x: u32, y: u32, w: u32, h: u32, thickness: u32, rgb: [u8; 3]) {
        let t = thickness.max(1);
        if w == 0 || h == 0 {
            return;
        }
        self.fill_rect(x, y, w, t.min(h), rgb);
        if h > t {
            self.fill_rect(x, y + h - t, w, t, rgb);
        }
        if h > t * 2 {
            self.fill_rect(x, y + t, t.min(w), h - t * 2, rgb);
            if w > t {
                self.fill_rect(x + w - t, y + t, t, h - t * 2, rgb);
            }
        }
    }

    /// Flat SpaceMonger-style 1px crisp top-left inner highlight (zero gradients!).
    #[inline]
    fn flat_inner_accent(&mut self, x: u32, y: u32, w: u32, h: u32, rgb: [u8; 3]) {
        if w <= 3 || h <= 3 {
            return;
        }
        self.fill_rect(x + 1, y + 1, w - 2, 1, rgb);
        self.fill_rect(x + 1, y + 1, 1, h - 2, rgb);
    }

    /// Draws a crisp flat geometric folder icon (10*s x 8*s) inside folder headers.
    fn draw_folder_icon(&mut self, x: u32, y: u32, scale: f32, rgb: [u8; 3]) {
        let w = (10.0 * scale).round().max(8.0) as u32;
        let h = (7.0 * scale).round().max(6.0) as u32;
        let tab_w = (4.5 * scale).round().max(3.0) as u32;
        let tab_h = (2.0 * scale).round().max(1.0) as u32;
        self.fill_rect(x, y, tab_w, tab_h, rgb);
        self.fill_rect(x, y + tab_h, w, h.saturating_sub(tab_h), rgb);
    }

    fn measure_text(font: &FontArc, text: &str, px_size: f32) -> f32 {
        let scaled = font.as_scaled(PxScale::from(px_size));
        let mut w = 0.0f32;
        let mut prev = None;
        for ch in text.chars() {
            let gid = font.glyph_id(ch);
            if let Some(p) = prev {
                w += scaled.kern(p, gid);
            }
            w += scaled.h_advance(gid);
            prev = Some(gid);
        }
        w
    }

    #[inline]
    fn blend_pixel(&mut self, px: i32, py: i32, rgb: [u8; 3], a: f32) {
        if px < 0 || py < 0 || px >= self.w as i32 || py >= self.h as i32 {
            return;
        }
        let i = (py as usize * self.w + px as usize) * 4;
        let inv = 1.0 - a;
        self.buf[i] = (self.buf[i] as f32 * inv + rgb[0] as f32 * a).round() as u8;
        self.buf[i + 1] = (self.buf[i + 1] as f32 * inv + rgb[1] as f32 * a).round() as u8;
        self.buf[i + 2] = (self.buf[i + 2] as f32 * inv + rgb[2] as f32 * a).round() as u8;
    }

    /// Ultra-crisp 1:1 HiDPI text rasterizer with integer baseline/glyph snapping,
    /// perceptual gamma boost (cov^0.74) for light-on-dark readability, and subtle 1px shadow.
    #[allow(clippy::too_many_arguments)]
    fn draw_text_crisp(
        &mut self,
        text: &str,
        x: u32,
        y: u32,
        max_w: u32,
        max_h: u32,
        px_size: f32,
        bold: bool,
        rgb: [u8; 3],
        shadow: bool,
    ) {
        let font = if bold { font_bold() } else { font_regular() };
        let Some(font) = font else {
            return;
        };
        if max_w < 24 || max_h < 10 || text.is_empty() {
            return;
        }

        let scale = PxScale::from(px_size);
        let scaled = font.as_scaled(scale);
        let baseline_y = (y as f32 + scaled.ascent()).round();
        let clip_x0 = x as i32;
        let clip_y0 = y as i32;
        let clip_x1 = (x + max_w).min(self.w as u32) as i32;
        let clip_y1 = (y + max_h).min(self.h as u32) as i32;

        let ellipsis_w = scaled.h_advance(font.glyph_id('…'));
        let mut pen_x = x as f32;
        let mut prev_gid = None;
        let limit_x = (x + max_w) as f32;

        let chars: Vec<char> = text.chars().collect();
        for (idx, &ch) in chars.iter().enumerate() {
            let gid = font.glyph_id(ch);
            let kern = prev_gid.map(|p| scaled.kern(p, gid)).unwrap_or(0.0);
            let adv = scaled.h_advance(gid);
            let has_more = idx + 1 < chars.len();
            let draw_char = if has_more && (pen_x + kern + adv + ellipsis_w > limit_x) {
                '…'
            } else if pen_x + kern + adv > limit_x {
                break;
            } else {
                ch
            };

            let draw_gid = font.glyph_id(draw_char);
            let gx_pos = (pen_x + kern).round();
            let glyph = draw_gid.with_scale_and_position(scale, ab_glyph::point(gx_pos, baseline_y));
            if let Some(outlined) = font.outline_glyph(glyph) {
                let bb = outlined.px_bounds();
                if shadow {
                    outlined.draw(|gx, gy, cov| {
                        if cov < 0.08 {
                            return;
                        }
                        let px = bb.min.x as i32 + gx as i32 + 1;
                        let py = bb.min.y as i32 + gy as i32 + 1;
                        if px >= clip_x0 && px < clip_x1 && py >= clip_y0 && py < clip_y1 {
                            self.blend_pixel(px, py, [4, 7, 13], (cov * 0.42).clamp(0.0, 0.45));
                        }
                    });
                }
                outlined.draw(|gx, gy, cov| {
                    if cov < 0.04 {
                        return;
                    }
                    let px = bb.min.x as i32 + gx as i32;
                    let py = bb.min.y as i32 + gy as i32;
                    if px >= clip_x0 && px < clip_x1 && py >= clip_y0 && py < clip_y1 {
                        // Gamma compensation for crisp light text on dark flat surfaces
                        let a = cov.clamp(0.0, 1.0).powf(0.74);
                        self.blend_pixel(px, py, rgb, a);
                    }
                });
            }

            if draw_char == '…' && ch != '…' {
                break;
            }
            pen_x += kern + scaled.h_advance(draw_gid);
            prev_gid = Some(draw_gid);
        }
    }
}

/// Curated flat SpaceMonger Pro palette by folder nesting depth (zero gradients!).
fn flat_folder_colors(depth: u32) -> ([u8; 3], [u8; 3], [u8; 3]) {
    // Returns (body_bg, header_bar_bg, folder_icon_accent)
    match depth % 5 {
        0 => ([19, 29, 45], [29, 55, 92], [125, 180, 255]),   // Deep slate navy
        1 => ([18, 35, 44], [21, 76, 98], [94, 218, 240]),    // Deep ocean teal
        2 => ([29, 27, 50], [60, 50, 118], [167, 150, 255]),  // Deep royal indigo
        3 => ([19, 38, 34], [21, 86, 68], [82, 224, 173]),    // Deep forest emerald
        _ => ([40, 29, 36], [96, 44, 69], [244, 148, 188]),   // Deep plum
    }
}

fn flat_file_color(palette: TreemapPalette, depth: u32, ext_cat: u8, is_system: bool) -> [u8; 3] {
    if is_system {
        return [64, 77, 97];
    }
    match palette {
        TreemapPalette::ByDepth => match depth % 5 {
            0 => [37, 94, 158],
            1 => [22, 122, 134],
            2 => [88, 79, 174],
            3 => [27, 128, 94],
            _ => [164, 94, 48],
        },
        TreemapPalette::ByFileType => match ExtCategory::from_u8(ext_cat) {
            ExtCategory::AiModel => [124, 58, 237],     // Vivid Violet (GGUF / Safetensors)
            ExtCategory::Video => [202, 108, 12],       // Warm Amber
            ExtCategory::Audio => [180, 32, 92],        // Berry Magenta
            ExtCategory::Image => [13, 140, 128],       // Clean Teal
            ExtCategory::Archive => [212, 34, 72],      // Crimson Rose
            ExtCategory::Executable => [12, 142, 100],  // Crisp Emerald
            ExtCategory::GameData => [37, 99, 225],     // Cobalt Blue
            ExtCategory::DocumentCode => [14, 124, 186],// Sky Blue
            ExtCategory::System => [66, 80, 102],       // Neutral Slate
            ExtCategory::Other => [52, 67, 89],         // Muted Slate Blue
        },
    }
}

#[derive(Clone, Copy)]
struct RectF {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

fn worst_aspect(row: &[(u32, f64)], side: f64) -> f64 {
    if row.is_empty() || side <= 0.0 {
        return f64::INFINITY;
    }
    let sum: f64 = row.iter().map(|(_, a)| *a).sum();
    let max_a = row.iter().map(|(_, a)| *a).fold(0.0_f64, f64::max);
    let min_a = row.iter().map(|(_, a)| *a).fold(f64::INFINITY, f64::min);
    if min_a <= 0.0 || sum <= 0.0 {
        return f64::INFINITY;
    }
    let s2 = side * side;
    let sum2 = sum * sum;
    ((s2 * max_a) / sum2).max(sum2 / (s2 * min_a))
}

fn squarify(items: &[(u32, u64)], rect: RectF) -> Vec<(u32, RectF)> {
    let mut out = Vec::with_capacity(items.len());
    if items.is_empty() || rect.w < 2.0 || rect.h < 2.0 {
        return out;
    }
    let total_val: u64 = items.iter().map(|(_, v)| *v).sum();
    if total_val == 0 {
        return out;
    }
    let total_area = rect.w * rect.h;
    let scaled: Vec<(u32, f64)> = items
        .iter()
        .filter(|(_, v)| *v > 0)
        .map(|&(id, v)| (id, (v as f64 / total_val as f64) * total_area))
        .collect();

    let mut rem = rect;
    let mut i = 0usize;
    while i < scaled.len() && rem.w >= 1.0 && rem.h >= 1.0 {
        let short_side = rem.w.min(rem.h);
        let mut row = vec![scaled[i]];
        i += 1;
        let mut best_w = worst_aspect(&row, short_side);

        while i < scaled.len() {
            row.push(scaled[i]);
            let new_w = worst_aspect(&row, short_side);
            if new_w <= best_w {
                best_w = new_w;
                i += 1;
            } else {
                row.pop();
                break;
            }
        }

        let row_area: f64 = row.iter().map(|(_, a)| *a).sum();
        if rem.w >= rem.h {
            let strip_w = (row_area / rem.h).min(rem.w);
            let mut cy = rem.y;
            for (id, a) in row {
                let bh = if strip_w > 0.0 { a / strip_w } else { 0.0 };
                out.push((
                    id,
                    RectF {
                        x: rem.x,
                        y: cy,
                        w: strip_w,
                        h: bh,
                    },
                ));
                cy += bh;
            }
            rem.x += strip_w;
            rem.w = (rem.w - strip_w).max(0.0);
        } else {
            let strip_h = (row_area / rem.w).min(rem.h);
            let mut cx = rem.x;
            for (id, a) in row {
                let bw = if strip_h > 0.0 { a / strip_h } else { 0.0 };
                out.push((
                    id,
                    RectF {
                        x: cx,
                        y: rem.y,
                        w: bw,
                        h: strip_h,
                    },
                ));
                cx += bw;
            }
            rem.y += strip_h;
            rem.h = (rem.h - strip_h).max(0.0);
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn render_subtree(
    tree: &DiskTree,
    dir_idx: u32,
    rect: RectF,
    depth: u32,
    opts: TreemapRenderOptions,
    focus_total_bytes: u64,
    canvas: &mut Canvas<'_>,
    hits: &mut Vec<TreemapHitRect>,
) {
    let s = opts.scale.clamp(1.0, 2.5);
    let children = tree.children_of(dir_idx);
    let mut sized: Vec<(u32, u64)> = children
        .into_iter()
        .filter_map(|cid| {
            let n = tree.nodes.get(cid as usize)?;
            if n.physical_size > 0 && !n.is_deleted() {
                Some((cid, n.physical_size))
            } else {
                None
            }
        })
        .collect();

    // Inject classic SpaceMonger synthetic FREE SPACE tile at volume root when enabled
    if depth == 0 && dir_idx == 0 && opts.show_free_space && tree.free_volume_bytes > 0 {
        sized.push((NODE_IDX_FREE_SPACE, tree.free_volume_bytes));
        sized.sort_unstable_by(|a, b| b.1.cmp(&a.1));
    }

    if sized.is_empty() {
        return;
    }

    let layout = squarify(&sized, rect);
    let border_px = (1.0 * s).round().max(1.0) as u32;
    let border_col = [8, 12, 20];
    let min_tile = (3.0 * s).round() as u32;
    let header_h_std = (21.0 * s).round() as u32;
    let pad = (3.0 * s).round() as u32;
    let min_text_w = (44.0 * s).round() as u32;

    for (cid, r) in layout {
        let rx = r.x.round().max(0.0) as u32;
        let ry = r.y.round().max(0.0) as u32;
        let rw = r.w.round().max(0.0) as u32;
        let rh = r.h.round().max(0.0) as u32;
        if rw < min_tile || rh < min_tile {
            continue;
        }

        // Special synthetic FREE SPACE block (SpaceMonger signature!)
        if cid == NODE_IDX_FREE_SPACE {
            let bg = if opts.filter_category.is_some() {
                [10, 18, 17]
            } else {
                [13, 34, 28]
            };
            let accent = [24, 118, 88];
            canvas.fill_rect(rx, ry, rw, rh, bg);
            canvas.stroke_rect(rx, ry, rw, rh, border_px, border_col);
            if rw > 6 && rh > 6 {
                canvas.stroke_rect(rx + 2, ry + 2, rw - 4, rh - 4, 1, accent);
            }
            if rw >= (70.0 * s) as u32 && rh >= (32.0 * s) as u32 {
                let title = "ESPACIO LIBRE";
                let pct = if focus_total_bytes > 0 {
                    (tree.free_volume_bytes as f64 / focus_total_bytes as f64) * 100.0
                } else {
                    0.0
                };
                let sub = format!("{}  ({:.1}%)", format_bytes(tree.free_volume_bytes), pct);
                canvas.draw_text_crisp(
                    title,
                    rx + (8.0 * s) as u32,
                    ry + (7.0 * s) as u32,
                    rw.saturating_sub((16.0 * s) as u32),
                    (18.0 * s) as u32,
                    12.5 * s,
                    true,
                    [110, 231, 183],
                    true,
                );
                if rh >= (46.0 * s) as u32 {
                    canvas.draw_text_crisp(
                        &sub,
                        rx + (8.0 * s) as u32,
                        ry + (25.0 * s) as u32,
                        rw.saturating_sub((16.0 * s) as u32),
                        (16.0 * s) as u32,
                        11.0 * s,
                        false,
                        [167, 243, 208],
                        false,
                    );
                }
            }
            continue;
        }

        let node = &tree.nodes[cid as usize];
        let name = tree.node_name(cid);

        hits.push(TreemapHitRect {
            node_idx: cid,
            x: rx,
            y: ry,
            w: rw,
            h: rh,
            is_dir: node.is_dir(),
        });

        if node.is_dir() {
            let (body_bg, header_bg, icon_col) = flat_folder_colors(depth);
            canvas.fill_rect(rx, ry, rw, rh, body_bg);

            let has_header = rh >= header_h_std + (10.0 * s) as u32 && rw >= (60.0 * s) as u32;
            let header_h = if has_header { header_h_std } else { 0u32 };

            if has_header {
                canvas.fill_rect(
                    rx + border_px,
                    ry + border_px,
                    rw.saturating_sub(border_px * 2),
                    header_h,
                    header_bg,
                );
                // Crisp bottom divider under folder header
                canvas.fill_rect(
                    rx + border_px,
                    ry + border_px + header_h,
                    rw.saturating_sub(border_px * 2),
                    1,
                    border_col,
                );

                // Flat folder icon
                let icon_x = rx + (6.0 * s) as u32;
                let icon_y = ry + border_px + (header_h.saturating_sub((7.0 * s) as u32)) / 2;
                canvas.draw_folder_icon(icon_x, icon_y, s, icon_col);

                let text_x = icon_x + (14.0 * s) as u32;
                let text_y = ry + border_px + (3.0 * s) as u32;
                let size_str = format_bytes(node.physical_size);

                let show_right_size = rw >= (160.0 * s) as u32;
                let right_reserve = if show_right_size {
                    let sw = font_regular()
                        .map(|f| Canvas::measure_text(f, &size_str, 11.0 * s))
                        .unwrap_or(52.0 * s);
                    let r_w = (sw.ceil() as u32) + (10.0 * s) as u32;
                    let sx = (rx + rw).saturating_sub(r_w);
                    canvas.draw_text_crisp(
                        &size_str,
                        sx,
                        text_y + (1.0 * s) as u32,
                        r_w.saturating_sub((4.0 * s) as u32),
                        header_h,
                        11.0 * s,
                        false,
                        [203, 213, 225],
                        false,
                    );
                    r_w + (6.0 * s) as u32
                } else {
                    (6.0 * s) as u32
                };

                let name_w = (rx + rw).saturating_sub(text_x + right_reserve);
                canvas.draw_text_crisp(
                    name,
                    text_x,
                    text_y,
                    name_w,
                    header_h,
                    12.0 * s,
                    true,
                    [248, 250, 252],
                    true,
                );
            }

            canvas.stroke_rect(rx, ry, rw, rh, border_px, border_col);

            let inner_x = rx + pad;
            let inner_y = ry + header_h + pad + if has_header { 1 } else { 0 };
            let inner_w = rw.saturating_sub(pad * 2);
            let inner_h = rh.saturating_sub(header_h + pad * 2 + if has_header { 1 } else { 0 });

            if depth < 4 && inner_w >= (20.0 * s) as u32 && inner_h >= (18.0 * s) as u32 {
                render_subtree(
                    tree,
                    cid,
                    RectF {
                        x: inner_x as f64,
                        y: inner_y as f64,
                        w: inner_w as f64,
                        h: inner_h as f64,
                    },
                    depth + 1,
                    opts,
                    focus_total_bytes,
                    canvas,
                    hits,
                );
            } else if !has_header && rw >= min_text_w && rh >= (17.0 * s) as u32 {
                canvas.draw_text_crisp(
                    name,
                    rx + (5.0 * s) as u32,
                    ry + (3.0 * s) as u32,
                    rw.saturating_sub((10.0 * s) as u32),
                    rh.saturating_sub((6.0 * s) as u32),
                    11.0 * s,
                    true,
                    [226, 232, 240],
                    true,
                );
            }
        } else {
            let base_fill = flat_file_color(opts.palette, depth, node.ext_cat, node.is_system_overhead());
            let dimmed = opts
                .filter_category
                .map(|fc| node.ext_cat != fc as u8)
                .unwrap_or(false);
            let fill = if dimmed { dim_color(base_fill) } else { base_fill };

            canvas.fill_rect(rx, ry, rw, rh, fill);
            if !dimmed {
                canvas.flat_inner_accent(rx, ry, rw, rh, brighten(fill, 24));
            }
            canvas.stroke_rect(rx, ry, rw, rh, border_px, border_col);

            // Crisp multi-line file label (zero tiny unreadable noise!)
            if rw >= min_text_w && rh >= (20.0 * s) as u32 {
                let text_col = if dimmed { [120, 132, 152] } else { [250, 252, 255] };
                let sub_col = if dimmed { [95, 108, 128] } else { [226, 236, 248] };
                let tx = rx + (6.0 * s) as u32;
                let ty = ry + (4.0 * s) as u32;
                let tw = rw.saturating_sub((12.0 * s) as u32);

                canvas.draw_text_crisp(
                    name,
                    tx,
                    ty,
                    tw,
                    (17.0 * s) as u32,
                    12.0 * s,
                    true,
                    text_col,
                    !dimmed,
                );

                if rh >= (38.0 * s) as u32 && rw >= (62.0 * s) as u32 {
                    let pct = if focus_total_bytes > 0 {
                        (node.physical_size as f64 / focus_total_bytes as f64) * 100.0
                    } else {
                        0.0
                    };
                    let sz = if rw >= (115.0 * s) as u32 && pct >= 0.1 {
                        format!("{}  ·  {:.1}%", format_bytes(node.physical_size), pct)
                    } else {
                        format_bytes(node.physical_size)
                    };
                    canvas.draw_text_crisp(
                        &sz,
                        tx,
                        ty + (17.0 * s) as u32,
                        tw,
                        (15.0 * s) as u32,
                        10.8 * s,
                        false,
                        sub_col,
                        false,
                    );

                    // Category badge on large tiles
                    if rh >= (64.0 * s) as u32 && rw >= (95.0 * s) as u32 && !dimmed {
                        let cat = ExtCategory::from_u8(node.ext_cat);
                        if cat != ExtCategory::Other {
                            let tag = cat.label_es();
                            let bw = (tag.len() as f32 * 6.5 * s + 10.0 * s).min(tw as f32) as u32;
                            let bh = (15.0 * s) as u32;
                            let by = ty + (35.0 * s) as u32;
                            canvas.fill_rect(tx, by, bw, bh, [10, 15, 25]);
                            canvas.draw_text_crisp(
                                tag,
                                tx + (4.0 * s) as u32,
                                by + (1.0 * s) as u32,
                                bw.saturating_sub((6.0 * s) as u32),
                                bh,
                                9.8 * s,
                                true,
                                [226, 232, 240],
                                false,
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Renders a 100% flat SpaceMonger Pro hierarchical treemap at exact HiDPI physical resolution.
pub fn render_treemap(
    tree: &DiskTree,
    focus_dir_idx: u32,
    opts: TreemapRenderOptions,
) -> TreemapRenderResult {
    let w = opts.width.clamp(200, 3840);
    let h = opts.height.clamp(140, 2400);
    let s = opts.scale.clamp(1.0, 2.5);
    let mut rgba = vec![0u8; (w as usize) * (h as usize) * 4];
    let mut hits = Vec::with_capacity(1536);

    let focus_phys = tree
        .nodes
        .get(focus_dir_idx as usize)
        .map(|n| n.physical_size)
        .unwrap_or(0);
    let focus_total = if focus_dir_idx == 0 && opts.show_free_space && tree.free_volume_bytes > 0 {
        focus_phys.saturating_add(tree.free_volume_bytes)
    } else {
        focus_phys
    };

    let mut canvas = Canvas {
        w: w as usize,
        h: h as usize,
        buf: &mut rgba,
    };
    canvas.clear([8, 12, 20]);

    let margin = (2.0 * s).round();
    render_subtree(
        tree,
        focus_dir_idx,
        RectF {
            x: margin as f64,
            y: margin as f64,
            w: (w as f64 - margin as f64 * 2.0).max(1.0),
            h: (h as f64 - margin as f64 * 2.0).max(1.0),
        },
        0,
        opts,
        focus_total,
        &mut canvas,
        &mut hits,
    );

    TreemapRenderResult {
        width: w,
        height: h,
        rgba,
        hit_rects: hits,
    }
}

/// Finds the deepest (most specific) visible tile under `(px, py)` in < 2 microseconds.
pub fn hit_test(hits: &[TreemapHitRect], px: u32, py: u32) -> Option<TreemapHitRect> {
    hits.iter()
        .rev()
        .find(|r| px >= r.x && px < r.x + r.w && py >= r.y && py < r.y + r.h)
        .copied()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scanner::{FsNode, FLAG_IS_DIR};

    fn dummy_tree() -> DiskTree {
        let mut names = String::new();
        let mut push_name = |s: &str| -> (u32, u16) {
            let off = names.len() as u32;
            names.push_str(s);
            (off, s.len() as u16)
        };
        let (o0, l0) = push_name("C:\\");
        let (o1, l1) = push_name("Models");
        let (o2, l2) = push_name("llama-70b.gguf");
        let (o3, l3) = push_name("video.mkv");

        let nodes = vec![
            FsNode {
                name_off: o0,
                name_len: l0,
                flags: FLAG_IS_DIR,
                parent: u32::MAX,
                first_child: 1,
                next_sibling: u32::MAX,
                physical_size: 1000,
                logical_size: 1000,
                file_count: 2,
                ext_cat: 0,
            },
            FsNode {
                name_off: o1,
                name_len: l1,
                flags: FLAG_IS_DIR,
                parent: 0,
                first_child: 2,
                next_sibling: 3,
                physical_size: 700,
                logical_size: 700,
                file_count: 1,
                ext_cat: 0,
            },
            FsNode {
                name_off: o2,
                name_len: l2,
                flags: 0,
                parent: 1,
                first_child: u32::MAX,
                next_sibling: u32::MAX,
                physical_size: 700,
                logical_size: 700,
                file_count: 1,
                ext_cat: ExtCategory::AiModel as u8,
            },
            FsNode {
                name_off: o3,
                name_len: l3,
                flags: 0,
                parent: 0,
                first_child: u32::MAX,
                next_sibling: u32::MAX,
                physical_size: 300,
                logical_size: 300,
                file_count: 1,
                ext_cat: ExtCategory::Video as u8,
            },
        ];

        DiskTree {
            root_path: "C:\\".into(),
            nodes,
            names_arena: names,
            total_volume_bytes: 2000,
            free_volume_bytes: 1000,
            used_volume_bytes: 1000,
            skipped_mounts: Vec::new(),
            cloud_placeholder_count: 0,
            cloud_logical_saved_bytes: 0,
            scan_duration_ms: 1,
        }
    }

    #[test]
    fn flat_treemap_renders_hidpi_and_hit_tests_deepest_child() {
        let tree = dummy_tree();
        let res = render_treemap(
            &tree,
            0,
            TreemapRenderOptions {
                width: 960,
                height: 600,
                scale: 1.25,
                palette: TreemapPalette::ByFileType,
                show_free_space: true,
                filter_category: None,
            },
        );
        assert_eq!(res.rgba.len(), 960 * 600 * 4);
        assert!(res.hit_rects.len() >= 3);

        let leaf = res
            .hit_rects
            .iter()
            .find(|r| r.node_idx == 2)
            .expect("Expected nested gguf leaf rect");
        let hit = hit_test(&res.hit_rects, leaf.x + leaf.w / 2, leaf.y + leaf.h / 2)
            .expect("Hit test should match");
        assert_eq!(hit.node_idx, 2);
    }
}
