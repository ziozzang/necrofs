//! Interactive Norton Disk Doctor (NDD)-style 2D visual sector map and read-only
//! Hex + ASCII sector inspector screen for the TUI.
//!
//! Strictly read-only (`BlockReader::read_shared` only). Never modifies disks or images.

use super::{
    lang::Lang,
    screen::{Charset, Rect, Screen, Style},
    text::{self, short},
    theme::Theme,
};
use crate::{
    error::Result,
    safety::reader::BlockReader,
    sectormap::{
        CellKind, HexDump, SectorMapOptions, SectorMapReport, build_sector_map, read_sector_hex,
    },
};
use crossterm::event::{KeyCode, KeyEvent};
use std::sync::Arc;

/// Bytes shown per row in the Hex + ASCII modal.
const HEX_ROW_BYTES: u64 = 16;
/// Default bytes read into the Hex + ASCII modal window (at least one full sector, capped cleanly).
const HEX_WINDOW_MIN: usize = 512;

/// Active read-only Hex + ASCII sector inspector modal.
pub(super) struct HexModal {
    /// Current starting byte offset shown at the top of the modal.
    pub offset: u64,
    /// Cached dump covering `[dump.offset, dump.offset + dump.length)`.
    pub dump: HexDump,
    /// Visible hex rows at the last draw (used for scroll clamping).
    visible_rows: usize,
}

/// Interactive NDD visual sector map state.
pub(super) struct SectorMapView {
    reader: Arc<BlockReader>,
    source_label: String,
    pub report: SectorMapReport,
    pub cursor: usize,
    pub hex_modal: Option<HexModal>,
    pub close: bool,
    cols: usize,
    rows: usize,
    view_start: u64,
    view_len: u64,
    charset: Charset,
}

fn ndd_style(kind: CellKind, color: bool, cursor: bool) -> Style {
    if cursor {
        return if color {
            Style {
                fg: Some(0),
                bg: Some(15),
                bold: true,
                reverse: false,
                underline: false,
            }
        } else {
            Style {
                fg: None,
                bg: None,
                bold: true,
                reverse: true,
                underline: false,
            }
        };
    }
    if !color {
        return Style {
            fg: None,
            bg: None,
            bold: matches!(kind, CellKind::Bad | CellKind::Metadata | CellKind::Journal),
            reverse: false,
            underline: false,
        };
    }
    match kind {
        CellKind::Bad => Style {
            fg: Some(15),
            bg: Some(1),
            bold: true,
            reverse: false,
            underline: false,
        },
        CellKind::Metadata => Style {
            fg: Some(14),
            bg: Some(4),
            bold: true,
            reverse: false,
            underline: false,
        },
        CellKind::Journal => Style {
            fg: Some(13),
            bg: Some(4),
            bold: true,
            reverse: false,
            underline: false,
        },
        CellKind::Deleted => Style {
            fg: Some(11),
            bg: Some(4),
            bold: true,
            reverse: false,
            underline: false,
        },
        CellKind::Used => Style {
            fg: Some(10),
            bg: Some(4),
            bold: false,
            reverse: false,
            underline: false,
        },
        CellKind::Free => Style {
            fg: Some(7),
            bg: Some(4),
            bold: false,
            reverse: false,
            underline: false,
        },
    }
}

fn cell_glyph(kind: CellKind, charset: Charset) -> char {
    if charset == Charset::Full {
        kind.unicode_glyph()
    } else {
        kind.ascii_glyph()
    }
}

fn short_kind_label(kind: CellKind, l: Lang) -> &'static str {
    match kind {
        CellKind::Bad => l.t("Bad"),
        CellKind::Metadata => l.t("Meta"),
        CellKind::Journal => l.t("Jrnl"),
        CellKind::Deleted => l.t("Del"),
        CellKind::Used => l.t("Used"),
        CellKind::Free => l.t("Free"),
    }
}

fn long_kind_label(kind: CellKind, l: Lang) -> &'static str {
    match kind {
        CellKind::Bad => l.t("Bad"),
        CellKind::Metadata => l.t("Metadata"),
        CellKind::Journal => l.t("Journal"),
        CellKind::Deleted => l.t("Deleted"),
        CellKind::Used => l.t("Used"),
        CellKind::Free => l.t("Free"),
    }
}

/// Compute grid dimensions inside the outer body frame (`cols`, `rows`).
fn grid_dims(screen_w: usize, screen_h: usize) -> (usize, usize) {
    // Frame (2) + gutter "00000000 " (9) + right padding (1) = 12 cols overhead.
    let cols = screen_w.saturating_sub(12).clamp(16, 128);
    // Top menu (1) + target bar (1) + frame borders (2) + legend (1) + summary (1)
    // + separator (1) + 2 inspector rows (2) + key bar (1) = 10 rows overhead.
    let rows = screen_h.saturating_sub(10).clamp(4, 48);
    (cols, rows)
}

impl SectorMapView {
    /// Open an interactive NDD sector map over a read-only [`BlockReader`].
    pub(super) fn open(
        reader: Arc<BlockReader>,
        source_label: String,
        screen_w: usize,
        screen_h: usize,
        charset: Charset,
    ) -> Result<Self> {
        let (cols, rows) = grid_dims(screen_w, screen_h);
        let opts = SectorMapOptions {
            cols,
            rows,
            view_start: Some(0),
            view_len: Some(reader.length),
            mapfile: None,
            include_deleted: true,
            sector_size: None,
        };
        let report = build_sector_map(&reader, &source_label, &opts)?;
        let view_start = report.view_start;
        let view_len = report.view_len;
        Ok(Self {
            reader,
            source_label,
            report,
            cursor: 0,
            hex_modal: None,
            close: false,
            cols,
            rows,
            view_start,
            view_len,
            charset,
        })
    }

    fn rebuild(&mut self, focus_byte: Option<u64>) {
        let opts = SectorMapOptions {
            cols: self.cols,
            rows: self.rows,
            view_start: Some(self.view_start),
            view_len: Some(self.view_len),
            mapfile: None,
            include_deleted: true,
            sector_size: Some(self.report.sector_size),
        };
        if let Ok(rep) = build_sector_map(&self.reader, &self.source_label, &opts) {
            self.view_start = rep.view_start;
            self.view_len = rep.view_len;
            self.report = rep;
            if let Some(target) = focus_byte
                && self.report.bytes_per_cell > 0
                && !self.report.cells.is_empty()
            {
                let rel = target.saturating_sub(self.view_start);
                let idx = (rel / self.report.bytes_per_cell) as usize;
                self.cursor = idx.min(self.report.cells.len() - 1);
            } else {
                self.cursor = self.cursor.min(self.report.cells.len().saturating_sub(1));
            }
        }
    }

    fn selected_center(&self) -> u64 {
        self.report
            .cells
            .get(self.cursor)
            .map_or(self.view_start, |c| {
                c.start_byte
                    .saturating_add(c.end_byte.saturating_sub(c.start_byte) / 2)
            })
    }

    fn selected_start(&self) -> u64 {
        self.report
            .cells
            .get(self.cursor)
            .map_or(self.view_start, |c| c.start_byte)
    }

    fn zoom_in(&mut self) {
        let min_len = u64::from(self.report.sector_size)
            .max(1)
            .min(self.report.total_bytes);
        if self.view_len <= min_len {
            return;
        }
        let center = self.selected_center();
        let new_len = (self.view_len / 2).max(min_len);
        let mut new_start = center.saturating_sub(new_len / 2);
        let sec = u64::from(self.report.sector_size).max(1);
        if new_len >= sec {
            new_start = (new_start / sec) * sec;
        }
        let max_start = self.report.total_bytes.saturating_sub(new_len);
        self.view_start = new_start.min(max_start);
        self.view_len = new_len;
        self.rebuild(Some(center));
    }

    fn zoom_out(&mut self) {
        let total = self.report.total_bytes;
        if self.view_len >= total {
            return;
        }
        let center = self.selected_center();
        let new_len = self.view_len.saturating_mul(2).min(total);
        let new_start = center.saturating_sub(new_len / 2);
        let max_start = total.saturating_sub(new_len);
        self.view_start = new_start.min(max_start);
        self.view_len = new_len;
        self.rebuild(Some(center));
    }

    fn zoom_reset(&mut self) {
        let center = self.selected_center();
        self.view_start = 0;
        self.view_len = self.report.total_bytes;
        self.rebuild(Some(center));
    }

    fn open_hex(&mut self) {
        let sec = u64::from(self.report.sector_size).max(512);
        let raw_start = self.selected_start();
        let aligned = (raw_start / sec) * sec;
        let win = usize::try_from(sec)
            .unwrap_or(HEX_WINDOW_MIN)
            .max(HEX_WINDOW_MIN);
        if let Ok(dump) = read_sector_hex(&self.reader, aligned, win) {
            self.hex_modal = Some(HexModal {
                offset: dump.offset,
                dump,
                visible_rows: 14,
            });
        }
    }

    fn hex_move_to(&mut self, target_offset: u64) {
        let Some(modal) = &mut self.hex_modal else {
            return;
        };
        let sec = u64::from(self.report.sector_size).max(512);
        let total = self.report.total_bytes;
        let visible_bytes = (modal.visible_rows.max(1) as u64).saturating_mul(HEX_ROW_BYTES);
        let max_off = total.saturating_sub(visible_bytes.min(total));
        let clamped = (target_offset.min(max_off) / HEX_ROW_BYTES) * HEX_ROW_BYTES;
        let win = usize::try_from(sec.max(visible_bytes)).unwrap_or(HEX_WINDOW_MIN);
        if let Ok(dump) = read_sector_hex(&self.reader, clamped, win) {
            modal.offset = dump.offset;
            modal.dump = dump;
        }
    }

    /// Handle a key event on the sector map or inside the Hex + ASCII modal.
    pub(super) fn key(&mut self, key: KeyEvent) {
        if self.hex_modal.is_some() {
            let sec = u64::from(self.report.sector_size).max(512);
            let cur = self.hex_modal.as_ref().map_or(0, |m| m.offset);
            let total = self.report.total_bytes;
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.hex_modal = None,
                KeyCode::Up => self.hex_move_to(cur.saturating_sub(HEX_ROW_BYTES)),
                KeyCode::Down => self.hex_move_to(cur.saturating_add(HEX_ROW_BYTES)),
                KeyCode::PageUp => self.hex_move_to(cur.saturating_sub(sec)),
                KeyCode::PageDown => self.hex_move_to(cur.saturating_add(sec)),
                KeyCode::Home => self.hex_move_to(0),
                KeyCode::End => self.hex_move_to(total.saturating_sub(sec)),
                _ => {}
            }
            return;
        }

        let len = self.report.cells.len();
        let cols = self.cols.max(1);
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => self.close = true,
            KeyCode::Left if len > 0 => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right if len > 0 => self.cursor = (self.cursor + 1).min(len - 1),
            KeyCode::Up if len > 0 => self.cursor = self.cursor.saturating_sub(cols),
            KeyCode::Down if len > 0 => self.cursor = (self.cursor + cols).min(len - 1),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End if len > 0 => self.cursor = len - 1,
            KeyCode::PageUp if len > 0 => self.cursor = self.cursor.saturating_sub(cols * 4),
            KeyCode::PageDown if len > 0 => self.cursor = (self.cursor + cols * 4).min(len - 1),
            KeyCode::Char('+' | '=') => self.zoom_in(),
            KeyCode::Char('-') => self.zoom_out(),
            KeyCode::Char('0') => self.zoom_reset(),
            KeyCode::Enter | KeyCode::Char('x') => self.open_hex(),
            _ => {}
        }
    }

    /// Draw the interactive NDD sector map (and Hex modal when open).
    pub(super) fn draw(&mut self, s: &mut Screen, l: Lang, t: Theme) {
        let color = t.panel().fg.is_some();
        let (want_cols, want_rows) = grid_dims(s.w, s.h);
        if want_cols != self.cols || want_rows != self.rows {
            let center = self.selected_center();
            self.cols = want_cols;
            self.rows = want_rows;
            self.rebuild(Some(center));
        }

        let body = Rect::new(0, 2, s.w, s.h.saturating_sub(3));
        s.frame(body, t.panel());

        // Title on top border.
        let heading = format!(" {} ", l.t("Disk sector map"));
        let hw = text::width(&heading);
        if hw + 4 < body.w {
            s.put(
                body.x + (body.w - hw) / 2,
                body.y,
                body.w,
                &heading,
                t.title(),
            );
        }

        let inner_w = body.w.saturating_sub(2);
        let ix = body.x + 1;

        // Row y=3: Legend bar.
        let ly = body.y + 1;
        s.fill(Rect::new(ix, ly, inner_w, 1), " ", t.panel());
        let mut lx = ix + 1;
        let max_lx = ix + inner_w;
        for kind in CellKind::LEGEND_ORDER {
            let g = cell_glyph(kind, self.charset);
            let lbl = short_kind_label(kind, l);
            let item_w = 2 + text::width(lbl);
            if lx + item_w > max_lx {
                break;
            }
            let gs = g.to_string();
            lx += s.put(
                lx,
                ly,
                max_lx.saturating_sub(lx),
                &gs,
                ndd_style(kind, color, false),
            );
            let suffix = format!(":{lbl}");
            lx += s.put(lx, ly, max_lx.saturating_sub(lx), &suffix, t.panel());
            if lx + 2 <= max_lx {
                lx += 2;
            }
        }

        // Row y=4: Summary percentage bar.
        let sy = body.y + 2;
        s.fill(Rect::new(ix, sy, inner_w, 1), " ", t.panel());
        let sum = &self.report.summary;
        let summary_text = format!(
            "{}:{:.1}%  M:{:.1}%  J:{:.1}%  D:{:.1}%  U:{:.1}%  {}:{:.1}%",
            cell_glyph(CellKind::Bad, self.charset),
            sum.bad.percent,
            sum.metadata.percent,
            sum.journal.percent,
            sum.deleted.percent,
            sum.used.percent,
            cell_glyph(CellKind::Free, self.charset),
            sum.free.percent,
        );
        let summary_fit = text::head(&summary_text, inner_w.saturating_sub(2));
        s.put(
            ix + 1,
            sy,
            inner_w.saturating_sub(2),
            &summary_fit,
            t.faint(),
        );

        // Grid rows: body.y + 3 .. body.y + 3 + self.rows.
        let grid_top = body.y + 3;
        let grid_limit = self.rows.min(body.h.saturating_sub(7));
        for row_idx in 0..grid_limit {
            let ry = grid_top + row_idx;
            s.fill(Rect::new(ix, ry, inner_w, 1), " ", t.panel());
            let start_idx = row_idx * self.cols;
            if start_idx >= self.report.cells.len() {
                continue;
            }
            let row_start = self.report.cells[start_idx].start_byte;
            let gutter = format!("{row_start:08X} ");
            s.put(ix + 1, ry, 9, &gutter, t.faint());
            let gx = ix + 10;
            let end_idx = (start_idx + self.cols).min(self.report.cells.len());
            for (col_off, idx) in (start_idx..end_idx).enumerate() {
                if gx + col_off >= ix + inner_w {
                    break;
                }
                let cell = &self.report.cells[idx];
                let ch = cell_glyph(cell.kind, self.charset).to_string();
                let is_cur = idx == self.cursor;
                s.put(
                    gx + col_off,
                    ry,
                    1,
                    &ch,
                    ndd_style(cell.kind, color, is_cur),
                );
            }
        }

        // Separator above inspector footer.
        let sep_y = body.y + body.h.saturating_sub(4);
        s.divider(body, sep_y, t.panel());

        // Inspector lines (2 rows inside bottom of frame).
        let iy1 = body.y + body.h.saturating_sub(3);
        let iy2 = body.y + body.h.saturating_sub(2);
        s.fill(Rect::new(ix, iy1, inner_w, 1), " ", t.panel());
        s.fill(Rect::new(ix, iy2, inner_w, 1), " ", t.panel());

        let sec = u64::from(self.report.sector_size).max(1);
        if let Some(cell) = self.report.cells.get(self.cursor) {
            let lba_start = cell.start_byte / sec;
            let lba_end = cell.end_byte.saturating_sub(1) / sec;
            let cell_bytes = cell.end_byte.saturating_sub(cell.start_byte);
            let line1 = format!(
                "0x{:08X}..0x{:08X}  LBA {}..{}  ({})",
                cell.start_byte,
                cell.end_byte,
                lba_start,
                lba_end,
                short(cell_bytes)
            );
            let fit1 = text::head(&line1, inner_w.saturating_sub(2));
            s.put(ix + 1, iy1, inner_w.saturating_sub(2), &fit1, t.heading());

            let zoom_ratio = if self.report.view_len > 0 {
                (self.report.total_bytes as f64 / self.report.view_len as f64).max(1.0)
            } else {
                1.0
            };
            let struct_lbl = cell.label.as_deref().unwrap_or("");
            let line2 = if struct_lbl.is_empty() {
                format!(
                    "[{}]  |  {} ({:.1}x)",
                    long_kind_label(cell.kind, l),
                    short(self.report.view_len),
                    zoom_ratio
                )
            } else {
                format!(
                    "[{}] {}  |  {} ({:.1}x)",
                    long_kind_label(cell.kind, l),
                    struct_lbl,
                    short(self.report.view_len),
                    zoom_ratio
                )
            };
            let fit2 = text::head(&line2, inner_w.saturating_sub(2));
            s.put(
                ix + 1,
                iy2,
                inner_w.saturating_sub(2),
                &fit2,
                ndd_style(cell.kind, color, false),
            );
        }

        // Bottom key bar.
        let ky = s.h.saturating_sub(1);
        s.fill(Rect::new(0, ky, s.w, 1), " ", t.key_label());
        let hints = if self.hex_modal.is_some() {
            format!(" ^v/Pg {}  Home/End  Esc {} ", l.t("Scroll"), l.t("Back"))
        } else {
            format!(
                " {} {}  +/- {}  0 {}  Enter/x {}  Esc {} ",
                if self.charset == Charset::Full {
                    "←↑↓→"
                } else {
                    "<>^v"
                },
                l.t("Move"),
                l.t("Zoom"),
                l.t("Reset"),
                l.t("Hex"),
                l.t("Back"),
            )
        };
        let fit_h = text::head(&hints, s.w);
        s.put(0, ky, s.w, &fit_h, t.key_label());

        if self.hex_modal.is_some() {
            self.draw_hex_modal(s, l, t);
        }
    }

    fn draw_hex_modal(&mut self, s: &mut Screen, l: Lang, t: Theme) {
        let Some(modal) = &mut self.hex_modal else {
            return;
        };
        let w = s.w.saturating_sub(2).min(78);
        let h = s.h.saturating_sub(4).clamp(8, 20);
        let x = (s.w.saturating_sub(w)) / 2;
        let y = (s.h.saturating_sub(h)) / 2;
        let r = Rect::new(x, y, w, h);
        super::form::shadowed(s, r, t.dialog(), t);

        let title = format!(
            " {} · 0x{:08X} (LBA {}) ",
            l.t("Sector Hex Viewer"),
            modal.offset,
            modal.dump.lba
        );
        let fit_t = text::head(&title, w.saturating_sub(4));
        let tw = text::width(&fit_t);
        if tw + 2 < w {
            s.put(x + (w - tw) / 2, y, w, &fit_t, t.dialog_title());
        }

        let inner_w = w.saturating_sub(2);
        let ann_y = y + 1;
        let (ann_text, ann_style) = if modal.dump.unreadable {
            (
                l.t("Unreadable sector (I/O error)").to_owned(),
                t.error_title(),
            )
        } else if !modal.dump.annotations.is_empty() {
            (modal.dump.annotations.join("; "), t.dialog_strong())
        } else {
            (l.t("Raw sector data").to_owned(), t.dialog())
        };
        let ann_fit = text::head(&ann_text, inner_w.saturating_sub(2));
        s.put(x + 1, ann_y, inner_w.saturating_sub(2), &ann_fit, ann_style);

        s.divider(r, y + 2, t.dialog());

        let rows_top = y + 3;
        let vis = h.saturating_sub(4);
        modal.visible_rows = vis;
        for (i, row) in modal.dump.rows.iter().take(vis).enumerate() {
            let line = format!("{:08X} {}  {}", row.offset, row.hex, row.ascii);
            let fit = text::head(&line, inner_w);
            s.put(x + 1, rows_top + i, inner_w, &fit, t.dialog());
        }
    }
}
