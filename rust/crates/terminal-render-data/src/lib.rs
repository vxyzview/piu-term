//! Immutable snapshots handed from terminal state to the renderer.
//!
//! A [`RenderSnapshot`] is a point-in-time copy: the renderer never mutates
//! terminal-engine state. Cell storage is behind an `Arc<[Cell]>` so cloning a
//! snapshot for another consumer copies one pointer, not the whole grid.
//!
//! `terminal_engine::grid::Snapshot` deliberately exposes a flat style array
//! and a trimmed text rendering, not a positional cell grid. The conversion
//! therefore reconstructs columns using `unicode-width` (the same rule the
//! engine uses when writing cells). Combining marks are kept in
//! [`Cell::combining`].

use std::sync::Arc;

/// Termux `TextStyle` effect bits, preserved verbatim from terminal-engine.
pub const EFFECT_BOLD: u16 = 1 << 0;
pub const EFFECT_ITALIC: u16 = 1 << 1;
pub const EFFECT_UNDERLINE: u16 = 1 << 2;
pub const EFFECT_BLINK: u16 = 1 << 3;
pub const EFFECT_REVERSE: u16 = 1 << 4;
pub const EFFECT_HIDDEN: u16 = 1 << 5;
pub const EFFECT_STRIKE: u16 = 1 << 6;

const TRUECOLOR_FOREGROUND: u64 = 1 << 9;
const TRUECOLOR_BACKGROUND: u64 = 1 << 10;
const COLOR_MASK: u64 = 0b1111_1111;
const DEFAULT_FOREGROUND_INDEX: u64 = 256;
const DEFAULT_BACKGROUND_INDEX: u64 = 257;

/// The style written to unwritten cells by terminal-engine (`TextStyle.NORMAL`).
pub const NORMAL_STYLE: u64 = (DEFAULT_FOREGROUND_INDEX << 40) | (DEFAULT_BACKGROUND_INDEX << 16);

/// Display-ready RGBA color shared by the renderer and GPU backends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }
}

/// Color as understood by the terminal palette, not a display color space.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum Color {
    /// Palette index 256: terminal default foreground.
    #[default]
    DefaultForeground,
    /// Palette index 257: terminal default background.
    DefaultBackground,
    Indexed(u16),
    Rgb(u8, u8, u8),
}

impl Color {
    /// Decode the foreground/background field of a Termux style word.
    pub fn decode(style: u64, foreground: bool) -> Self {
        let truecolor = if foreground {
            TRUECOLOR_FOREGROUND
        } else {
            TRUECOLOR_BACKGROUND
        };
        let shift = if foreground { 40 } else { 16 };
        if style & truecolor != 0 {
            let value = (style >> shift) & 0x00ff_ffff;
            Self::Rgb(
                ((value >> 16) & COLOR_MASK) as u8,
                ((value >> 8) & COLOR_MASK) as u8,
                (value & COLOR_MASK) as u8,
            )
        } else {
            match (style >> shift) & 0x1ff {
                DEFAULT_FOREGROUND_INDEX => Self::DefaultForeground,
                DEFAULT_BACKGROUND_INDEX => Self::DefaultBackground,
                index => Self::Indexed(index as u16),
            }
        }
    }
}

/// The nine low effect bits plus the two truecolor flags of a style word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodedStyle {
    pub foreground: Color,
    pub background: Color,
    pub effects: u16,
}

impl DecodedStyle {
    /// Decode a Termux `TextStyle` word without depending on its decoder API.
    pub fn decode(style: u64) -> Self {
        Self {
            foreground: Color::decode(style, true),
            background: Color::decode(style, false),
            effects: (style & 0x1ff) as u16,
        }
    }

    /// Reverse video swaps the two colors; other effects are unchanged.
    pub fn reversed(mut self) -> Self {
        std::mem::swap(&mut self.foreground, &mut self.background);
        self
    }

    pub fn has(&self, effect: u16) -> bool {
        self.effects & effect != 0
    }
}

/// Rebuild the on-the-wire style word. Useful to construct test snapshots.
pub fn encode_style(foreground: u64, background: u64, effects: u16) -> u64 {
    let mut style = u64::from(effects) & 0x1ff;
    if foreground & 0xff00_0000 == 0xff00_0000 {
        style |= TRUECOLOR_FOREGROUND | ((foreground & 0x00ff_ffff) << 40);
    } else {
        style |= (foreground & 0x1ff) << 40;
    }
    if background & 0xff00_0000 == 0xff00_0000 {
        style |= TRUECOLOR_BACKGROUND | ((background & 0x00ff_ffff) << 16);
    } else {
        style |= (background & 0x1ff) << 16;
    }
    style
}

/// One terminal cell. `width` is 2 for a leading wide glyph, 0 for its
/// continuation cell, and 1 otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub glyph: char,
    pub style: u64,
    pub width: u8,
    /// Combining mark attached by terminal-engine, if any.
    pub combining: Option<char>,
}

impl Cell {
    pub fn new(glyph: char, style: u64) -> Self {
        Self {
            glyph,
            style,
            width: 1,
            combining: None,
        }
    }

    pub fn decoded_style(&self) -> DecodedStyle {
        DecodedStyle::decode(self.style)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CellPos {
    pub row: usize,
    pub col: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorShape {
    Block,
    Bar,
    Underline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorState {
    pub pos: CellPos,
    pub visible: bool,
    pub shape: CursorShape,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SelectionRange {
    pub start: CellPos,
    pub end: CellPos,
}

impl SelectionRange {
    /// Inclusive start/end in reading order.
    pub fn normalized(&self) -> (CellPos, CellPos) {
        let (start, end) = if (self.start.row, self.start.col) <= (self.end.row, self.end.col) {
            (self.start, self.end)
        } else {
            (self.end, self.start)
        };
        (start, end)
    }

    pub fn contains(&self, row: usize, col: usize) -> bool {
        let (start, end) = self.normalized();
        (row, col) >= (start.row, start.col) && (row, col) <= (end.row, end.col)
    }
}

/// How far the visible window sits in scrollback. `total_lines` counts only
/// scrolled-off lines; a fresh terminal has `(0, 0)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ScrollbackBounds {
    pub total_lines: usize,
    pub offset_from_bottom: usize,
}

impl ScrollbackBounds {
    pub fn new(total_lines: usize, offset_from_bottom: usize) -> Self {
        Self {
            total_lines,
            offset_from_bottom: offset_from_bottom.min(total_lines),
        }
    }

    /// Number of scrollback lines still visible below the window top.
    pub fn lines_above(&self) -> usize {
        self.offset_from_bottom
    }
}

/// Row-level damage carried by a snapshot. Cell-level tracking lives in
/// `terminal_renderer::DamageTracker`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Damage {
    full: bool,
    rows: Vec<bool>,
}

impl Damage {
    pub fn all(rows: usize) -> Self {
        Self {
            full: true,
            rows: vec![true; rows],
        }
    }

    pub fn none(rows: usize) -> Self {
        Self {
            full: false,
            rows: vec![false; rows],
        }
    }

    pub fn is_full(&self) -> bool {
        self.full
    }

    pub fn is_dirty(&self, row: usize) -> bool {
        self.full || self.rows.get(row).copied().unwrap_or(false)
    }

    pub fn mark_all(&mut self) {
        self.full = true;
        self.rows.fill(true);
    }

    pub fn mark_row(&mut self, row: usize) {
        if let Some(flag) = self.rows.get_mut(row) {
            *flag = true;
        }
    }
}

/// An immutable frame of terminal content.
#[derive(Clone, Debug, PartialEq)]
pub struct RenderSnapshot {
    pub sequence: u64,
    pub cols: usize,
    pub rows: usize,
    cells: Arc<[Cell]>,
    pub cursor: CursorState,
    pub selection: Vec<SelectionRange>,
    pub scrollback: ScrollbackBounds,
    pub damage: Damage,
}

impl RenderSnapshot {
    pub fn new(cols: usize, rows: usize, cells: Vec<Cell>) -> Self {
        Self {
            sequence: 0,
            cols,
            rows,
            cells: cells.into(),
            cursor: CursorState {
                pos: CellPos { row: 0, col: 0 },
                visible: false,
                shape: CursorShape::Block,
            },
            selection: Vec::new(),
            scrollback: ScrollbackBounds::default(),
            damage: Damage::all(rows),
        }
    }

    /// Empty snapshot; useful when no terminal is attached.
    pub fn empty() -> Self {
        Self::new(0, 0, Vec::new())
    }

    pub fn with_sequence(mut self, sequence: u64) -> Self {
        self.sequence = sequence;
        self
    }

    pub fn with_cursor(mut self, cursor: CursorState) -> Self {
        self.cursor = cursor;
        self
    }

    pub fn with_selection(mut self, selection: Vec<SelectionRange>) -> Self {
        self.selection = selection;
        self
    }

    pub fn with_scrollback(mut self, scrollback: ScrollbackBounds) -> Self {
        self.scrollback = scrollback;
        self
    }

    pub fn with_damage(mut self, damage: Damage) -> Self {
        self.damage = damage;
        self
    }

    pub fn cell(&self, row: usize, col: usize) -> Option<Cell> {
        if row >= self.rows || col >= self.cols {
            return None;
        }
        self.cells.get(row * self.cols + col).copied()
    }

    pub fn row(&self, row: usize) -> Option<&[Cell]> {
        if row >= self.rows {
            return None;
        }
        let start = row * self.cols;
        self.cells.get(start..start + self.cols)
    }

    pub fn cells(&self) -> &[Cell] {
        &self.cells
    }
}

fn style_at(source: &terminal_engine::grid::Snapshot, row: usize, cols: usize, col: usize) -> u64 {
    if cols == 0 {
        return NORMAL_STYLE;
    }
    source
        .styles
        .get(row * cols + col)
        .copied()
        .unwrap_or(NORMAL_STYLE)
}

/// Convert a terminal-engine snapshot into an immutable render snapshot.
///
/// Scrollback bounds and selection are not part of the engine snapshot; use
/// [`RenderSnapshot::with_scrollback`] / [`RenderSnapshot::with_selection`] to
/// supply them from the owning session. Every converted frame starts fully
/// dirty because the renderer has no previous frame to diff against.
pub fn from_grid_snapshot(
    source: &terminal_engine::grid::Snapshot,
    sequence: u64,
) -> RenderSnapshot {
    let rows = source.screen.split('\n').count().max(1);
    let cols = source.styles.len() / rows;
    let mut cells: Vec<Cell> = Vec::with_capacity(rows.saturating_mul(cols));

    for (row, line) in source.screen.split('\n').enumerate() {
        let mut col = 0usize;
        for ch in line.chars() {
            if col >= cols {
                break;
            }
            match unicode_width::UnicodeWidthChar::width(ch) {
                Some(0) => {
                    if let Some(previous) = cells.last_mut() {
                        previous.combining = Some(ch);
                    }
                    continue;
                }
                width => {
                    let wide = width.unwrap_or(1) >= 2;
                    cells.push(Cell {
                        glyph: ch,
                        style: style_at(source, row, cols, col),
                        width: if wide { 2 } else { 1 },
                        combining: None,
                    });
                    col += 1;
                    if wide && col < cols {
                        cells.push(Cell {
                            glyph: '\0',
                            style: style_at(source, row, cols, col),
                            width: 0,
                            combining: None,
                        });
                        col += 1;
                    }
                }
            }
        }
        while col < cols {
            cells.push(Cell::new(' ', style_at(source, row, cols, col)));
            col += 1;
        }
    }

    let cursor = CursorState {
        pos: CellPos {
            row: source.cursor_row.min(rows.saturating_sub(1)),
            col: source.cursor_col.min(cols.saturating_sub(1)),
        },
        visible: true,
        shape: CursorShape::Block,
    };

    RenderSnapshot::new(cols, rows, cells)
        .with_sequence(sequence)
        .with_cursor(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_engine_snapshot_with_dimensions_and_cursor() {
        let mut grid = terminal_engine::grid::TerminalGrid::new(4, 2);
        grid.append(b"AB");
        let source = grid.snapshot();
        let snapshot = from_grid_snapshot(&source, 7);

        assert_eq!((snapshot.cols, snapshot.rows), (4, 2));
        assert_eq!(snapshot.sequence, 7);
        assert_eq!(snapshot.cell(0, 0).unwrap().glyph, 'A');
        assert_eq!(snapshot.cell(0, 1).unwrap().glyph, 'B');
        assert_eq!(snapshot.cell(0, 2).unwrap().glyph, ' ');
        assert_eq!(snapshot.cell(1, 0).unwrap().style, NORMAL_STYLE);
        assert_eq!(snapshot.cursor.pos, CellPos { row: 0, col: 2 });
        assert!(snapshot.cursor.visible);
        assert!(snapshot.damage.is_full());
        assert_eq!(snapshot.cells().len(), 8);
    }

    #[test]
    fn preserves_wide_character_continuation() {
        let mut grid = terminal_engine::grid::TerminalGrid::new(4, 1);
        grid.append("界".as_bytes());
        let snapshot = from_grid_snapshot(&grid.snapshot(), 0);

        assert_eq!(snapshot.cell(0, 0).unwrap().glyph, '界');
        assert_eq!(snapshot.cell(0, 0).unwrap().width, 2);
        assert_eq!(snapshot.cell(0, 1).unwrap().glyph, '\0');
        assert_eq!(snapshot.cell(0, 1).unwrap().width, 0);
    }

    #[test]
    fn decodes_truecolor_indexed_and_effects() {
        let style = encode_style(1, 257, EFFECT_BOLD | EFFECT_UNDERLINE);
        let decoded = DecodedStyle::decode(style);
        assert_eq!(decoded.foreground, Color::Indexed(1));
        assert_eq!(decoded.background, Color::DefaultBackground);
        assert!(decoded.has(EFFECT_BOLD | EFFECT_UNDERLINE));
        assert!(!decoded.has(EFFECT_REVERSE));
        assert_eq!(decoded.reversed().foreground, Color::DefaultBackground);

        let rgb = encode_style(0xff0a141e, 0xff010203, 0);
        assert_eq!(DecodedStyle::decode(rgb).foreground, Color::Rgb(10, 20, 30));
        assert_eq!(DecodedStyle::decode(rgb).background, Color::Rgb(1, 2, 3));
    }

    #[test]
    fn selection_and_scrollback_trackers_are_bounded() {
        let snapshot = RenderSnapshot::new(2, 2, vec![Cell::new('x', NORMAL_STYLE); 4])
            .with_selection(vec![SelectionRange {
                start: CellPos { row: 1, col: 1 },
                end: CellPos { row: 0, col: 0 },
            }])
            .with_scrollback(ScrollbackBounds::new(5, 9));

        assert!(snapshot.selection[0].contains(0, 0));
        assert!(snapshot.selection[0].contains(1, 1));
        assert!(!snapshot.selection[0].contains(1, 2));
        assert_eq!(snapshot.scrollback.offset_from_bottom, 5);
        assert_eq!(snapshot.scrollback.lines_above(), 5);
    }

    #[test]
    fn cloning_snapshot_shares_cell_storage() {
        let snapshot = RenderSnapshot::new(2, 1, vec![Cell::new('a', NORMAL_STYLE); 2]);
        let clone = snapshot.clone();
        assert_eq!(snapshot.cells().as_ptr(), clone.cells().as_ptr());
    }
}
