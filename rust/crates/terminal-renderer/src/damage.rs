//! Row- and cell-level damage tracking against the previous rendered frame.

use terminal_render_data::{Cell, RenderSnapshot};

/// Damage produced by one update of the tracker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrameDamage {
    full: bool,
    cols: usize,
    rows: Vec<bool>,
    cells: Vec<bool>,
}

impl FrameDamage {
    fn new(rows: usize, cols: usize) -> Self {
        Self {
            full: false,
            cols,
            rows: vec![false; rows],
            cells: vec![false; rows.saturating_mul(cols)],
        }
    }

    pub fn is_full(&self) -> bool {
        self.full
    }

    pub fn is_dirty_row(&self, row: usize) -> bool {
        self.full || self.rows.get(row).copied().unwrap_or(false)
    }

    pub fn is_dirty_cell(&self, row: usize, col: usize) -> bool {
        self.full
            || self
                .cells
                .get(row * self.cols + col)
                .copied()
                .unwrap_or(false)
    }

    pub fn dirty_rows(&self) -> impl Iterator<Item = usize> + '_ {
        self.rows
            .iter()
            .enumerate()
            .filter_map(|(row, dirty)| (*dirty || self.full).then_some(row))
    }

    fn mark_all(&mut self) {
        self.full = true;
        self.rows.fill(true);
    }

    fn mark_row(&mut self, row: usize) {
        if let Some(flag) = self.rows.get_mut(row) {
            *flag = true;
        }
        for flag in self.cells.iter_mut().skip(row * self.cols).take(self.cols) {
            *flag = true;
        }
    }

    fn mark_cell(&mut self, row: usize, col: usize) {
        if let Some(flag) = self.cells.get_mut(row * self.cols + col) {
            *flag = true;
        }
        if let Some(flag) = self.rows.get_mut(row) {
            *flag = true;
        }
    }
}

/// Compares consecutive snapshots and records externally requested damage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DamageTracker {
    cols: usize,
    rows: usize,
    hashes: Vec<u64>,
    cursor: (usize, usize),
    initialized: bool,
    pending_rows: Vec<bool>,
    pending_cells: Vec<bool>,
}

impl DamageTracker {
    pub fn new(cols: usize, rows: usize) -> Self {
        Self {
            cols,
            rows,
            hashes: vec![0; rows.saturating_mul(cols)],
            cursor: (0, 0),
            initialized: false,
            pending_rows: vec![false; rows],
            pending_cells: vec![false; rows.saturating_mul(cols)],
        }
    }

    pub fn dimensions(&self) -> (usize, usize) {
        (self.cols, self.rows)
    }

    /// Request redraw of a row on the next update (e.g. selection changed).
    pub fn mark_row(&mut self, row: usize) {
        if let Some(flag) = self.pending_rows.get_mut(row) {
            *flag = true;
        }
    }

    /// Request redraw of one cell on the next update.
    pub fn mark_cell(&mut self, row: usize, col: usize) {
        if let Some(flag) = self.pending_cells.get_mut(row * self.cols + col) {
            *flag = true;
        }
    }

    /// Diff `snapshot` against the previous one and return the resulting damage.
    pub fn update(&mut self, snapshot: &RenderSnapshot) -> FrameDamage {
        if (snapshot.cols, snapshot.rows) != (self.cols, self.rows) {
            self.cols = snapshot.cols;
            self.rows = snapshot.rows;
            self.hashes = vec![0; self.rows.saturating_mul(self.cols)];
            self.pending_rows = vec![false; self.rows];
            self.pending_cells = vec![false; self.rows.saturating_mul(self.cols)];
            self.initialized = false;
            self.cursor = (0, 0);
        }

        let mut damage = FrameDamage::new(self.rows, self.cols);
        if snapshot.damage.is_full() || !self.initialized {
            damage.mark_all();
        }

        let mut next = vec![0u64; self.rows.saturating_mul(self.cols)];
        for row in 0..self.rows {
            let hint = snapshot.damage.is_dirty(row);
            for col in 0..self.cols {
                let index = row * self.cols + col;
                let cell = snapshot
                    .cell(row, col)
                    .expect("snapshot dimensions cover every cell");
                let hash = hash_cell(&cell);
                next[index] = hash;
                if hint || self.hashes.get(index) != Some(&hash) {
                    damage.mark_cell(row, col);
                }
            }
        }

        // Cursor movement dirties both the old and the new line.
        let cursor = (snapshot.cursor.pos.row, snapshot.cursor.pos.col);
        if self.cursor != cursor {
            damage.mark_row(self.cursor.0);
            damage.mark_row(cursor.0);
        }

        for (row, pending) in self.pending_rows.iter().enumerate() {
            if *pending {
                damage.mark_row(row);
            }
        }
        for index in 0..self.pending_cells.len() {
            if self.pending_cells[index] {
                let (row, col) = (index / self.cols.max(1), index % self.cols.max(1));
                damage.mark_cell(row, col);
            }
        }

        self.hashes = next;
        self.cursor = cursor;
        self.initialized = true;
        self.pending_rows.fill(false);
        self.pending_cells.fill(false);
        damage
    }
}

fn hash_cell(cell: &Cell) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in u64::from(cell.glyph as u32).to_le_bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    for value in [
        cell.style,
        u64::from(cell.width),
        cell.combining.map_or(0, |ch| u64::from(ch as u32)),
    ] {
        hash = (hash ^ value).wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use terminal_render_data::{Cell, CursorState, Damage as SnapshotDamage, NORMAL_STYLE};

    fn snapshot(cells: Vec<Cell>, cols: usize, rows: usize) -> RenderSnapshot {
        RenderSnapshot::new(cols, rows, cells).with_damage(SnapshotDamage::none(rows))
    }

    fn cursor_at(row: usize, col: usize) -> CursorState {
        CursorState {
            pos: terminal_render_data::CellPos { row, col },
            visible: true,
            shape: terminal_render_data::CursorShape::Block,
        }
    }

    #[test]
    fn first_update_is_fully_dirty() {
        let mut tracker = DamageTracker::new(2, 2);
        let damage = tracker.update(&snapshot(vec![Cell::new('a', NORMAL_STYLE); 4], 2, 2));
        assert!(damage.is_full());
        assert_eq!(damage.dirty_rows().collect::<Vec<_>>(), vec![0, 1]);
        assert!(damage.is_dirty_cell(1, 1));
    }

    #[test]
    fn unchanged_frame_has_no_damage() {
        let mut tracker = DamageTracker::new(2, 1);
        let frame = snapshot(vec![Cell::new('a', NORMAL_STYLE); 2], 2, 1);
        tracker.update(&frame);
        let damage = tracker.update(&frame);
        assert!(!damage.is_full());
        assert_eq!(damage.dirty_rows().count(), 0);
        assert!(!damage.is_dirty_cell(0, 0));
    }

    #[test]
    fn single_cell_change_dirties_only_that_row_and_cell() {
        let mut tracker = DamageTracker::new(3, 2);
        let frame = snapshot(vec![Cell::new('a', NORMAL_STYLE); 6], 3, 2);
        tracker.update(&frame);

        let mut cells = frame.cells().to_vec();
        cells[4] = Cell::new('z', NORMAL_STYLE);
        let damaged = tracker.update(&snapshot(cells, 3, 2));
        assert!(!damaged.is_full());
        assert_eq!(damaged.dirty_rows().collect::<Vec<_>>(), vec![1]);
        assert!(!damaged.is_dirty_cell(0, 0));
        assert!(damaged.is_dirty_cell(1, 1));
        assert!(!damaged.is_dirty_cell(1, 2));
    }

    #[test]
    fn cursor_move_dirties_previous_and_new_row() {
        let mut tracker = DamageTracker::new(2, 3);
        let frame =
            snapshot(vec![Cell::new(' ', NORMAL_STYLE); 6], 2, 3).with_cursor(cursor_at(0, 0));
        tracker.update(&frame);
        let damage = tracker.update(&frame.with_cursor(cursor_at(2, 1)));
        assert_eq!(damage.dirty_rows().collect::<Vec<_>>(), vec![0, 2]);
    }

    #[test]
    fn resize_and_explicit_marks_force_damage() {
        let mut tracker = DamageTracker::new(1, 1);
        tracker.update(&snapshot(vec![Cell::new('a', NORMAL_STYLE)], 1, 1));

        let wider = snapshot(vec![Cell::new('a', NORMAL_STYLE); 4], 4, 1);
        assert!(tracker.update(&wider).is_full());

        tracker.mark_cell(0, 3);
        let damage = tracker.update(&wider);
        assert!(!damage.is_full());
        assert!(damage.is_dirty_cell(0, 3));
        assert!(!damage.is_dirty_cell(0, 2));
    }
}
