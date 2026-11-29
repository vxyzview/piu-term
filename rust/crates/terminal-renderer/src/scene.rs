//! Turns a damaged snapshot into drawing primitives, still backend-independent.

use terminal_render_data::{
    Color, CursorShape, EFFECT_HIDDEN, EFFECT_REVERSE, EFFECT_STRIKE, EFFECT_UNDERLINE,
    RenderSnapshot, Rgba,
};

use crate::damage::FrameDamage;

/// Geometry in pixels. These are inputs from the font/layout layer, not measurements.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GridMetrics {
    pub cell_width: f32,
    pub cell_height: f32,
    pub underline_thickness: f32,
    pub cursor_bar_width: f32,
}

impl Default for GridMetrics {
    fn default() -> Self {
        Self {
            cell_width: 8.0,
            cell_height: 16.0,
            underline_thickness: 1.0,
            cursor_bar_width: 2.0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct RectPrimitive {
    /// `[x, y, width, height]` in pixels.
    pub rect: [f32; 4],
    pub color: Rgba,
    /// 0 = cell background, 1 = decorations, 2 = selection overlay.
    pub layer: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlyphPrimitive {
    pub codepoint: u32,
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    pub color: Rgba,
    pub effects: u16,
}

#[derive(Clone, Debug, PartialEq)]
pub struct GlyphRun {
    /// Consecutive glyphs sharing one foreground color.
    pub glyphs: Vec<GlyphPrimitive>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CursorPrimitive {
    pub rect: [f32; 4],
    pub shape: CursorShape,
    pub color: Rgba,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Scene {
    pub rects: Vec<RectPrimitive>,
    pub glyph_runs: Vec<GlyphRun>,
    pub cursor: Option<CursorPrimitive>,
}

impl Scene {
    pub fn is_empty(&self) -> bool {
        self.rects.is_empty() && self.glyph_runs.is_empty() && self.cursor.is_none()
    }

    pub fn glyph_count(&self) -> usize {
        self.glyph_runs.iter().map(|run| run.glyphs.len()).sum()
    }
}

const ANSI16: [Rgba; 16] = [
    Rgba::new(0, 0, 0, 255),
    Rgba::new(170, 0, 0, 255),
    Rgba::new(0, 170, 0, 255),
    Rgba::new(170, 170, 0, 255),
    Rgba::new(0, 0, 170, 255),
    Rgba::new(170, 0, 170, 255),
    Rgba::new(0, 170, 170, 255),
    Rgba::new(205, 205, 205, 255),
    Rgba::new(85, 85, 85, 255),
    Rgba::new(255, 85, 85, 255),
    Rgba::new(85, 255, 85, 255),
    Rgba::new(255, 255, 85, 255),
    Rgba::new(85, 85, 255, 255),
    Rgba::new(255, 85, 255, 255),
    Rgba::new(85, 255, 255, 255),
    Rgba::new(255, 255, 255, 255),
];

fn cube_level(value: u16) -> u8 {
    if value == 0 {
        0
    } else {
        (55 + 40 * value) as u8
    }
}

/// Map a terminal palette entry to a display RGBA value.
pub fn resolve_color(color: Color) -> Rgba {
    match color {
        Color::DefaultForeground => Rgba::new(205, 205, 205, 255),
        Color::DefaultBackground => Rgba::new(0, 0, 0, 255),
        Color::Rgb(r, g, b) => Rgba::new(r, g, b, 255),
        Color::Indexed(index) => match index {
            0..=15 => ANSI16[index as usize],
            16..=231 => {
                let cube = index - 16;
                Rgba::new(
                    cube_level(cube / 36),
                    cube_level((cube % 36) / 6),
                    cube_level(cube % 6),
                    255,
                )
            }
            232..=255 => {
                let level = (8 + (index - 232) * 10) as u8;
                Rgba::new(level, level, level, 255)
            }
            _ => Rgba::new(205, 205, 205, 255),
        },
    }
}

/// Generate primitives only for dirty rows, merging adjacent same-color
/// backgrounds and consecutive same-color glyphs.
pub fn build_scene(
    snapshot: &RenderSnapshot,
    damage: &FrameDamage,
    metrics: &GridMetrics,
) -> Scene {
    let mut scene = Scene::default();
    let cell_w = metrics.cell_width;
    let cell_h = metrics.cell_height;

    for row in 0..snapshot.rows {
        if !damage.is_dirty_row(row) {
            continue;
        }
        let y = row as f32 * cell_h;
        let mut background_run: Option<(usize, Rgba)> = None;
        let mut glyph_run_color: Option<Rgba> = None;

        for col in 0..snapshot.cols {
            let cell = snapshot
                .cell(row, col)
                .expect("snapshot dimensions cover every cell");
            let decoded = cell.decoded_style();
            let (foreground, background) = if decoded.has(EFFECT_REVERSE) {
                (
                    resolve_color(decoded.background),
                    resolve_color(decoded.foreground),
                )
            } else {
                (
                    resolve_color(decoded.foreground),
                    resolve_color(decoded.background),
                )
            };

            match background_run {
                Some((_, color)) if color == background => {}
                Some((start, color)) => {
                    scene.rects.push(RectPrimitive {
                        rect: [
                            start as f32 * cell_w,
                            y,
                            (col - start) as f32 * cell_w,
                            cell_h,
                        ],
                        color,
                        layer: 0,
                    });
                    background_run = Some((col, background));
                }
                None => background_run = Some((col, background)),
            }

            if decoded.has(EFFECT_HIDDEN) || cell.glyph == '\0' || cell.width == 0 {
                continue;
            }
            let glyph = GlyphPrimitive {
                codepoint: u32::from(cell.glyph),
                x: col as f32 * cell_w,
                y,
                width: cell_w * f32::from(cell.width),
                height: cell_h,
                color: foreground,
                effects: decoded.effects,
            };
            match glyph_run_color {
                Some(color) if color == foreground => scene
                    .glyph_runs
                    .last_mut()
                    .expect("glyph run exists when color is set")
                    .glyphs
                    .push(glyph),
                _ => {
                    scene.glyph_runs.push(GlyphRun {
                        glyphs: vec![glyph],
                    });
                    glyph_run_color = Some(foreground);
                }
            }

            if decoded.has(EFFECT_UNDERLINE) {
                scene.rects.push(RectPrimitive {
                    rect: [
                        col as f32 * cell_w,
                        y + cell_h - metrics.underline_thickness,
                        cell_w,
                        metrics.underline_thickness,
                    ],
                    color: foreground,
                    layer: 1,
                });
            }
            if decoded.has(EFFECT_STRIKE) {
                scene.rects.push(RectPrimitive {
                    rect: [
                        col as f32 * cell_w,
                        y + cell_h / 2.0,
                        cell_w,
                        metrics.underline_thickness,
                    ],
                    color: foreground,
                    layer: 1,
                });
            }
        }
        if let Some((start, color)) = background_run {
            scene.rects.push(RectPrimitive {
                rect: [
                    start as f32 * cell_w,
                    y,
                    (snapshot.cols - start) as f32 * cell_w,
                    cell_h,
                ],
                color,
                layer: 0,
            });
        }
    }

    let selection_color = Rgba::new(80, 120, 200, 96);
    for range in &snapshot.selection {
        let (start, end) = range.normalized();
        for row in start.row..=end.row.min(snapshot.rows.saturating_sub(1)) {
            if !damage.is_dirty_row(row) || start.row >= snapshot.rows {
                continue;
            }
            let from = if row == start.row { start.col } else { 0 }.min(snapshot.cols);
            let to = if row == end.row {
                end.col + 1
            } else {
                snapshot.cols
            }
            .min(snapshot.cols);
            if to > from {
                scene.rects.push(RectPrimitive {
                    rect: [
                        from as f32 * cell_w,
                        row as f32 * cell_h,
                        (to - from) as f32 * cell_w,
                        cell_h,
                    ],
                    color: selection_color,
                    layer: 2,
                });
            }
        }
    }

    let cursor = snapshot.cursor;
    if cursor.visible && damage.is_dirty_row(cursor.pos.row) {
        let x = cursor.pos.col as f32 * cell_w;
        let y = cursor.pos.row as f32 * cell_h;
        let rect = match cursor.shape {
            CursorShape::Block => [x, y, cell_w, cell_h],
            CursorShape::Bar => [x, y, metrics.cursor_bar_width, cell_h],
            CursorShape::Underline => [
                x,
                y + cell_h - metrics.underline_thickness,
                cell_w,
                metrics.underline_thickness,
            ],
        };
        scene.cursor = Some(CursorPrimitive {
            rect,
            shape: cursor.shape,
            color: Rgba::new(205, 205, 205, 255),
        });
    }

    scene
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::damage::DamageTracker;
    use terminal_render_data::{
        Cell, CellPos, CursorShape, CursorState, Damage as SnapshotDamage, EFFECT_BOLD,
        NORMAL_STYLE,
    };

    fn frame(cols: usize, rows: usize) -> RenderSnapshot {
        RenderSnapshot::new(cols, rows, vec![Cell::new('a', NORMAL_STYLE); cols * rows])
            .with_damage(SnapshotDamage::none(rows))
    }

    #[test]
    fn emits_merged_backgrounds_glyph_runs_and_decorations() {
        let frame = frame(3, 1);
        let damage = DamageTracker::new(3, 1).update(&frame);
        let scene = build_scene(&frame, &damage, &GridMetrics::default());

        // One merged background rect, one run of three same-color glyphs.
        assert_eq!(scene.rects.len(), 1);
        assert_eq!(scene.rects[0].rect, [0.0, 0.0, 24.0, 16.0]);
        assert_eq!(scene.glyph_runs.len(), 1);
        assert_eq!(scene.glyph_count(), 3);
    }

    #[test]
    fn effects_produce_decoration_rects_and_reverse_swaps_colors() {
        let style = terminal_render_data::encode_style(
            1,
            3,
            EFFECT_BOLD | EFFECT_UNDERLINE | EFFECT_REVERSE,
        );
        let frame = RenderSnapshot::new(1, 1, vec![Cell::new('x', style)])
            .with_damage(SnapshotDamage::none(1));
        let damage = DamageTracker::new(1, 1).update(&frame);
        let scene = build_scene(&frame, &damage, &GridMetrics::default());

        let background = scene.rects.iter().find(|rect| rect.layer == 0).unwrap();
        let decoration = scene.rects.iter().find(|rect| rect.layer == 1).unwrap();
        assert_eq!(background.color, resolve_color(Color::Indexed(1)));
        assert_eq!(decoration.color, resolve_color(Color::Indexed(3)));
        assert_eq!(
            scene.glyph_runs[0].glyphs[0].color,
            resolve_color(Color::Indexed(3))
        );
    }

    #[test]
    fn clean_frame_produces_no_primitives() {
        let frame = frame(2, 1);
        let mut tracker = DamageTracker::new(2, 1);
        tracker.update(&frame);
        let damage = tracker.update(&frame);
        assert!(build_scene(&frame, &damage, &GridMetrics::default()).is_empty());
    }

    #[test]
    fn selection_and_cursor_are_emitted_for_dirty_rows() {
        let frame = frame(4, 2)
            .with_selection(vec![terminal_render_data::SelectionRange {
                start: CellPos { row: 0, col: 1 },
                end: CellPos { row: 0, col: 2 },
            }])
            .with_cursor(CursorState {
                pos: CellPos { row: 1, col: 0 },
                visible: true,
                shape: CursorShape::Bar,
            });
        let damage = DamageTracker::new(4, 2).update(&frame);
        let scene = build_scene(&frame, &damage, &GridMetrics::default());

        assert!(scene.rects.iter().any(|rect| rect.layer == 2));
        let cursor = scene.cursor.expect("cursor is visible");
        assert_eq!(cursor.rect, [0.0, 16.0, 2.0, 16.0]);
        assert_eq!(cursor.shape, CursorShape::Bar);
    }
}
