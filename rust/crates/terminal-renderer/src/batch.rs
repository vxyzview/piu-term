//! Flattens a scene into one shared quad plus instanced draw commands.

use terminal_render_data::Rgba;

use crate::scene::Scene;

pub const KIND_RECT: u32 = 0;
pub const KIND_GLYPH: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Vertex {
    pub x: f32,
    pub y: f32,
    pub u: f32,
    pub v: f32,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Instance {
    pub kind: u32,
    /// `[x, y, width, height]` in pixels.
    pub rect: [f32; 4],
    pub color: Rgba,
    /// Atlas slot. Zero until the glyph cache assigns one; the codepoint is
    /// carried alongside so the software backend can draw without an atlas.
    pub glyph: u32,
    pub codepoint: u32,
}

#[derive(Clone, Debug, PartialEq, Default)]
pub struct Batch {
    pub vertices: Vec<Vertex>,
    pub instances: Vec<Instance>,
}

impl Batch {
    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    pub fn instance_count(&self) -> usize {
        self.instances.len()
    }
}

/// One unit quad shared by every instance. Backends instance it with the
/// per-instance rectangle; UVs are filled by the font atlas stage.
pub const UNIT_QUAD: [Vertex; 4] = [
    Vertex {
        x: 0.0,
        y: 0.0,
        u: 0.0,
        v: 0.0,
    },
    Vertex {
        x: 1.0,
        y: 0.0,
        u: 1.0,
        v: 0.0,
    },
    Vertex {
        x: 1.0,
        y: 1.0,
        u: 1.0,
        v: 1.0,
    },
    Vertex {
        x: 0.0,
        y: 1.0,
        u: 0.0,
        v: 1.0,
    },
];

pub fn batch_scene(scene: &Scene) -> Batch {
    let mut batch = Batch::default();
    for rect in &scene.rects {
        batch.instances.push(Instance {
            kind: KIND_RECT,
            rect: rect.rect,
            color: rect.color,
            glyph: 0,
            codepoint: 0,
        });
    }
    for run in &scene.glyph_runs {
        for glyph in &run.glyphs {
            batch.instances.push(Instance {
                kind: KIND_GLYPH,
                rect: [glyph.x, glyph.y, glyph.width, glyph.height],
                color: glyph.color,
                glyph: 0,
                codepoint: glyph.codepoint,
            });
        }
    }
    if let Some(cursor) = &scene.cursor {
        batch.instances.push(Instance {
            kind: KIND_RECT,
            rect: cursor.rect,
            color: cursor.color,
            glyph: 0,
            codepoint: 0,
        });
    }
    if !batch.instances.is_empty() {
        batch.vertices.extend_from_slice(&UNIT_QUAD);
    }
    batch
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scene::{CursorPrimitive, GlyphPrimitive, GlyphRun, RectPrimitive};
    use terminal_render_data::CursorShape;

    #[test]
    fn batches_each_primitive_once_over_a_shared_quad() {
        let scene = Scene {
            rects: vec![RectPrimitive {
                rect: [0.0, 0.0, 8.0, 16.0],
                color: Rgba::new(1, 2, 3, 255),
                layer: 0,
            }],
            glyph_runs: vec![GlyphRun {
                glyphs: vec![
                    GlyphPrimitive {
                        codepoint: u32::from('A'),
                        x: 0.0,
                        y: 0.0,
                        width: 8.0,
                        height: 16.0,
                        color: Rgba::new(255, 255, 255, 255),
                        effects: 0,
                    },
                    GlyphPrimitive {
                        codepoint: u32::from('B'),
                        x: 8.0,
                        y: 0.0,
                        width: 8.0,
                        height: 16.0,
                        color: Rgba::new(255, 255, 255, 255),
                        effects: 0,
                    },
                ],
            }],
            cursor: Some(CursorPrimitive {
                rect: [0.0, 0.0, 8.0, 16.0],
                shape: CursorShape::Block,
                color: Rgba::new(205, 205, 205, 255),
            }),
        };

        let batch = batch_scene(&scene);
        assert_eq!(batch.vertices.len(), 4);
        assert_eq!(batch.instance_count(), 4);
        assert_eq!(batch.instances[0].kind, KIND_RECT);
        assert_eq!(batch.instances[1].kind, KIND_GLYPH);
        assert_eq!(batch.instances[1].codepoint, u32::from('A'));
        assert_eq!(batch.instances[2].codepoint, u32::from('B'));
        assert_eq!(batch.instances[3].kind, KIND_RECT);
    }

    #[test]
    fn empty_scene_has_no_vertices_or_instances() {
        let batch = batch_scene(&Scene::default());
        assert!(batch.is_empty());
        assert!(batch.vertices.is_empty());
    }
}
