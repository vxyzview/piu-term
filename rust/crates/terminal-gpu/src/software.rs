//! Software fallback: consumes renderer batches into an RGBA8 framebuffer.

use terminal_font::bitmap5x7;
use terminal_renderer::{Batch, Instance, KIND_GLYPH, KIND_RECT, Rgba};

use crate::GpuError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SoftwareFramebuffer {
    width: u32,
    height: u32,
    /// Straight RGBA, row-major, opaque alpha.
    pixels: Vec<u8>,
}

impl SoftwareFramebuffer {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            pixels: vec![0; width as usize * height as usize * 4],
        }
    }

    pub fn width(&self) -> u32 {
        self.width
    }

    pub fn height(&self) -> u32 {
        self.height
    }

    pub fn as_rgba(&self) -> &[u8] {
        &self.pixels
    }

    pub fn clear(&mut self, color: Rgba) {
        for pixel in self.pixels.as_chunks_mut::<4>().0 {
            pixel.copy_from_slice(&[color.r, color.g, color.b, 255]);
        }
    }

    pub fn pixel(&self, x: u32, y: u32) -> Option<Rgba> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let start = (y as usize * self.width as usize + x as usize) * 4;
        Some(Rgba::new(
            self.pixels[start],
            self.pixels[start + 1],
            self.pixels[start + 2],
            self.pixels[start + 3],
        ))
    }

    fn set_pixel(&mut self, x: u32, y: u32, color: Rgba) {
        if x >= self.width || y >= self.height {
            return;
        }
        let start = (y as usize * self.width as usize + x as usize) * 4;
        let inverse = 255 - u32::from(color.a);
        for (channel, value) in [color.r, color.g, color.b].into_iter().enumerate() {
            let blended = u32::from(value) * u32::from(color.a)
                + u32::from(self.pixels[start + channel]) * inverse;
            self.pixels[start + channel] = (blended / 255) as u8;
        }
        self.pixels[start + 3] = 255;
    }

    fn fill_rect(&mut self, rect: [f32; 4], color: Rgba) {
        let [x, y, width, height] = rect;
        if width <= 0.0 || height <= 0.0 {
            return;
        }
        let left = x.floor().max(0.0) as u32;
        let top = y.floor().max(0.0) as u32;
        let right = (x + width).ceil().min(self.width as f32) as u32;
        let bottom = (y + height).ceil().min(self.height as f32) as u32;
        for row in top..bottom {
            for column in left..right {
                self.set_pixel(column, row, color);
            }
        }
    }
}

#[derive(Debug)]
pub struct SoftwareExecutor {
    framebuffer: SoftwareFramebuffer,
}

impl SoftwareExecutor {
    pub fn new(width: u32, height: u32) -> Self {
        Self {
            framebuffer: SoftwareFramebuffer::new(width, height),
        }
    }

    pub fn framebuffer(&self) -> &SoftwareFramebuffer {
        &self.framebuffer
    }

    pub fn framebuffer_mut(&mut self) -> &mut SoftwareFramebuffer {
        &mut self.framebuffer
    }

    /// Draw every instance in the batch. Glyphs use the 5x7 test bitmap from
    /// `terminal-font`; unsupported codepoints become solid placeholder cells
    /// so layout is still visible.
    pub fn execute(&mut self, batch: &Batch) -> Result<(), GpuError> {
        for instance in &batch.instances {
            match instance.kind {
                KIND_RECT => self.framebuffer.fill_rect(instance.rect, instance.color),
                KIND_GLYPH => self.draw_glyph(instance),
                _ => return Err(GpuError::Unsupported("instance kind")),
            }
        }
        Ok(())
    }

    fn draw_glyph(&mut self, instance: &Instance) {
        let Some(rows) = bitmap5x7(instance.codepoint) else {
            self.framebuffer.fill_rect(instance.rect, instance.color);
            return;
        };
        let [x, y, width, height] = instance.rect;
        let cell_w = width.max(0.0) as i32;
        let cell_h = height.max(0.0) as i32;
        if cell_w == 0 || cell_h == 0 {
            return;
        }
        for (row, bits) in rows.iter().enumerate() {
            for column in 0..5 {
                if bits & (1 << (4 - column)) == 0 {
                    continue;
                }
                let left = x as i32 + column * cell_w / 5;
                let right = x as i32 + (column + 1) * cell_w / 5;
                let top = y as i32 + row as i32 * cell_h / 7;
                let bottom = y as i32 + (row as i32 + 1) * cell_h / 7;
                if right > left && bottom > top {
                    self.framebuffer.fill_rect(
                        [
                            left as f32,
                            top as f32,
                            (right - left) as f32,
                            (bottom - top) as f32,
                        ],
                        instance.color,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use terminal_render_data::{
        Cell, CursorState, Damage as SnapshotDamage, RenderSnapshot, encode_style,
    };
    use terminal_renderer::{Batch, GridMetrics, Instance, render_frame};

    fn snapshot() -> RenderSnapshot {
        let red = encode_style(15, 1, 0);
        let blue = encode_style(15, 4, 0);
        RenderSnapshot::new(2, 1, vec![Cell::new('A', red), Cell::new('B', blue)])
            .with_damage(SnapshotDamage::all(1))
            .with_cursor(CursorState {
                pos: terminal_render_data::CellPos { row: 0, col: 0 },
                visible: false,
                shape: terminal_render_data::CursorShape::Block,
            })
    }

    #[test]
    fn renders_sample_cells_into_rgba_framebuffer() {
        let metrics = GridMetrics {
            cell_width: 5.0,
            cell_height: 7.0,
            ..GridMetrics::default()
        };
        let mut tracker = terminal_renderer::DamageTracker::new(2, 1);
        let frame = render_frame(&mut tracker, &snapshot(), &metrics);
        assert_eq!(frame.batch.instance_count(), 4);

        let mut executor = SoftwareExecutor::new(10, 7);
        executor.execute(&frame.batch).unwrap();
        let buffer = executor.framebuffer();

        assert_eq!(buffer.as_rgba().len(), 10 * 7 * 4);
        assert_eq!(buffer.pixel(0, 0), Some(Rgba::new(170, 0, 0, 255)));
        assert_eq!(buffer.pixel(9, 0), Some(Rgba::new(0, 0, 170, 255)));

        let white = (0..10)
            .flat_map(|x| (0..7).map(move |y| (x, y)))
            .filter(|(x, y)| buffer.pixel(*x, *y) == Some(Rgba::new(255, 255, 255, 255)))
            .count();
        assert!(white > 0, "the glyph bitmaps must produce visible pixels");
    }

    #[test]
    fn unsupported_codepoint_falls_back_to_solid_cell() {
        let mut executor = SoftwareExecutor::new(5, 7);
        let batch = Batch {
            vertices: Vec::new(),
            instances: vec![Instance {
                kind: KIND_GLYPH,
                rect: [0.0, 0.0, 5.0, 7.0],
                color: Rgba::new(10, 20, 30, 255),
                glyph: 0,
                codepoint: 0x4e00,
            }],
        };
        executor.execute(&batch).unwrap();
        let buffer = executor.framebuffer();
        assert_eq!(buffer.pixel(2, 3), Some(Rgba::new(10, 20, 30, 255)));
    }

    #[test]
    fn rejects_unknown_instance_kind() {
        let batch = Batch {
            vertices: Vec::new(),
            instances: vec![Instance {
                kind: 99,
                rect: [0.0, 0.0, 1.0, 1.0],
                color: Rgba::new(0, 0, 0, 255),
                glyph: 0,
                codepoint: 0,
            }],
        };
        assert!(matches!(
            SoftwareExecutor::new(1, 1).execute(&batch),
            Err(GpuError::Unsupported(_))
        ));
    }
}
