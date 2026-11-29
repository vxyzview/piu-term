//! Glyph rasterization abstraction and a small deterministic test rasterizer.
//!
//! Real font shaping and rasterization (FreeType, CoreText, Skia, or a
//! platform text API) is intentionally not implemented here. The bitmap font
//! below exists so atlas and software-backend logic can be tested on the host.

use crate::key::GlyphKey;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlyphMetrics {
    pub advance: f32,
    pub bearing_x: f32,
    pub bearing_y: f32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct RasterizedGlyph {
    pub metrics: GlyphMetrics,
    /// Straight RGBA, `width * height * 4` bytes.
    pub rgba: Vec<u8>,
}

pub trait GlyphRasterizer {
    /// `None` means the font has no coverage for this key.
    fn rasterize(&mut self, key: GlyphKey) -> Option<RasterizedGlyph>;

    fn metrics(&self, key: GlyphKey) -> GlyphMetrics;
}

/// 5x7 bitmaps for ASCII. Lowercase reuses uppercase outlines: this is a test
/// fixture, not a usable text renderer.
pub fn bitmap5x7(codepoint: u32) -> Option<[u8; 7]> {
    let character = char::from_u32(codepoint)?;
    if !character.is_ascii() {
        return None;
    }
    let upper = character.to_ascii_uppercase() as u8;
    let rows = match upper {
        b' ' => [0; 7],
        b'A' => [0x0e, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        b'B' => [0x1e, 0x11, 0x11, 0x1e, 0x11, 0x11, 0x1e],
        b'C' => [0x0e, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0e],
        b'D' => [0x1e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x1e],
        b'E' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x1f],
        b'F' => [0x1f, 0x10, 0x10, 0x1e, 0x10, 0x10, 0x10],
        b'G' => [0x0e, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0f],
        b'H' => [0x11, 0x11, 0x11, 0x1f, 0x11, 0x11, 0x11],
        b'I' => [0x0e, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0e],
        b'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0c],
        b'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        b'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1f],
        b'M' => [0x11, 0x1b, 0x15, 0x15, 0x11, 0x11, 0x11],
        b'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        b'O' => [0x0e, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        b'P' => [0x1e, 0x11, 0x11, 0x1e, 0x10, 0x10, 0x10],
        b'Q' => [0x0e, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0d],
        b'R' => [0x1e, 0x11, 0x11, 0x1e, 0x14, 0x12, 0x11],
        b'S' => [0x0f, 0x10, 0x10, 0x0e, 0x01, 0x01, 0x1e],
        b'T' => [0x1f, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        b'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0e],
        b'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0a, 0x04],
        b'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1b, 0x11],
        b'X' => [0x11, 0x11, 0x0a, 0x04, 0x0a, 0x11, 0x11],
        b'Y' => [0x11, 0x11, 0x0a, 0x04, 0x04, 0x04, 0x04],
        b'Z' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1f],
        b'0' => [0x0e, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0e],
        b'1' => [0x04, 0x0c, 0x04, 0x04, 0x04, 0x04, 0x0e],
        b'2' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1f],
        b'3' => [0x1e, 0x01, 0x01, 0x0e, 0x01, 0x01, 0x1e],
        b'4' => [0x02, 0x06, 0x0a, 0x12, 0x1f, 0x02, 0x02],
        b'5' => [0x1f, 0x10, 0x10, 0x1e, 0x01, 0x01, 0x1e],
        b'6' => [0x0e, 0x10, 0x10, 0x1e, 0x11, 0x11, 0x0e],
        b'7' => [0x1f, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        b'8' => [0x0e, 0x11, 0x11, 0x0e, 0x11, 0x11, 0x0e],
        b'9' => [0x0e, 0x11, 0x11, 0x0f, 0x01, 0x01, 0x0e],
        b'.' => [0, 0, 0, 0, 0, 0x0c, 0x0c],
        b':' => [0, 0x0c, 0x0c, 0, 0x0c, 0x0c, 0],
        b'-' => [0, 0, 0, 0x1f, 0, 0, 0],
        b'_' => [0, 0, 0, 0, 0, 0, 0x1f],
        b'#' => [0x0a, 0x0a, 0x1f, 0x0a, 0x1f, 0x0a, 0x0a],
        b'?' => [0x0e, 0x11, 0x01, 0x02, 0x04, 0, 0x04],
        b'!' => [0x04, 0x04, 0x04, 0x04, 0x04, 0, 0x04],
        b'+' => [0, 0x04, 0x04, 0x1f, 0x04, 0x04, 0],
        b'/' => [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10],
        b'*' => [0, 0x15, 0x0e, 0x1f, 0x0e, 0x15, 0],
        _ => return None,
    };
    Some(rows)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Bitmap5x7Rasterizer;

impl GlyphRasterizer for Bitmap5x7Rasterizer {
    fn rasterize(&mut self, key: GlyphKey) -> Option<RasterizedGlyph> {
        let rows = bitmap5x7(key.codepoint)?;
        let mut rgba = vec![0u8; 5 * 7 * 4];
        for (y, row) in rows.iter().enumerate() {
            for bit in 0..5 {
                if row & (1 << (4 - bit)) != 0 {
                    let offset = (y * 5 + bit) * 4;
                    rgba[offset..offset + 4].copy_from_slice(&[255, 255, 255, 255]);
                }
            }
        }
        Some(RasterizedGlyph {
            metrics: self.metrics(key),
            rgba,
        })
    }

    fn metrics(&self, _key: GlyphKey) -> GlyphMetrics {
        GlyphMetrics {
            advance: 6.0,
            bearing_x: 0.0,
            bearing_y: 0.0,
            width: 5,
            height: 7,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::{FontKey, FontStyle, FontWeight};

    fn key(codepoint: u32) -> GlyphKey {
        GlyphKey::new(
            FontKey::new("test", 12, FontWeight::Normal, FontStyle::Normal).id(),
            codepoint,
        )
    }

    #[test]
    fn rasterizes_ascii_and_maps_lowercase_to_uppercase() {
        let mut rasterizer = Bitmap5x7Rasterizer;
        let upper = rasterizer.rasterize(key(u32::from('A'))).unwrap();
        let lower = rasterizer.rasterize(key(u32::from('a'))).unwrap();
        assert_eq!(upper, lower);
        assert_eq!(upper.rgba.len(), 5 * 7 * 4);
        assert!(upper.rgba.contains(&255));
        assert_eq!(upper.metrics.advance, 6.0);
        assert_eq!(upper.metrics.width, 5);
    }

    #[test]
    fn blank_glyph_has_no_coverage_pixels() {
        let mut rasterizer = Bitmap5x7Rasterizer;
        let space = rasterizer.rasterize(key(u32::from(' '))).unwrap();
        assert!(space.rgba.iter().all(|byte| *byte == 0));
        assert!(rasterizer.rasterize(key(0x4e00)).is_none());
    }
}
