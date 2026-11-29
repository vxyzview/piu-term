//! Pure-Rust font data model: identity, glyph cache, metrics, fallback.
//!
//! No font file parsing, shaping, or rasterization is performed here beyond
//! the small deterministic bitmap used by tests. Real glyph rasterization must
//! be supplied by a [`GlyphRasterizer`] implementation from the platform layer.

mod atlas;
mod fallback;
mod key;
mod raster;

pub use atlas::{AtlasConfig, AtlasPage, AtlasRect, GlyphCache, GlyphEntry};
pub use fallback::FallbackChain;
pub use key::{FontId, FontKey, FontStyle, FontWeight, GlyphKey};
pub use raster::{Bitmap5x7Rasterizer, GlyphMetrics, GlyphRasterizer, RasterizedGlyph, bitmap5x7};
