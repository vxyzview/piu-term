//! Multi-page atlas allocation with shelf packing and LRU glyph eviction.
//!
//! Eviction reclaims cache entries, not atlas pixels: a full page keeps its
//! written bytes until the cache is rebuilt. This keeps allocation O(1) and
//! avoids unsafe aliasing of GPU-visible textures.

use std::collections::{HashMap, VecDeque};

use crate::{
    key::GlyphKey,
    raster::{GlyphMetrics, GlyphRasterizer, RasterizedGlyph},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtlasRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtlasPage {
    pub index: usize,
    pub width: u32,
    pub height: u32,
    shelf_x: u32,
    shelf_y: u32,
    shelf_height: u32,
    pixels: Vec<u8>,
}

impl AtlasPage {
    pub fn new(index: usize, width: u32, height: u32) -> Self {
        Self {
            index,
            width,
            height,
            shelf_x: 0,
            shelf_y: 0,
            shelf_height: 0,
            pixels: vec![0; width as usize * height as usize * 4],
        }
    }

    pub fn try_allocate(&mut self, width: u32, height: u32) -> Option<AtlasRect> {
        if width == 0 || height == 0 || width > self.width || height > self.height {
            return None;
        }
        if self.shelf_x + width > self.width {
            self.shelf_y += self.shelf_height;
            self.shelf_x = 0;
            self.shelf_height = 0;
        }
        if self.shelf_y + height > self.height {
            return None;
        }
        let rect = AtlasRect {
            x: self.shelf_x,
            y: self.shelf_y,
            width,
            height,
        };
        self.shelf_x += width;
        self.shelf_height = self.shelf_height.max(height);
        Some(rect)
    }

    /// Copy straight RGBA bytes into the page. Returns false on bad bounds.
    pub fn write(&mut self, rect: AtlasRect, rgba: &[u8]) -> bool {
        if rect.x + rect.width > self.width || rect.y + rect.height > self.height {
            return false;
        }
        let row_bytes = rect.width as usize * 4;
        if rgba.len() < row_bytes * rect.height as usize {
            return false;
        }
        for row in 0..rect.height as usize {
            let start = (rect.y as usize + row) * self.width as usize * 4 + rect.x as usize * 4;
            let source = row * row_bytes;
            self.pixels[start..start + row_bytes]
                .copy_from_slice(&rgba[source..source + row_bytes]);
        }
        true
    }

    pub fn pixels(&self) -> &[u8] {
        &self.pixels
    }

    pub fn pixel_at(&self, x: u32, y: u32) -> Option<[u8; 4]> {
        if x >= self.width || y >= self.height {
            return None;
        }
        let start = (y as usize * self.width as usize + x as usize) * 4;
        Some([
            self.pixels[start],
            self.pixels[start + 1],
            self.pixels[start + 2],
            self.pixels[start + 3],
        ])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtlasConfig {
    pub page_width: u32,
    pub page_height: u32,
    pub max_pages: usize,
    pub max_glyphs: usize,
}

impl Default for AtlasConfig {
    fn default() -> Self {
        Self {
            page_width: 512,
            page_height: 512,
            max_pages: 4,
            max_glyphs: 4096,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GlyphEntry {
    pub page: usize,
    pub rect: AtlasRect,
    pub metrics: GlyphMetrics,
    /// Bumped whenever the owning page is rebuilt.
    pub generation: u64,
}

#[derive(Debug)]
pub struct GlyphCache {
    config: AtlasConfig,
    pages: Vec<AtlasPage>,
    entries: HashMap<GlyphKey, GlyphEntry>,
    lru: VecDeque<GlyphKey>,
    generation: u64,
    evictions: u64,
}

impl GlyphCache {
    pub fn new(config: AtlasConfig) -> Self {
        Self {
            config,
            pages: Vec::new(),
            entries: HashMap::new(),
            lru: VecDeque::new(),
            generation: 0,
            evictions: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn page_count(&self) -> usize {
        self.pages.len()
    }

    pub fn evictions(&self) -> u64 {
        self.evictions
    }

    pub fn page(&self, index: usize) -> Option<&AtlasPage> {
        self.pages.get(index)
    }

    pub fn get(&self, key: GlyphKey) -> Option<&GlyphEntry> {
        self.entries.get(&key)
    }

    /// Return a cached glyph or rasterize and allocate it, evicting the
    /// least-recently-used entry when the glyph budget is exhausted.
    pub fn get_or_rasterize<R: GlyphRasterizer + ?Sized>(
        &mut self,
        key: GlyphKey,
        rasterizer: &mut R,
    ) -> Option<&GlyphEntry> {
        if self.entries.contains_key(&key) {
            self.lru.retain(|candidate| *candidate != key);
            self.lru.push_back(key);
            return self.entries.get(&key);
        }

        let glyph: RasterizedGlyph = rasterizer.rasterize(key)?;
        if self.entries.len() >= self.config.max_glyphs {
            self.evict_one();
        }
        let width = glyph.metrics.width.max(1);
        let height = glyph.metrics.height.max(1);
        let (page, rect) = self.allocate(width, height)?;
        if !self.pages[page].write(rect, &glyph.rgba) {
            return None;
        }
        let entry = GlyphEntry {
            page,
            rect,
            metrics: glyph.metrics,
            generation: self.generation,
        };
        self.entries.insert(key, entry);
        self.lru.push_back(key);
        self.entries.get(&key)
    }

    fn allocate(&mut self, width: u32, height: u32) -> Option<(usize, AtlasRect)> {
        for (index, page) in self.pages.iter_mut().enumerate() {
            if let Some(rect) = page.try_allocate(width, height) {
                return Some((index, rect));
            }
        }
        if self.pages.len() < self.config.max_pages {
            let index = self.pages.len();
            let mut page = AtlasPage::new(index, self.config.page_width, self.config.page_height);
            let rect = page.try_allocate(width, height)?;
            self.pages.push(page);
            return Some((index, rect));
        }
        None
    }

    fn evict_one(&mut self) {
        if let Some(key) = self.lru.pop_front() {
            self.entries.remove(&key);
            self.evictions += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        key::{FontKey, FontStyle, FontWeight, GlyphKey},
        raster::Bitmap5x7Rasterizer,
    };

    fn key(codepoint: u32) -> GlyphKey {
        GlyphKey::new(
            FontKey::new("test", 12, FontWeight::Normal, FontStyle::Normal).id(),
            codepoint,
        )
    }

    #[test]
    fn page_packs_shelves_and_rejects_oversized_glyphs() {
        let mut page = AtlasPage::new(0, 8, 8);
        let first = page.try_allocate(5, 7).unwrap();
        let second = page.try_allocate(5, 7);
        assert_eq!(
            first,
            AtlasRect {
                x: 0,
                y: 0,
                width: 5,
                height: 7
            }
        );
        assert!(second.is_none(), "second shelf does not fit in 8px height");
        assert!(page.try_allocate(9, 1).is_none());
    }

    #[test]
    fn page_write_is_bounds_checked() {
        let mut page = AtlasPage::new(0, 4, 4);
        let rect = page.try_allocate(2, 2).unwrap();
        assert!(page.write(rect, &[255; 16]));
        assert_eq!(page.pixel_at(1, 1), Some([255, 255, 255, 255]));
        assert!(!page.write(
            AtlasRect {
                x: 3,
                y: 3,
                width: 2,
                height: 2
            },
            &[255; 16]
        ));
    }

    #[test]
    fn cache_hits_misses_and_evicts_least_recently_used() {
        let config = AtlasConfig {
            max_glyphs: 2,
            ..AtlasConfig::default()
        };
        let mut cache = GlyphCache::new(config);
        let mut rasterizer = Bitmap5x7Rasterizer;
        let (a, b, c) = (
            key(u32::from('A')),
            key(u32::from('B')),
            key(u32::from('C')),
        );

        let first = cache.get_or_rasterize(a, &mut rasterizer).unwrap();
        assert_eq!(first.rect.width, 5);
        assert_eq!(cache.len(), 1);
        assert!(cache.get_or_rasterize(a, &mut rasterizer).is_some());
        assert_eq!(cache.evictions(), 0);

        assert!(cache.get_or_rasterize(b, &mut rasterizer).is_some());
        assert!(cache.get_or_rasterize(a, &mut rasterizer).is_some());
        // A was touched most recently, so inserting C evicts B.
        assert!(cache.get_or_rasterize(c, &mut rasterizer).is_some());
        assert_eq!(cache.evictions(), 1);
        assert!(cache.get(a).is_some());
        assert!(cache.get(b).is_none());
        assert!(cache.get(c).is_some());
    }

    #[test]
    fn allocates_additional_pages_until_limit() {
        let config = AtlasConfig {
            page_width: 8,
            page_height: 8,
            max_pages: 2,
            ..AtlasConfig::default()
        };
        let mut cache = GlyphCache::new(config);
        let mut rasterizer = Bitmap5x7Rasterizer;

        assert!(
            cache
                .get_or_rasterize(key(u32::from('A')), &mut rasterizer)
                .is_some()
        );
        assert_eq!(cache.page_count(), 1);
        assert!(
            cache
                .get_or_rasterize(key(u32::from('B')), &mut rasterizer)
                .is_some()
        );
        assert_eq!(cache.page_count(), 2);
        assert!(
            cache
                .get_or_rasterize(key(u32::from('C')), &mut rasterizer)
                .is_none()
        );
    }

    #[test]
    fn unsupported_codepoint_is_not_cached() {
        let mut cache = GlyphCache::new(AtlasConfig::default());
        let mut rasterizer = Bitmap5x7Rasterizer;
        assert!(
            cache
                .get_or_rasterize(key(0x4e00), &mut rasterizer)
                .is_none()
        );
        assert!(cache.is_empty());
    }
}
