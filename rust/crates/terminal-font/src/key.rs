//! Stable font and glyph identities for cache keys.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FontId(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontWeight {
    Normal,
    Bold,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FontStyle {
    Normal,
    Italic,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FontKey {
    pub family: String,
    pub size_px: u32,
    pub weight: FontWeight,
    pub style: FontStyle,
}

impl FontKey {
    pub fn new(
        family: impl Into<String>,
        size_px: u32,
        weight: FontWeight,
        style: FontStyle,
    ) -> Self {
        Self {
            family: family.into(),
            size_px,
            weight,
            style,
        }
    }

    /// FNV-1a over the identity fields. Stable across runs and processes, so
    /// it can be persisted alongside cached atlas pages.
    pub fn id(&self) -> FontId {
        let mut hash = 0xcbf2_9ce4_8422_2325u64;
        for byte in self.family.as_bytes() {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
        for value in [
            u64::from(self.size_px),
            match self.weight {
                FontWeight::Normal => 400,
                FontWeight::Bold => 700,
            },
            match self.style {
                FontStyle::Normal => 0,
                FontStyle::Italic => 1,
            },
        ] {
            hash = (hash ^ value).wrapping_mul(0x0100_0000_01b3);
        }
        FontId(hash)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GlyphKey {
    pub font_id: FontId,
    pub codepoint: u32,
    /// Subpixel offsets in 1/64 px, used by some rasterizers.
    pub subpixel_x: u8,
    pub subpixel_y: u8,
}

impl GlyphKey {
    pub fn new(font_id: FontId, codepoint: u32) -> Self {
        Self {
            font_id,
            codepoint,
            subpixel_x: 0,
            subpixel_y: 0,
        }
    }

    pub fn with_subpixel(mut self, x: u8, y: u8) -> Self {
        self.subpixel_x = x;
        self.subpixel_y = y;
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn font_id_is_stable_and_distinguishes_identity() {
        let font = FontKey::new("monospace", 14, FontWeight::Normal, FontStyle::Normal);
        assert_eq!(font.id(), font.clone().id());
        assert_ne!(
            font.id(),
            FontKey::new("serif", 14, FontWeight::Normal, FontStyle::Normal).id()
        );
        assert_ne!(
            font.id(),
            FontKey::new("monospace", 15, FontWeight::Normal, FontStyle::Normal).id()
        );
        assert_ne!(
            font.id(),
            FontKey::new("monospace", 14, FontWeight::Bold, FontStyle::Normal).id()
        );
    }

    #[test]
    fn glyph_keys_include_subpixel_position() {
        let font = FontKey::new("mono", 12, FontWeight::Normal, FontStyle::Normal).id();
        assert_ne!(
            GlyphKey::new(font, 65),
            GlyphKey::new(font, 65).with_subpixel(32, 0)
        );
    }
}
