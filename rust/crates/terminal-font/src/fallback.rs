//! Ordered fallback font list. Coverage detection and shaping remain external.

use crate::key::FontKey;

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FallbackChain {
    fonts: Vec<FontKey>,
}

impl FallbackChain {
    pub fn new(primary: FontKey) -> Self {
        Self {
            fonts: vec![primary],
        }
    }

    pub fn push(&mut self, font: FontKey) {
        if !self.fonts.contains(&font) {
            self.fonts.push(font);
        }
    }

    pub fn primary(&self) -> Option<&FontKey> {
        self.fonts.first()
    }

    pub fn iter(&self) -> impl Iterator<Item = &FontKey> {
        self.fonts.iter()
    }

    pub fn len(&self) -> usize {
        self.fonts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.fonts.is_empty()
    }
}

impl IntoIterator for FallbackChain {
    type Item = FontKey;
    type IntoIter = std::vec::IntoIter<FontKey>;

    fn into_iter(self) -> Self::IntoIter {
        self.fonts.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::{FontStyle, FontWeight};

    fn font(family: &str) -> FontKey {
        FontKey::new(family, 14, FontWeight::Normal, FontStyle::Normal)
    }

    #[test]
    fn keeps_primary_first_and_deduplicates_entries() {
        let mut chain = FallbackChain::new(font("primary"));
        chain.push(font("fallback"));
        chain.push(font("primary"));
        chain.push(font("fallback"));

        assert_eq!(chain.len(), 2);
        assert_eq!(chain.primary(), Some(&font("primary")));
        assert_eq!(
            chain.iter().cloned().collect::<Vec<_>>(),
            vec![font("primary"), font("fallback")]
        );
        assert_eq!(chain.into_iter().count(), 2);
    }
}
