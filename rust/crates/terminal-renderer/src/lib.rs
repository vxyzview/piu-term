//! Host-testable terminal rendering core: damage, scene, batching, profiling.
//!
//! This crate has no graphics API dependency. It produces [`Batch`] values that
//! a backend (see `terminal-gpu`) turns into draw calls.

mod batch;
mod damage;
mod profile;
mod scene;

pub use batch::{Batch, Instance, KIND_GLYPH, KIND_RECT, UNIT_QUAD, Vertex, batch_scene};
pub use damage::{DamageTracker, FrameDamage};
pub use profile::{ProfiledFrame, RenderCoalescer, RenderProfile, render_frame};
pub use scene::{
    CursorPrimitive, GlyphPrimitive, GlyphRun, GridMetrics, RectPrimitive, Scene, build_scene,
    resolve_color,
};
pub use terminal_render_data::Rgba;
