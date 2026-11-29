//! GPU backend abstraction and a software fallback executor.
//!
//! No `wgpu`/`glow` dependency: this crate is a host-testable foundation, and
//! picking a real Vulkan/GLES loader requires validating Android API level,
//! native window integration and NDK toolchain support on a device or CI
//! image. Those checks are outside this crate's scope, so the accelerated
//! backends are described as capabilities and resources, not implemented.

mod resource;
mod software;
mod surface;

pub use resource::{
    BlendMode, BufferId, FramebufferId, IdAllocator, PipelineId, RenderPipeline, SamplerId,
    TextureId,
};
pub use software::{SoftwareExecutor, SoftwareFramebuffer};
pub use surface::{Surface, SurfaceEvent, SurfaceState};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    Vulkan,
    Gles3,
    Gles2,
    Software,
}

impl Backend {
    pub fn is_accelerated(self) -> bool {
        !matches!(self, Backend::Software)
    }
}

/// Capabilities the renderer must respect when choosing a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCaps {
    pub backend: Backend,
    pub max_texture_size: u32,
    pub max_texture_array_layers: u32,
    pub max_uniform_buffer_bytes: u32,
    pub supports_instancing: bool,
    pub supports_srgb: bool,
}

impl DeviceCaps {
    /// Conservative limits for the software fallback.
    pub fn software() -> Self {
        Self {
            backend: Backend::Software,
            max_texture_size: 4096,
            max_texture_array_layers: 1,
            max_uniform_buffer_bytes: 64 * 1024,
            supports_instancing: false,
            supports_srgb: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GpuError {
    InvalidTransition {
        from: SurfaceState,
        to: SurfaceEvent,
    },
    SurfaceNotActive,
    Unsupported(&'static str),
    FramebufferSizeMismatch,
}

impl std::fmt::Display for GpuError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidTransition { from, to } => {
                write!(formatter, "invalid surface transition {from:?} -> {to:?}")
            }
            Self::SurfaceNotActive => write!(formatter, "surface is not active"),
            Self::Unsupported(name) => write!(formatter, "unsupported GPU feature: {name}"),
            Self::FramebufferSizeMismatch => write!(formatter, "framebuffer size mismatch"),
        }
    }
}

impl std::error::Error for GpuError {}
