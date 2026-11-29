//! Backend-neutral resource identifiers and render pipeline description.

macro_rules! resource_id {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name(pub u64);

        impl $name {
            pub fn get(self) -> u64 {
                self.0
            }
        }
    };
}

resource_id!(PipelineId);
resource_id!(BufferId);
resource_id!(TextureId);
resource_id!(SamplerId);
resource_id!(FramebufferId);

#[derive(Clone, Debug, Default)]
pub struct IdAllocator {
    next: u64,
}

impl IdAllocator {
    pub fn allocate(&mut self) -> u64 {
        let id = self.next;
        self.next += 1;
        id
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlendMode {
    Opaque,
    AlphaBlend,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RenderPipeline {
    pub id: PipelineId,
    pub vertex_buffer: BufferId,
    pub instance_buffer: BufferId,
    pub atlas: TextureId,
    pub sampler: SamplerId,
    /// `None` renders to the surface, `Some` to an offscreen target.
    pub target: Option<FramebufferId>,
    pub blend: BlendMode,
}

impl RenderPipeline {
    pub fn new(ids: &mut IdAllocator, atlas: TextureId, sampler: SamplerId) -> Self {
        Self {
            id: PipelineId(ids.allocate()),
            vertex_buffer: BufferId(ids.allocate()),
            instance_buffer: BufferId(ids.allocate()),
            atlas,
            sampler,
            target: None,
            blend: BlendMode::AlphaBlend,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_resources_get_unique_ids() {
        let mut ids = IdAllocator::default();
        let atlas = TextureId(ids.allocate());
        let sampler = SamplerId(ids.allocate());
        let first = RenderPipeline::new(&mut ids, atlas, sampler);
        let second = RenderPipeline::new(&mut ids, atlas, sampler);
        assert_ne!(first.id, second.id);
        assert_ne!(first.vertex_buffer, second.vertex_buffer);
        assert_ne!(first.instance_buffer, second.instance_buffer);
        assert_eq!(first.blend, BlendMode::AlphaBlend);
    }
}
