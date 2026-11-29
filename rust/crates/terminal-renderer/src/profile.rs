//! Measured frame timings and event-driven render request coalescing.

use std::time::{Duration, Instant};

use terminal_render_data::RenderSnapshot;

use crate::{
    batch::{Batch, batch_scene},
    damage::{DamageTracker, FrameDamage},
    scene::{GridMetrics, Scene, build_scene},
};

/// All durations come from `Instant` reads; nothing here is estimated.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenderProfile {
    pub damage: Duration,
    pub scene: Duration,
    pub batching: Duration,
    pub total: Duration,
}

#[derive(Debug)]
pub struct ProfiledFrame {
    pub damage: FrameDamage,
    pub scene: Scene,
    pub batch: Batch,
    pub profile: RenderProfile,
}

/// Standard frame pipeline: diff, build scene, batch, and time each stage.
pub fn render_frame(
    tracker: &mut DamageTracker,
    snapshot: &RenderSnapshot,
    metrics: &GridMetrics,
) -> ProfiledFrame {
    let start = Instant::now();
    let damage = tracker.update(snapshot);
    let after_damage = Instant::now();
    let scene = build_scene(snapshot, &damage, metrics);
    let after_scene = Instant::now();
    let batch = batch_scene(&scene);
    let end = Instant::now();

    ProfiledFrame {
        damage,
        scene,
        batch,
        profile: RenderProfile {
            damage: after_damage.duration_since(start),
            scene: after_scene.duration_since(after_damage),
            batching: end.duration_since(after_scene),
            total: end.duration_since(start),
        },
    }
}

/// Collapses bursts of invalidation events into at most one pending frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RenderCoalescer {
    requested: bool,
    requests: u64,
    frames: u64,
}

impl RenderCoalescer {
    /// Returns true only for the first request after a frame was taken.
    pub fn request_frame(&mut self) -> bool {
        self.requests += 1;
        if self.requested {
            false
        } else {
            self.requested = true;
            true
        }
    }

    /// Returns true if a frame was pending and is now consumed.
    pub fn take(&mut self) -> bool {
        if !self.requested {
            return false;
        }
        self.requested = false;
        self.frames += 1;
        true
    }

    pub fn pending(&self) -> bool {
        self.requested
    }

    pub fn requests(&self) -> u64 {
        self.requests
    }

    pub fn frames(&self) -> u64 {
        self.frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use terminal_render_data::{Cell, NORMAL_STYLE};

    #[test]
    fn measures_real_durations_without_hardcoded_values() {
        let snapshot = RenderSnapshot::new(2, 1, vec![Cell::new('a', NORMAL_STYLE); 2]);
        let mut tracker = DamageTracker::new(2, 1);
        let frame = render_frame(&mut tracker, &snapshot, &GridMetrics::default());

        assert_eq!(frame.batch.instance_count(), 3);
        assert!(frame.profile.total >= frame.profile.damage);
        assert!(frame.profile.total >= frame.profile.scene);
        assert!(frame.profile.total >= frame.profile.batching);
    }

    #[test]
    fn coalesces_requests_until_taken() {
        let mut coalescer = RenderCoalescer::default();
        assert!(coalescer.request_frame());
        for _ in 0..5 {
            assert!(!coalescer.request_frame());
        }
        assert!(coalescer.pending());
        assert_eq!(coalescer.requests(), 6);
        assert!(coalescer.take());
        assert!(!coalescer.take());
        assert_eq!(coalescer.frames(), 1);
        assert!(coalescer.request_frame());
    }
}
