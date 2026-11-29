//! Surface lifecycle state machine shared by all backends.

use crate::GpuError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceState {
    Created,
    Configured,
    Active,
    Suspended,
    Destroyed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SurfaceEvent {
    /// Reconfigure width/height; invalidates surface resources.
    Configure {
        width: u32,
        height: u32,
    },
    Activate,
    Suspend,
    Destroy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Surface {
    state: SurfaceState,
    width: u32,
    height: u32,
    generation: u64,
}

impl Surface {
    pub fn new() -> Self {
        Self {
            state: SurfaceState::Created,
            width: 0,
            height: 0,
            generation: 0,
        }
    }

    pub fn state(&self) -> SurfaceState {
        self.state
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// Incremented on every configure so consumers can drop stale resources.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn transition(&mut self, event: SurfaceEvent) -> Result<(), GpuError> {
        match (self.state, event) {
            (_, SurfaceEvent::Destroy) if self.state != SurfaceState::Destroyed => {
                self.state = SurfaceState::Destroyed;
                Ok(())
            }
            (
                SurfaceState::Created
                | SurfaceState::Configured
                | SurfaceState::Active
                | SurfaceState::Suspended,
                SurfaceEvent::Configure { width, height },
            ) => {
                self.width = width;
                self.height = height;
                self.generation += 1;
                self.state = SurfaceState::Configured;
                Ok(())
            }
            (SurfaceState::Configured | SurfaceState::Suspended, SurfaceEvent::Activate) => {
                self.state = SurfaceState::Active;
                Ok(())
            }
            (SurfaceState::Active, SurfaceEvent::Suspend) => {
                self.state = SurfaceState::Suspended;
                Ok(())
            }
            (from, to) => Err(GpuError::InvalidTransition { from, to }),
        }
    }

    pub fn begin_frame(&self) -> Result<(), GpuError> {
        if self.state == SurfaceState::Active {
            Ok(())
        } else {
            Err(GpuError::SurfaceNotActive)
        }
    }
}

impl Default for Surface {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_created_to_configured_to_active_and_back() {
        let mut surface = Surface::new();
        assert_eq!(surface.state(), SurfaceState::Created);
        surface
            .transition(SurfaceEvent::Configure {
                width: 80,
                height: 24,
            })
            .unwrap();
        assert_eq!(surface.state(), SurfaceState::Configured);
        assert_eq!(surface.size(), (80, 24));
        assert_eq!(surface.generation(), 1);

        surface.transition(SurfaceEvent::Activate).unwrap();
        assert!(surface.begin_frame().is_ok());
        surface.transition(SurfaceEvent::Suspend).unwrap();
        assert_eq!(surface.begin_frame(), Err(GpuError::SurfaceNotActive));
        surface.transition(SurfaceEvent::Activate).unwrap();
        surface
            .transition(SurfaceEvent::Configure {
                width: 100,
                height: 30,
            })
            .unwrap();
        assert_eq!(surface.state(), SurfaceState::Configured);
        assert_eq!(surface.generation(), 2);
    }

    #[test]
    fn rejects_invalid_transitions_and_stays_terminal_after_destroy() {
        let mut surface = Surface::new();
        assert!(matches!(
            surface.transition(SurfaceEvent::Activate),
            Err(GpuError::InvalidTransition { .. })
        ));
        surface
            .transition(SurfaceEvent::Configure {
                width: 1,
                height: 1,
            })
            .unwrap();
        assert!(surface.transition(SurfaceEvent::Suspend).is_err());
        surface.transition(SurfaceEvent::Activate).unwrap();
        surface
            .transition(SurfaceEvent::Configure {
                width: 2,
                height: 2,
            })
            .unwrap();
        assert_eq!(surface.state(), SurfaceState::Configured);
        assert_eq!(surface.generation(), 2);
        surface.transition(SurfaceEvent::Destroy).unwrap();
        assert_eq!(surface.state(), SurfaceState::Destroyed);
        assert!(surface.transition(SurfaceEvent::Activate).is_err());
        assert!(surface.transition(SurfaceEvent::Destroy).is_err());
    }
}
