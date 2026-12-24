//! Helpers shared by the `pano` integration tests.

use std::ops::{Deref, DerefMut};
use std::process::Child;

/// Kills and reaps a spawned `pano` process on drop, so a failed assertion cannot leave a
/// server running after the test.
pub struct ChildGuard(pub Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Deref for ChildGuard {
    type Target = Child;

    fn deref(&self) -> &Child {
        &self.0
    }
}

impl DerefMut for ChildGuard {
    fn deref_mut(&mut self) -> &mut Child {
        &mut self.0
    }
}
