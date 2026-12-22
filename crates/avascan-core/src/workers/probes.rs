//! Runs short queries of announced services in the background, a few at a time.

use super::Ctx;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Most queries at once; announcements beyond this wait for the next one.
const MAX_PROBES: usize = 8;

/// Probes running right now, across all scans.
static PROBES: AtomicUsize = AtomicUsize::new(0);

/// The right to run one probe, given back when dropped.
struct Slot;

impl Slot {
    fn take() -> Option<Self> {
        // Claim first: dropping the claim hands it back when it overshoots,
        // so two callers cannot both take the last slot.
        let claimed = PROBES.fetch_add(1, Ordering::Relaxed);
        let slot = Self;
        (claimed < MAX_PROBES).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        PROBES.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Runs `probe` on its own thread, unless too many are already running.
pub fn in_background(ctx: &Ctx, name: &str, probe: impl FnOnce(&Ctx) + Send + 'static) {
    let Some(slot) = Slot::take() else {
        return;
    };
    ctx.spawn(name, move |ctx| {
        let _slot = slot;
        probe(&ctx);
    });
}
