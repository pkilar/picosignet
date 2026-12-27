//! When the current opener of the serial port lost it.
//!
//! The transport learns of this from a control request or a bus event, both of
//! which can be handled long before the session next looks: a request may take
//! seconds, and a reply blocks on the host. Sampling the DTR level at those
//! points misses a close that was followed by a reopen, so the drop is latched
//! when it is handled and stays until the session takes it.
//!
//! No drop is lost between the two: a handler only ever sets the latch, and
//! [`PortLatch::take_dropped`] reads and clears it in one atomic swap, so every
//! drop is either returned by that swap or still latched for the next one. A
//! caller that takes it and ends the opener without yielding in between
//! therefore ends an opener after every drop, and never twice for one.

use core::sync::atomic::{AtomicBool, Ordering};

/// Latched loss of the serial port, plus the control-line levels behind it.
/// The levels are written from one context only (the control-request handler).
#[derive(Debug, Default)]
pub struct PortLatch {
    /// DTR as of the last `SET_CONTROL_LINE_STATE`.
    dtr: AtomicBool,
    /// RTS as of the last `SET_CONTROL_LINE_STATE`.
    rts: AtomicBool,
    /// DTR has been set at some point, so a clear level means "closed".
    asserted: AtomicBool,
    dropped: AtomicBool,
}

impl PortLatch {
    pub const fn new() -> Self {
        Self {
            dtr: AtomicBool::new(false),
            rts: AtomicBool::new(false),
            asserted: AtomicBool::new(false),
            dropped: AtomicBool::new(false),
        }
    }

    /// Record a `SET_CONTROL_LINE_STATE` request. It is a drop when DTR is
    /// clear, whatever the level was before, and when it repeats a state in
    /// which DTR was already set. A host sends that repeat when the port is
    /// opened (Linux raises DTR and RTS on every open and sends no other
    /// request that leaves both as they were), so the close before it went
    /// unseen: not sent because the tty does not hang up on close, or lost
    /// while a request kept the device busy. A change of RTS with DTR held is
    /// flow control, not a drop.
    pub fn line_state(&self, dtr: bool, rts: bool) {
        let was_dtr = self.dtr.swap(dtr, Ordering::AcqRel);
        let was_rts = self.rts.swap(rts, Ordering::AcqRel);
        if dtr {
            self.asserted.store(true, Ordering::Release);
        }
        if !dtr || (was_dtr && was_rts == rts) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    /// Record a bus reset, suspend, de-configuration or disable. The levels are
    /// left as they were.
    pub fn bus_event(&self) {
        self.dropped.store(true, Ordering::Release);
    }

    /// The current DTR level.
    pub fn open(&self) -> bool {
        self.dtr.load(Ordering::Acquire)
    }

    /// DTR was set and has since been cleared: nobody has the port open, and
    /// bytes still arriving belong to the opener that left. False for a host
    /// that never sets DTR, which is served regardless.
    pub fn closed(&self) -> bool {
        self.asserted.load(Ordering::Acquire) && !self.open()
    }

    /// Return and clear the latch.
    pub fn take_dropped(&self) -> bool {
        self.dropped.swap(false, Ordering::AcqRel)
    }

    /// Whether a drop is latched, without clearing it.
    pub fn dropped(&self) -> bool {
        self.dropped.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A latch whose opener has the port (DTR and RTS raised, as Linux does)
    /// and has seen no drop.
    fn opened() -> PortLatch {
        let p = PortLatch::new();
        p.line_state(true, true);
        assert!(!p.take_dropped());
        p
    }

    #[test]
    fn a_fall_and_rise_between_two_checks_is_seen() {
        let p = opened();
        p.line_state(false, false);
        p.line_state(true, true);
        assert!(p.open());
        assert!(!p.closed());
        assert!(p.dropped());
        assert!(p.take_dropped());
    }

    #[test]
    fn a_rise_alone_is_not_a_drop() {
        for rts in [false, true] {
            let p = PortLatch::new();
            assert!(!p.open() && !p.closed() && !p.dropped());
            p.line_state(true, rts);
            assert!(p.open());
            assert!(!p.take_dropped());
        }
    }

    // Breaks if an open is only noticed when the close before it was: a tty
    // without hang-up-on-close sends no close, and one sent while the device
    // was busy for longer than the host waits is lost.
    #[test]
    fn an_open_over_an_open_port_is_a_drop() {
        for rts in [false, true] {
            let p = PortLatch::new();
            p.line_state(true, rts);
            assert!(!p.take_dropped());
            p.line_state(true, rts);
            assert!(p.open() && !p.closed());
            assert!(p.take_dropped(), "rts {rts}");
            // And again for the opener after that.
            p.line_state(true, rts);
            assert!(p.take_dropped(), "rts {rts}");
        }
    }

    #[test]
    fn an_rts_change_with_dtr_held_is_not_a_drop() {
        let p = opened();
        p.line_state(true, false);
        assert!(!p.dropped());
        p.line_state(true, true);
        assert!(!p.dropped());
        assert!(p.open() && !p.closed());
        // The state it came back to is still an open if it is sent again.
        p.line_state(true, true);
        assert!(p.take_dropped());
    }

    #[test]
    fn a_dtr_clear_request_drops_whatever_the_level_was() {
        let p = PortLatch::new();
        p.line_state(false, false);
        assert!(p.take_dropped());
        p.line_state(false, true);
        assert!(p.take_dropped());
        p.line_state(false, true);
        assert!(p.take_dropped());
    }

    #[test]
    fn events_coalesce_and_take_clears() {
        let p = opened();
        p.line_state(false, false);
        p.bus_event();
        p.line_state(true, true);
        p.line_state(false, false);
        assert!(p.take_dropped());
        assert!(!p.take_dropped());
        assert!(!p.dropped());
    }

    #[test]
    fn peeking_does_not_clear() {
        let p = opened();
        p.bus_event();
        assert!(p.dropped());
        assert!(p.dropped());
        assert!(p.take_dropped());
    }

    #[test]
    fn a_bus_event_drops_but_leaves_the_level() {
        let p = opened();
        p.bus_event();
        assert!(p.open());
        assert!(!p.closed());
        assert!(p.take_dropped());

        let p = opened();
        p.line_state(false, false);
        assert!(p.take_dropped());
        p.bus_event();
        assert!(!p.open());
        assert!(p.closed());
        assert!(p.take_dropped());
    }

    #[test]
    fn a_new_opener_is_not_hit_by_a_taken_drop_and_sees_its_own() {
        let p = opened();
        p.line_state(false, false);
        assert!(p.take_dropped());
        // The reopen after the old opener was ended.
        p.line_state(true, true);
        assert!(!p.dropped());
        assert!(!p.closed());
        // Its own close and reopen.
        p.line_state(false, false);
        p.line_state(true, true);
        assert!(p.take_dropped());
        assert!(!p.take_dropped());
    }

    #[test]
    fn closed_needs_dtr_to_have_been_set() {
        // A host that never sets DTR, whatever it sends and whatever the bus
        // does, is still served.
        let p = PortLatch::new();
        p.line_state(false, false);
        p.line_state(false, true);
        p.bus_event();
        assert!(!p.closed());

        p.line_state(true, true);
        p.line_state(false, false);
        assert!(p.closed());
        p.line_state(true, true);
        assert!(!p.closed());
    }
}
