//! The device state machine.
//!
//! ```text
//! Uninitialized ──init(dev)──▶ DevReady ──generateKey──▶ DevReady
//!      │                                                   ▲ │ (lock/reset → DevReady)
//!      └──init(prod,pin)──▶ ProdLocked ──unlock(ok)──▶ ProdReady
//!                              │  ▲  └──unlock(bad)─┐      │
//!                              │  └─────────────────┘      │ lock / USB reset / suspend
//!                              ▼ (retries exhausted)       ▼
//!                           LockedOut ◀───────────── (back to ProdLocked)
//!                              │
//!                              └──factoryReset──▶ Uninitialized
//! ```
//!
//! `StorageFault` sits outside this diagram: boot enters it when the config,
//! key or PIN-counter record exists but cannot be read or decoded, and only a
//! reboot or a physical-recovery `factoryReset` leaves it.
//!
//! Transition *logic* (loading/unwrapping keys, ticking counters) lives in
//! [`crate::dispatch`]; this type just names the states and the gating
//! predicates.

/// The device's persistent + session state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceState {
    /// No config in flash. Awaits `hsm.init`.
    Uninitialized,
    /// Dev mode, operational. CA key (if present) is loaded under the device
    /// KEK.
    DevReady,
    /// Production mode, CA key present but wrapped; awaits `hsm.unlock`.
    ProdLocked,
    /// Production mode, unlocked: CA key live in RAM.
    ProdReady,
    /// Production mode, retry budget exhausted. Only `factoryReset` escapes.
    LockedOut,
    /// Persistent state could not be read or decoded at boot, so the mode and
    /// retry budget are unknown. Nothing that writes flash or uses the key is
    /// served; a reboot retries, and `factoryReset` under physical recovery
    /// clears it.
    StorageFault,
}

impl DeviceState {
    /// The wire string used in `hsm.status` and matching the bridge/CLI.
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceState::Uninitialized => "uninitialized",
            DeviceState::DevReady => "devReady",
            DeviceState::ProdLocked => "prodLocked",
            DeviceState::ProdReady => "prodReady",
            DeviceState::LockedOut => "lockedOut",
            DeviceState::StorageFault => "storageFault",
        }
    }

    /// Whether the signer can issue certificates in this state (given a key and
    /// a set clock — those are checked separately).
    pub fn signer_ready(&self) -> bool {
        matches!(self, DeviceState::DevReady | DeviceState::ProdReady)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Breaks if another state is added to signer_ready, or a wire name that the
    // bridge and CLI match on changes.
    #[test]
    fn only_the_two_ready_states_may_sign_and_wire_names_are_stable() {
        use DeviceState::*;
        for (state, name, ready) in [
            (Uninitialized, "uninitialized", false),
            (DevReady, "devReady", true),
            (ProdLocked, "prodLocked", false),
            (ProdReady, "prodReady", true),
            (LockedOut, "lockedOut", false),
            (StorageFault, "storageFault", false),
        ] {
            assert_eq!(state.as_str(), name);
            assert_eq!(state.signer_ready(), ready, "{name}");
        }
    }
}
