//! The closed set of refusals the proxy may show to Nexus or to a harness.

use std::fmt;

/// A refusal carries only its code, so no private detail can leave with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal(pub &'static str);

pub type Outcome<T> = Result<T, Refusal>;

pub const PROTOCOL_INVALID: Refusal = Refusal("proxy_protocol_invalid");
pub const AUTH_FAILED: Refusal = Refusal("proxy_auth_failed");
pub const CONTROL_EXPIRED: Refusal = Refusal("proxy_control_expired");
pub const REPLAY: Refusal = Refusal("proxy_replay");
pub const CAPACITY: Refusal = Refusal("proxy_capacity");
pub const GRANT_UNKNOWN: Refusal = Refusal("proxy_grant_unknown");
pub const MANIFEST_CHANGED: Refusal = Refusal("proxy_manifest_changed");
pub const INSTANCE_CHANGED: Refusal = Refusal("proxy_instance_changed");
pub const EPOCH_STALE: Refusal = Refusal("proxy_epoch_stale");
pub const BINDING_CONFLICT: Refusal = Refusal("proxy_binding_conflict");
pub const ROUTE_UNKNOWN: Refusal = Refusal("proxy_route_unknown");
pub const ROUTE_RETIRED: Refusal = Refusal("proxy_route_retired");
pub const ROUTE_EXPIRED: Refusal = Refusal("proxy_route_expired");
pub const ROUTE_UNENFORCEABLE: Refusal = Refusal("proxy_route_unenforceable");
pub const WITNESS_PENDING: Refusal = Refusal("proxy_witness_pending");
pub const UNAVAILABLE: Refusal = Refusal("proxy_unavailable");

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for Refusal {}
