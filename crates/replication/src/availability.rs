//! Local routing through verified owner mirrors. Relays have no votes.

use std::collections::BTreeMap;

use waymesh_policy::{Decision, Error, Request};

use crate::owner::{Head, Mirror};

/// Evaluate an authorized request against the active head required by its profile.
///
/// The trusted host supplies the policy, authenticated group, current measurements
/// and one mirror per canonical VPS ID. Call [`Mirror::disconnect`] on loss of
/// contact. Keep staged updates separate until activation. Never use a peer's
/// reported head or a client-supplied request as authorization.
///
/// For an established connection pass its original binding and the head at
/// which the host last checked its grant. After a change, reauthorize before
/// advancing that head. Deny revoked grants immediately. New requests carry
/// neither a binding nor a binding head.
pub fn resolve(
    mut request: Request,
    required: Head,
    mirrors: &BTreeMap<String, Mirror>,
    binding_head: Option<Head>,
) -> Decision {
    if binding_head != request.binding.as_ref().map(|_| required) {
        return Decision::Denied {
            reason: Error::InvalidBinding,
        };
    }

    // Narrow the candidate set without relaxing policy or hiding invalid inputs.
    for channel in &mut request.policy.channels {
        channel.enabled &= mirrors
            .get(&channel.node)
            .is_some_and(|mirror| mirror.is_ready(required));
    }
    request.resolve()
}
