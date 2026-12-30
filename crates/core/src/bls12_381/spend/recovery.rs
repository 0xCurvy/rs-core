//! Recoveries of tokens held by a portal.

use core::fmt;
use core::num::NonZeroU64;

use zeroize::Zeroizing;

use super::witness_input::WitnessInput;
use crate::bls12_381::calldata::{CalldataBinding, bind_calldata};
use crate::bls12_381::field::Fr;
use crate::bls12_381::hash_ownership::{InvalidNote, SpendKey, delivered_owner};
use crate::protocol::field::from_be_bytes_mod;

/// The recovery a proof is for: all of one token, from one portal, to one address.
///
/// The proof stays valid for this call, and anyone who has read it can send it again.
/// Funds of the same token that reach the portal later can then be moved to `to`, and
/// nowhere else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortalRecoveryCall {
    /// The id of the portal's chain.
    pub chain_id: NonZeroU64,
    /// The portal.
    pub portal: [u8; 20],
    /// The token as the call names it. `address(0)` and `0xEeee…EEeE` are different
    /// words, though both name the native coin.
    pub token: [u8; 20],
    /// The recipient.
    pub to: [u8; 20],
}

/// A portal recovery ready to prove.
pub struct PreparedRecovery {
    /// The portal's owner hash. The portal was made from the same value, or it refuses
    /// the proof.
    pub owner_hash: Fr,
    /// The proof's public signals. The portal takes the commitment and derives the rest.
    pub binding: CalldataBinding,
    circuit_input: Zeroizing<String>,
}

impl PreparedRecovery {
    /// The input of the circuit as JSON. It holds the spend key: give it to the prover
    /// on this device only, and never store it.
    pub fn circuit_input(&self) -> &str {
        &self.circuit_input
    }
}

impl fmt::Debug for PreparedRecovery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedRecovery")
            .field("owner_hash", &self.owner_hash)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

/// Prepares the recovery of a portal that `spend_key` owns. `blinding` is the note
/// secret of the portal's record.
pub fn prepare_portal_recovery(
    spend_key: &SpendKey,
    blinding: &[u8; 32],
    call: &PortalRecoveryCall,
) -> Result<PreparedRecovery, InvalidNote> {
    let (blinding, owner_hash) = delivered_owner(spend_key.pk_hash(), blinding)?;
    let named = [
        ("ownerHash", owner_hash),
        ("chainId", Fr::from(call.chain_id.get())),
        ("portal", from_be_bytes_mod(&call.portal)),
        ("token", from_be_bytes_mod(&call.token)),
        ("to", from_be_bytes_mod(&call.to)),
    ];
    let binding = bind_calldata(&named.map(|(_, word)| word)).expect("five words");
    let mut input = WitnessInput::with_capacity(8, 8);
    input.value("spendKey", spend_key.field());
    input.value("blinding", &blinding);
    for (name, word) in &named {
        input.value(name, word);
    }
    input.value("x", &binding.x);
    Ok(PreparedRecovery {
        owner_hash,
        binding,
        circuit_input: input.finish(),
    })
}
