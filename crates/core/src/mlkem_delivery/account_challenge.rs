//! Account challenges: a verifier checks that a party holds the view key behind
//! a [`MlKem1024ViewPublicKey`].
//!
//! The verifier encapsulates to the public key and sends the ciphertext. Only
//! the view key holder derives the same answer, for the same context.
//!
//! | Value | Construction | Size |
//! |---|---|---|
//! | challenge | the ML-KEM-1024 ciphertext | 1568 B |
//! | answer | `HKDF(shared_secret, "answer" ‖ 0x00 ‖ view_public_key_hash ‖ H(challenge) ‖ H(context))` | 32 B |
//!
//! `H` is SHA3-256 and the HKDF is HKDF-SHA-256 with salt
//! [`ACCOUNT_CHALLENGE_SALT`]. The salt and the label never change; a different
//! scheme uses a new salt.
//!
//! ## Contracts
//!
//! - An answer proves possession of the view key only, not of the spend key.
//! - `context` names everything the answer approves: the service, the action,
//!   its parameters and the challenge's own id and expiry. The answerer builds it
//!   from what it means to approve, not from bytes the verifier supplies.
//! - The verifier accepts a challenge once and compares the answer in constant
//!   time.
//! - [`MlKem1024ViewKey::answer_account_challenge`] answers every ciphertext.
//!   One made for another key, or altered, gets a wrong answer and no error
//!   (ML-KEM's implicit rejection). The answer to a portal record or
//!   announcement that someone else made does not show the verifier whether this
//!   view key opens it.

use core::fmt;

use hkdf::Hkdf;
use libcrux_ml_kem::mlkem1024;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{
    KEM_CIPHERTEXT_LEN, MlKem1024ViewKey, MlKem1024ViewPublicKey, expand, random_32, sha3_256,
};
use crate::account_secret::RandomnessError;

/// Length of an account challenge in bytes.
pub const ACCOUNT_CHALLENGE_LEN: usize = KEM_CIPHERTEXT_LEN;
/// Length of the answer to an account challenge in bytes.
pub const ACCOUNT_CHALLENGE_ANSWER_LEN: usize = 32;
/// The HKDF salt of every account challenge derivation.
pub const ACCOUNT_CHALLENGE_SALT: &[u8] = b"curvy/mlkem1024/account-challenge/v1";

const LABEL_ANSWER: &[u8] = b"answer";

/// What [`account_challenge`] built: the challenge to send, and the answer that
/// the view key holder will give.
pub struct AccountChallenge {
    /// The ML-KEM-1024 ciphertext.
    pub challenge: [u8; ACCOUNT_CHALLENGE_LEN],
    /// The expected answer. Secret until the challenge is used up.
    pub answer: Zeroizing<[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]>,
}

impl fmt::Debug for AccountChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountChallenge").finish_non_exhaustive()
    }
}

/// Builds a challenge that only the holder of `recipient`'s view key can answer
/// for `context`. The encapsulation randomness is 32 new bytes from the system
/// generator.
pub fn account_challenge(
    recipient: &MlKem1024ViewPublicKey,
    context: &[u8],
) -> Result<AccountChallenge, RandomnessError> {
    let randomness = random_32()?;
    let (ciphertext, shared_secret) = mlkem1024::encapsulate(&recipient.key, *randomness);
    let shared_secret = Zeroizing::new(shared_secret);
    let challenge = *ciphertext.as_slice();
    let answer = answer(&shared_secret, &recipient.hash(), &challenge, context);
    Ok(AccountChallenge { challenge, answer })
}

impl MlKem1024ViewKey {
    /// The answer to `challenge` for `context`; see the contracts in
    /// [`account_challenge`]'s module.
    pub fn answer_account_challenge(
        &self,
        challenge: &[u8; ACCOUNT_CHALLENGE_LEN],
        context: &[u8],
    ) -> Zeroizing<[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]> {
        let shared_secret = self.decapsulation_key.decapsulate(challenge);
        answer(
            &shared_secret,
            &self.view_public_key.hash(),
            challenge,
            context,
        )
    }
}

fn answer(
    shared_secret: &[u8; 32],
    view_public_key_hash: &[u8; 32],
    challenge: &[u8; ACCOUNT_CHALLENGE_LEN],
    context: &[u8],
) -> Zeroizing<[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]> {
    let key = Hkdf::<Sha256>::new(Some(ACCOUNT_CHALLENGE_SALT), shared_secret);
    let mut answer = Zeroizing::new([0_u8; ACCOUNT_CHALLENGE_ANSWER_LEN]);
    expand(
        &key,
        &[
            LABEL_ANSWER,
            &[0],
            view_public_key_hash,
            &sha3_256(&[challenge]),
            &sha3_256(&[context]),
        ],
        &mut answer[..],
    );
    answer
}

#[cfg(test)]
mod tests {
    use hkdf::hmac::{Hmac, KeyInit, Mac};
    use ml_kem::{Decapsulate, DecapsulationKey, MlKem1024, Seed};
    use sha3::{Digest, Sha3_256};

    use super::super::send_portal_record;
    use super::*;

    const SEED: [u8; 64] = [7; 64];
    const CONTEXT: &[u8] = b"service|login|record|id|expiry";

    fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn the_view_key_holder_gives_the_expected_answer() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), CONTEXT).unwrap();
        assert_eq!(
            key.answer_account_challenge(&sent.challenge, CONTEXT),
            sent.answer
        );
        let again = account_challenge(key.view_public_key(), CONTEXT).unwrap();
        assert_ne!(again.challenge, sent.challenge);
        assert_ne!(again.answer, sent.answer);
    }

    // RustCrypto's ML-KEM and HKDF written out as HMACs give the same answer.
    #[test]
    fn the_answer_matches_an_independent_implementation() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), CONTEXT).unwrap();
        let independent = DecapsulationKey::<MlKem1024>::from_seed(Seed::from(SEED));
        let shared_secret = independent.decapsulate(&sent.challenge.into());
        let extracted = hmac(b"curvy/mlkem1024/account-challenge/v1", &shared_secret);
        let mut info = b"answer\0".to_vec();
        info.extend_from_slice(&Sha3_256::digest(key.view_public_key().as_bytes()));
        info.extend_from_slice(&Sha3_256::digest(sent.challenge));
        info.extend_from_slice(&Sha3_256::digest(CONTEXT));
        info.push(1);
        assert_eq!(*sent.answer, hmac(&extracted, &info));
    }

    #[test]
    fn another_key_context_or_challenge_gives_another_answer() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), CONTEXT).unwrap();
        let other = MlKem1024ViewKey::from_view_key_seed(&[8; 64]);
        assert_ne!(
            other.answer_account_challenge(&sent.challenge, CONTEXT),
            sent.answer
        );
        for context in [&b""[..], &CONTEXT[1..], b"service|rename|record|id|expiry"] {
            assert_ne!(
                key.answer_account_challenge(&sent.challenge, context),
                sent.answer
            );
        }
        let mut altered = sent.challenge;
        altered[100] ^= 1;
        assert_ne!(key.answer_account_challenge(&altered, CONTEXT), sent.answer);
    }

    // The ciphertext of a public portal record is a valid challenge to its owner.
    // Its answer shares no value with the record's own derivations.
    #[test]
    fn a_portal_record_used_as_a_challenge_reveals_no_delivery_secret() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = send_portal_record(key.view_public_key()).unwrap();
        let ciphertext: [u8; KEM_CIPHERTEXT_LEN] =
            sent.portal_record[..KEM_CIPHERTEXT_LEN].try_into().unwrap();
        let answer = key.answer_account_challenge(&ciphertext, CONTEXT);
        assert_ne!(answer, sent.portal_owner_blinding);
        let payment_secret = key.match_payment_secret(&sent.portal_record).unwrap();
        assert_ne!(answer, payment_secret);
    }
}
