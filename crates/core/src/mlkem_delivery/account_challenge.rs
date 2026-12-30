//! Account challenges: a verifier checks that a party holds the view key behind
//! a [`MlKem1024ViewPublicKey`]. [`account_challenge`] has the construction and the
//! contracts.

use core::fmt;

use crypto_bigint::ctutils::CtEq;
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

/// What the answer to an account challenge approves. Verifier and account each build it
/// from what they mean to approve; the answers agree only when every field is the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChallengeContext<'a> {
    /// The verifier, by a name its users know, such as its domain. The account names the
    /// service it means to talk to, never one that the challenge brought along.
    pub service: &'a str,
    /// What is approved, such as `"login"`.
    pub action: &'a str,
    /// The challenge's id, which the verifier uses once.
    pub id: &'a str,
    /// When the verifier stops accepting the answer, in Unix seconds.
    pub expires_at: u64,
    /// The action's parameters, in the order that the action fixes.
    pub parameters: &'a [&'a [u8]],
}

impl ChallengeContext<'_> {
    /// `text(service) ‖ text(action) ‖ text(id) ‖ be64(expires_at) ‖
    /// be32(number of parameters) ‖ text(parameter)…`, where `text(x)` is
    /// `be32(byte length of x) ‖ x`. Refuses an empty service, action or id.
    pub fn encode(&self) -> Result<Vec<u8>, InvalidChallengeContext> {
        fn push(out: &mut Vec<u8>, value: &[u8]) -> Result<(), InvalidChallengeContext> {
            out.extend(length(value.len())?);
            out.extend(value);
            Ok(())
        }
        fn length(length: usize) -> Result<[u8; 4], InvalidChallengeContext> {
            Ok(u32::try_from(length)
                .map_err(|_| InvalidChallengeContext)?
                .to_be_bytes())
        }
        let mut out = Vec::new();
        for name in [self.service, self.action, self.id] {
            if name.is_empty() {
                return Err(InvalidChallengeContext);
            }
            push(&mut out, name.as_bytes())?;
        }
        out.extend(self.expires_at.to_be_bytes());
        out.extend(length(self.parameters.len())?);
        for parameter in self.parameters {
            push(&mut out, parameter)?;
        }
        Ok(out)
    }
}

/// A [`ChallengeContext`] without a service, action or id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidChallengeContext;

impl fmt::Display for InvalidChallengeContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a challenge context needs a service, an action and an id")
    }
}

impl std::error::Error for InvalidChallengeContext {}

/// Why [`account_challenge`] built no challenge.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChallengeError {
    /// The context has no service, action or id.
    Context(InvalidChallengeContext),
    /// The system generator could not produce the encapsulation randomness.
    Randomness(RandomnessError),
}

impl fmt::Display for ChallengeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Context(error) => error.fmt(f),
            Self::Randomness(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for ChallengeError {}

impl From<InvalidChallengeContext> for ChallengeError {
    fn from(error: InvalidChallengeContext) -> Self {
        Self::Context(error)
    }
}

impl From<RandomnessError> for ChallengeError {
    fn from(error: RandomnessError) -> Self {
        Self::Randomness(error)
    }
}

/// What [`account_challenge`] built: the challenge to send, and the answer that
/// the view key holder will give.
#[non_exhaustive]
pub struct AccountChallenge {
    /// The ML-KEM-1024 ciphertext.
    pub challenge: [u8; ACCOUNT_CHALLENGE_LEN],
    /// The expected answer, for [`verify_account_answer`]. Secret until the challenge is
    /// used up.
    pub answer: Zeroizing<[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]>,
}

impl fmt::Debug for AccountChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountChallenge").finish_non_exhaustive()
    }
}

/// Builds a challenge that only the holder of `recipient`'s view key can answer
/// for `context`: the verifier encapsulates to the public key and sends the
/// ciphertext. The encapsulation randomness is 32 new bytes from the system generator.
///
/// | Value | Construction | Size |
/// |---|---|---|
/// | challenge | the ML-KEM-1024 ciphertext | 1568 B |
/// | answer | `HKDF(shared_secret, "answer" ‖ 0x00 ‖ view_public_key_hash ‖ H(challenge) ‖ H(context))` | 32 B |
///
/// `H` is SHA3-256, `context` is [`ChallengeContext::encode`] and the HKDF is
/// HKDF-SHA-256 with salt [`ACCOUNT_CHALLENGE_SALT`]. The salt and the label never
/// change; a different scheme uses a new salt.
///
/// # Contracts
///
/// - An answer proves possession of the view key only, not of the spend key.
/// - The account builds the context from what its user approves, and takes only the id
///   and the expiry from the verifier. An account that answers for a service named by the
///   sender can be made to log someone else in elsewhere.
/// - The verifier accepts each challenge once and before it expires, and compares with
///   [`verify_account_answer`].
/// - [`MlKem1024ViewKey::answer_account_challenge`] answers every ciphertext. One made
///   for another key, or altered, gets a wrong answer and no error (ML-KEM's implicit
///   rejection). The answer to a portal record or announcement that someone else made
///   does not show the verifier whether this view key opens it.
pub fn account_challenge(
    recipient: &MlKem1024ViewPublicKey,
    context: &ChallengeContext<'_>,
) -> Result<AccountChallenge, ChallengeError> {
    let context = context.encode()?;
    let randomness = random_32()?;
    let (ciphertext, shared_secret) = mlkem1024::encapsulate(&recipient.key, *randomness);
    let shared_secret = Zeroizing::new(shared_secret);
    let challenge = *ciphertext.as_slice();
    let answer = answer(&shared_secret, &recipient.hash(), &challenge, &context);
    Ok(AccountChallenge { challenge, answer })
}

/// Whether `answer` is the `expected` one of [`AccountChallenge::answer`], compared in
/// constant time. An answer of another length is wrong.
pub fn verify_account_answer(expected: &[u8; ACCOUNT_CHALLENGE_ANSWER_LEN], answer: &[u8]) -> bool {
    <&[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]>::try_from(answer)
        .is_ok_and(|answer| bool::from(expected.ct_eq(answer)))
}

impl MlKem1024ViewKey {
    /// The answer to `challenge` for `context`. Build the context from what the user
    /// approves; the contracts are at [`account_challenge`].
    pub fn answer_account_challenge(
        &self,
        challenge: &[u8; ACCOUNT_CHALLENGE_LEN],
        context: &ChallengeContext<'_>,
    ) -> Result<Zeroizing<[u8; ACCOUNT_CHALLENGE_ANSWER_LEN]>, InvalidChallengeContext> {
        let context = context.encode()?;
        let shared_secret = self.decapsulation_key.decapsulate(challenge);
        Ok(answer(
            &shared_secret,
            &self.view_public_key.hash(),
            challenge,
            &context,
        ))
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
    const CONTEXT: ChallengeContext<'static> = ChallengeContext {
        service: "curvy.example",
        action: "login",
        id: "7c1f",
        expires_at: 1_900_000_000,
        parameters: &[b"record"],
    };

    fn hmac(key: &[u8], message: &[u8]) -> [u8; 32] {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        mac.update(message);
        mac.finalize().into_bytes().into()
    }

    #[test]
    fn the_view_key_holder_gives_the_expected_answer() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), &CONTEXT).unwrap();
        assert_eq!(
            key.answer_account_challenge(&sent.challenge, &CONTEXT)
                .unwrap(),
            sent.answer
        );
        let again = account_challenge(key.view_public_key(), &CONTEXT).unwrap();
        assert_ne!(again.challenge, sent.challenge);
        assert_ne!(again.answer, sent.answer);
    }

    // RustCrypto's ML-KEM and HKDF written out as HMACs give the same answer.
    #[test]
    fn the_answer_matches_an_independent_implementation() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), &CONTEXT).unwrap();
        let independent = DecapsulationKey::<MlKem1024>::from_seed(Seed::from(SEED));
        let shared_secret = independent.decapsulate(&sent.challenge.into());
        let extracted = hmac(b"curvy/mlkem1024/account-challenge/v1", &shared_secret);
        let mut info = b"answer\0".to_vec();
        info.extend_from_slice(&Sha3_256::digest(key.view_public_key().as_bytes()));
        info.extend_from_slice(&Sha3_256::digest(sent.challenge));
        let mut context = b"\0\0\0\x0dcurvy.example\0\0\0\x05login\0\0\0\x047c1f".to_vec();
        context.extend_from_slice(&1_900_000_000_u64.to_be_bytes());
        context.extend_from_slice(b"\0\0\0\x01\0\0\0\x06record");
        info.extend_from_slice(&Sha3_256::digest(context));
        info.push(1);
        assert_eq!(*sent.answer, hmac(&extracted, &info));
    }

    #[test]
    fn another_key_context_or_challenge_gives_another_answer() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = account_challenge(key.view_public_key(), &CONTEXT).unwrap();
        let other = MlKem1024ViewKey::from_view_key_seed(&[8; 64]);
        assert_ne!(
            other
                .answer_account_challenge(&sent.challenge, &CONTEXT)
                .unwrap(),
            sent.answer
        );
        let split: &[&[u8]] = &[b"rec", b"ord"];
        for context in [
            ChallengeContext {
                service: "curvy.examplf",
                ..CONTEXT
            },
            ChallengeContext {
                action: "register",
                ..CONTEXT
            },
            ChallengeContext {
                id: "7c1e",
                ..CONTEXT
            },
            ChallengeContext {
                expires_at: 1_900_000_001,
                ..CONTEXT
            },
            ChallengeContext {
                parameters: &[],
                ..CONTEXT
            },
            ChallengeContext {
                parameters: split,
                ..CONTEXT
            },
        ] {
            assert_ne!(
                key.answer_account_challenge(&sent.challenge, &context)
                    .unwrap(),
                sent.answer
            );
        }
        let mut altered = sent.challenge;
        altered[100] ^= 1;
        assert_ne!(
            key.answer_account_challenge(&altered, &CONTEXT).unwrap(),
            sent.answer
        );
    }

    // The ciphertext of a public portal record is a valid challenge to its owner.
    // Its answer shares no value with the record's own derivations.
    #[test]
    fn a_portal_record_used_as_a_challenge_reveals_no_delivery_secret() {
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        let sent = send_portal_record(key.view_public_key()).unwrap();
        let ciphertext: [u8; KEM_CIPHERTEXT_LEN] =
            sent.portal_record[..KEM_CIPHERTEXT_LEN].try_into().unwrap();
        let answer = key.answer_account_challenge(&ciphertext, &CONTEXT).unwrap();
        assert_ne!(answer, sent.portal_owner_blinding);
        let payment_secret = key.match_payment_secret(&sent.portal_record).unwrap();
        assert_ne!(answer, payment_secret);
    }

    // Moving a byte from one field to the next gives another encoding.
    #[test]
    fn a_context_has_one_encoding_and_needs_its_names() {
        let encode = |service, action, id| {
            ChallengeContext {
                service,
                action,
                id,
                ..CONTEXT
            }
            .encode()
        };
        assert_ne!(encode("ab", "c", "d"), encode("a", "bc", "d"));
        assert_ne!(encode("a", "bc", "d"), encode("a", "b", "cd"));
        for (service, action, id) in [("", "b", "c"), ("a", "", "c"), ("a", "b", "")] {
            assert_eq!(encode(service, action, id), Err(InvalidChallengeContext));
        }
        let nameless = ChallengeContext {
            service: "",
            ..CONTEXT
        };
        let key = MlKem1024ViewKey::from_view_key_seed(&SEED);
        assert_eq!(
            account_challenge(key.view_public_key(), &nameless).unwrap_err(),
            ChallengeError::Context(InvalidChallengeContext)
        );
        assert_eq!(
            key.answer_account_challenge(&[0; ACCOUNT_CHALLENGE_LEN], &nameless),
            Err(InvalidChallengeContext)
        );
    }

    #[test]
    fn only_the_exact_answer_verifies() {
        let expected = [9; ACCOUNT_CHALLENGE_ANSWER_LEN];
        assert!(verify_account_answer(&expected, &expected));
        for position in 0..expected.len() {
            let mut wrong = expected;
            wrong[position] ^= 1;
            assert!(!verify_account_answer(&expected, &wrong));
        }
        for wrong in [&[][..], &expected[1..], &[9; 33]] {
            assert!(!verify_account_answer(&expected, wrong));
        }
    }
}
