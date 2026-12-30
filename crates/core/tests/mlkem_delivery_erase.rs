//! Scans, keys and spends leave no secret in memory they have freed.
//!
//! The allocator of this test binary searches every block it frees for one secret.
//! Keep the binary to one `#[test]`, since the search is process-wide.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{
    MlKem1024ViewKey, PaymentOutput, PaymentSecret, ShortRecords, send_payment, send_portal_record,
};

static SECRET: [AtomicU8; 32] = [const { AtomicU8::new(0) }; 32];
static SEARCHING: AtomicBool = AtomicBool::new(false);
static FOUND: AtomicUsize = AtomicUsize::new(0);

struct Searching;

// SAFETY: every method forwards to `System` with the caller's arguments. A growing block
// goes through `alloc` and `dealloc`, the default `realloc`.
unsafe impl GlobalAlloc for Searching {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Zeroed, so that the search reads no uninitialized byte.
        // SAFETY: forwarded unchanged.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if SEARCHING.load(Ordering::Relaxed) && layout.size() >= SECRET.len() {
            // SAFETY: the block is live, initialized and `layout.size()` bytes long.
            let block = unsafe { std::slice::from_raw_parts(pointer, layout.size()) };
            let holds = |bytes: &[u8]| {
                let mut pairs = bytes.iter().zip(&SECRET);
                pairs.all(|(byte, secret)| *byte == secret.load(Ordering::Relaxed))
            };
            if block.windows(SECRET.len()).any(holds) {
                FOUND.fetch_add(1, Ordering::Relaxed);
            }
        }
        // SAFETY: forwarded unchanged.
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Searching = Searching;

/// The freed blocks that held `secret` while `work` ran.
fn freed_copies(secret: &[u8; 32], work: impl FnOnce()) -> usize {
    for (byte, value) in SECRET.iter().zip(secret) {
        byte.store(*value, Ordering::Relaxed);
    }
    FOUND.store(0, Ordering::Relaxed);
    SEARCHING.store(true, Ordering::SeqCst);
    work();
    SEARCHING.store(false, Ordering::SeqCst);
    FOUND.load(Ordering::Relaxed)
}

#[test]
fn a_scan_frees_no_secret() {
    let key = MlKem1024ViewKey::from_view_key_seed(&[3; 64]);
    let recipient = key.view_public_key();
    let sent: Vec<_> = (1..=9)
        .map(|amount| {
            let output = PaymentOutput {
                amount,
                token_id: 1,
            };
            send_payment(recipient, &output).unwrap()
        })
        .collect();
    let announcements: Vec<&[u8]> = sent.iter().map(|s| &s.announcement[..]).collect();
    let deposits: Vec<_> = (0..9)
        .map(|_| send_portal_record(recipient).unwrap())
        .collect();
    let records: Vec<&[u8]> = deposits.iter().map(|d| &d.portal_record[..]).collect();

    // The search finds a secret that is freed as it is.
    let known = [0xa5; 32];
    assert_eq!(freed_copies(&known, || drop(vec![known])), 1);

    let scan = || {
        for (_, payment) in key.scan_announcements(&announcements) {
            drop(payment);
        }
    };
    for payment in [&sent[0], &sent[8]] {
        assert_eq!(freed_copies(&payment.note_secret, scan), 0);
        assert_eq!(freed_copies(&payment.payment_secret.to_bytes(), scan), 0);
    }
    let scan = || assert_eq!(key.scan_portal_records(&records).len(), 9);
    assert_eq!(freed_copies(&deposits[0].portal_owner_blinding, scan), 0);

    // An account secret, opened from each of its forms.
    let secret = [0x5a; 32];
    let account = AccountSecret::from_device_copy(&secret).unwrap();
    let phrase = account.phrase();
    let blob = account.wrap_for_passkey(&[1; 32]).unwrap();
    let life = || {
        for account in [
            AccountSecret::from_device_copy(&secret).unwrap(),
            AccountSecret::from_phrase(&phrase).unwrap(),
            AccountSecret::unwrap_with_passkey(&[1; 32], &blob).unwrap(),
        ] {
            drop(account.phrase());
            drop(account.export_for_device_copy());
            drop(MlKem1024ViewKey::from_account_secret(&account, 0));
            drop(Box::new(account));
        }
    };
    assert_eq!(freed_copies(&secret, life), 0);
    #[cfg(feature = "bls12-381")]
    spends_free_no_secret(&account);

    // The keyed state is behind a pointer, so an object that moves leaves no copy of it.
    assert!(size_of::<ShortRecords>() <= 96);
    let linked = Box::new(PaymentSecret::from_bytes(&known).linked_records());
    assert_eq!(freed_copies(&known, || drop(linked)), 0);
}

/// Spend keys, builders and prepared spends, for the spend key and a note secret in the
/// field's own form and as the circuit input writes them.
#[cfg(feature = "bls12-381")]
fn spends_free_no_secret(account: &AccountSecret) {
    use std::num::{NonZeroU16, NonZeroU64};

    use curvy_core::bls12_381::delivery::AddressRecord;
    use curvy_core::bls12_381::field::{Fr, fr_from_dec};
    use curvy_core::bls12_381::hash_ownership::{SpendKey, delivered_note};
    use curvy_core::bls12_381::notes_mmr::NotesMmr;
    use curvy_core::bls12_381::spend::{SpendBuilder, SpendSize, SpendTarget, SpendTerms};
    use curvy_core::mlkem_delivery::NoteSlot;

    /// The four Montgomery limbs, as memory holds them on this target.
    fn in_memory(value: &Fr) -> [u8; 32] {
        let mut out = [0; 32];
        for (bytes, limb) in out.as_chunks_mut::<8>().0.iter_mut().zip(value.0.0) {
            *bytes = limb.to_ne_bytes();
        }
        out
    }

    let note_secret = [0x2c; 32];
    let key = SpendKey::from_account_secret(account);
    let note = delivered_note(key.pk_hash(), &note_secret, 1000, 1).unwrap();
    let mut tree = NotesMmr::new();
    tree.append(&[note.note_id]).unwrap();
    let terms = SpendTerms {
        target: SpendTarget {
            chain_id: NonZeroU64::MIN,
            pool: [1; 20],
        },
        version: NonZeroU16::MIN,
        size: SpendSize::Two,
        token: 1,
        notes_root: tree.root_at(1).unwrap(),
    };
    let payee = AddressRecord::of_account(&AccountSecret::from_device_copy(&[6; 32]).unwrap(), 0);
    let view_key = MlKem1024ViewKey::from_account_secret(account, 0);
    let spend = || {
        let key = Box::new(SpendKey::from_account_secret(account));
        let mut builder = SpendBuilder::new(&key, terms);
        let path = tree.path(0, 1).unwrap();
        builder.add_input(&note_secret, 1000, path).unwrap();
        builder.pay(NoteSlot::ALL[0], &payee, 600).unwrap();
        builder.keep(NoteSlot::ALL[1], &view_key, 400).unwrap();
        builder.aggregation(0, Fr::from(1_u8)).unwrap()
    };
    let prepared = spend();
    let input: serde_json::Value = serde_json::from_str(prepared.circuit_input()).unwrap();
    let digits = input["spendKey"].as_str().unwrap().to_owned();
    let ascii: [u8; 32] = digits.as_bytes()[..32].try_into().unwrap();
    for secret in [
        in_memory(&fr_from_dec(&digits)),
        in_memory(&note.note_secret),
        note_secret,
        ascii,
    ] {
        assert_eq!(freed_copies(&secret, || drop(spend())), 0);
    }
}
