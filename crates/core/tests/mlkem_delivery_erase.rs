//! A scan leaves no secret in memory it has freed.
//!
//! The allocator of this test binary searches every block it frees for one secret.
//! Keep the binary to one `#[test]`, since the search is process-wide.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};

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

    // The keyed state is behind a pointer, so an object that moves leaves no copy of it.
    assert!(size_of::<ShortRecords>() <= 96);
    let linked = Box::new(PaymentSecret::from_bytes(&known).linked_records());
    assert_eq!(freed_copies(&known, || drop(linked)), 0);
}
