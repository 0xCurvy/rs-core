#![no_main]
//! Posted records: the first byte picks a short record or an address record.
use curvy_core::bls12_381::delivery::AddressRecord;
use curvy_core::mlkem_delivery::{NoteSlot, PaymentSecret, SHORT_RECORD_LEN};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, data)) = data.split_first() else { return };
    match selector % 2 {
        // A slot, the note id beside the record, then the record.
        0 => {
            let Some((&slot, data)) = data.split_first() else { return };
            let Some((note_id, data)) = data.split_first_chunk::<32>() else { return };
            let Ok(record) = <&[u8; SHORT_RECORD_LEN]>::try_from(data) else { return };
            let records = PaymentSecret::from_bytes(&[7; 32]).linked_records();
            let slot = NoteSlot::ALL[usize::from(slot) % NoteSlot::ALL.len()];
            if let Some(opened) = records.open(slot, record, note_id) {
                let output = curvy_core::mlkem_delivery::PaymentOutput {
                    amount: opened.amount,
                    token_id: opened.token_id,
                };
                let sealed = records.seal(slot, &output, note_id).expect("an opened amount is valid");
                assert_eq!(&sealed, record);
            }
        }
        _ => {
            if let Ok(record) = AddressRecord::from_bytes(data) {
                assert_eq!(record.to_bytes().as_slice(), data);
            }
        }
    }
});
