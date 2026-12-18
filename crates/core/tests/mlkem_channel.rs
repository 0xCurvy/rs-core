//! ML-KEM-1024 channels against `testdata/mlkem1024_channel_vectors.json`
//! (WebCrypto and node:crypto values), plus channel keys from first contacts,
//! lookup tags, tagged outputs, re-keys and self channels.

use curvy_core::account_secret::AccountSecret;
use curvy_core::mlkem_delivery::{
    ChannelKey, InvalidRekeyLength, LOOKUP_TAG_LEN, MAX_AMOUNT, MIN_ANNOUNCEMENT_LEN,
    MIN_REKEY_LEN, MlKem1024ViewKey, OUTPUT_LEN, PaymentOutput, ReceivedOutput, SendError,
    TAGGED_OUTPUT_LEN, send_payment,
};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/mlkem1024_channel_vectors.json")).unwrap()
}

fn delivery_vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("../testdata/mlkem1024_delivery_vectors.json")).unwrap()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn array<const N: usize>(text: &str) -> [u8; N] {
    unhex(text).try_into().unwrap()
}

fn text<'a>(value: &'a serde_json::Value, key: &str) -> &'a str {
    value[key]
        .as_str()
        .unwrap_or_else(|| panic!("missing {key}"))
}

fn number(value: &serde_json::Value, key: &str) -> u64 {
    value[key].as_u64().unwrap()
}

fn vector_output(value: &serde_json::Value) -> PaymentOutput {
    output(
        text(value, "amount").parse().unwrap(),
        number(value, "tokenId") as u32,
    )
}

fn vector_view_key(delivery: &serde_json::Value, index: u64) -> MlKem1024ViewKey {
    MlKem1024ViewKey::from_view_key_seed(&array(text(
        &delivery["viewKeys"][index as usize],
        "viewKeySeed",
    )))
}

#[test]
fn first_contacts_open_the_vector_channels() {
    let v = vectors();
    let delivery = delivery_vectors();
    for channel in v["channels"].as_array().unwrap() {
        let payment = &delivery["payments"][number(channel, "payment") as usize];
        let view_key = vector_view_key(&delivery, number(payment, "recipient"));
        let received = view_key
            .scan_announcement(&unhex(text(payment, "announcement")))
            .unwrap()
            .unwrap();
        assert_eq!(
            *received.channel_key.to_bytes(),
            array::<32>(text(channel, "channelKey"))
        );
    }
    for channel in v["selfChannels"].as_array().unwrap() {
        let view_key = vector_view_key(&delivery, number(channel, "viewKey"));
        assert_eq!(
            *view_key.self_channel_key().to_bytes(),
            array::<32>(text(channel, "selfChannelKey"))
        );
    }
}

#[test]
fn lookup_tags_and_tagged_outputs_match_the_vectors() {
    let v = vectors();
    let channels = v["channels"].as_array().unwrap();
    let key = |channel: &serde_json::Value| {
        ChannelKey::from_bytes(&array(text(
            &channels[number(channel, "channel") as usize],
            "channelKey",
        )))
    };
    for vector in v["lookupTags"].as_array().unwrap() {
        let payment_index = number(vector, "paymentIndex") as u32;
        assert_eq!(
            key(vector).lookup_tag(payment_index),
            array::<LOOKUP_TAG_LEN>(text(vector, "lookupTag"))
        );
    }
    let delivery = delivery_vectors();
    let self_channels = v["selfChannels"].as_array().unwrap();
    let tagged = v["taggedOutputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vector| (key(vector), vector));
    let self_tagged = v["selfTaggedOutputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vector| {
            let view_key = vector_view_key(&delivery, number(vector, "viewKey"));
            assert_eq!(
                *view_key.self_channel_key().to_bytes(),
                array::<32>(text(
                    &self_channels[number(vector, "viewKey") as usize],
                    "selfChannelKey"
                ))
            );
            (view_key.self_channel_key().clone(), vector)
        });
    for (key, vector) in tagged.chain(self_tagged) {
        let payment_index = number(vector, "paymentIndex") as u32;
        let sent_output = vector_output(vector);
        let sent = key.send_tagged_output(payment_index, &sent_output).unwrap();
        assert_eq!(
            sent.tagged_output,
            array::<TAGGED_OUTPUT_LEN>(text(vector, "taggedOutput"))
        );
        assert_eq!(*sent.note_secret, array::<32>(text(vector, "noteSecret")));
        let opened = key
            .open_tagged_output(payment_index, &sent.tagged_output)
            .unwrap();
        assert_output(&opened, &sent_output, &sent.note_secret);
    }
}

#[test]
fn rekeys_match_the_vectors() {
    let v = vectors();
    let delivery = delivery_vectors();
    let channels = v["channels"].as_array().unwrap();
    for vector in v["rekeys"].as_array().unwrap() {
        let key = ChannelKey::from_bytes(&array(text(
            &channels[number(vector, "channel") as usize],
            "channelKey",
        )));
        let view_key = vector_view_key(&delivery, number(vector, "recipient"));
        let payment_index = number(vector, "paymentIndex") as u32;
        let opened = key
            .open_rekey(&view_key, payment_index, &unhex(text(vector, "rekey")))
            .unwrap()
            .unwrap();
        assert_eq!(
            *opened.channel_key.to_bytes(),
            array::<32>(text(vector, "newChannelKey"))
        );
        let outputs = vector["outputs"].as_array().unwrap();
        assert_eq!(opened.outputs.len(), outputs.len());
        for (received, expected) in opened.outputs.iter().zip(outputs) {
            assert_output(
                received,
                &vector_output(expected),
                &array(text(expected, "noteSecret")),
            );
        }
        let inner = view_key
            .scan_announcement(&unhex(text(vector, "rekey"))[LOOKUP_TAG_LEN..])
            .unwrap()
            .unwrap();
        assert_eq!(
            *inner.channel_key.to_bytes(),
            array::<32>(text(vector, "firstContactChannelKey"))
        );
        let next = &vector["nextTaggedOutput"];
        let sent = opened
            .channel_key
            .send_tagged_output(0, &vector_output(next))
            .unwrap();
        assert_eq!(
            sent.tagged_output,
            array::<TAGGED_OUTPUT_LEN>(text(next, "taggedOutput"))
        );
    }
    for vector in v["rejectedRekeys"].as_array().unwrap() {
        let key = ChannelKey::from_bytes(&array(text(&channels[0], "channelKey")));
        let view_key = vector_view_key(&delivery, number(vector, "viewKey"));
        assert_eq!(
            key.open_rekey(
                &view_key,
                number(vector, "paymentIndex") as u32,
                &unhex(text(vector, "rekey"))
            ),
            Ok(None),
            "{}",
            text(vector, "case")
        );
    }
}

fn output(amount: u128, token_id: u32) -> PaymentOutput {
    PaymentOutput { amount, token_id }
}

fn assert_output(received: &ReceivedOutput, sent: &PaymentOutput, note_secret: &[u8; 32]) {
    assert_eq!(received.amount, sent.amount);
    assert_eq!(received.token_id, sent.token_id);
    assert_eq!(*received.note_secret, *note_secret);
    assert_eq!(received.note_secret[..2], [0, 0]);
}

fn channel() -> (MlKem1024ViewKey, ChannelKey, ChannelKey) {
    let (secret, _) = AccountSecret::generate().unwrap();
    let view_key = MlKem1024ViewKey::from_account_secret(&secret, 0);
    let sent = send_payment(view_key.view_public_key(), &[output(5, 1)]).unwrap();
    let received = view_key
        .scan_announcement(&sent.announcement)
        .unwrap()
        .unwrap();
    (view_key, sent.channel_key, received.channel_key)
}

#[test]
fn a_first_contact_gives_payer_and_recipient_the_same_channel_key() {
    let (view_key, payer, recipient) = channel();
    assert_eq!(payer, recipient);
    assert_eq!(*payer.to_bytes(), *recipient.to_bytes());
    assert_ne!(&payer, view_key.self_channel_key());
    assert_eq!(format!("{payer:?}"), "ChannelKey(..)");

    // Each announcement opens its own channel, and a page scan returns the same
    // keys as single scans.
    let other = send_payment(view_key.view_public_key(), &[output(5, 1)]).unwrap();
    assert_ne!(other.channel_key, payer);
    let page = view_key.scan_announcements(&[&other.announcement[..]]);
    assert_eq!(page[0].1.channel_key, other.channel_key);

    let imported = ChannelKey::from_bytes(&payer.to_bytes());
    assert_eq!(imported, payer);
    assert_eq!(imported.lookup_tag(3), payer.lookup_tag(3));
}

#[test]
fn lookup_tag_windows_follow_the_payment_indexes() {
    let (_, key, _) = channel();
    let window = key.lookup_tags(10, 5);
    assert_eq!(window.len(), 5);
    for (offset, tag) in window.iter().enumerate() {
        assert_eq!(*tag, key.lookup_tag(10 + offset as u32));
    }
    let mut sorted = window.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), 5);
    assert!(key.lookup_tags(0, 0).is_empty());
    assert_eq!(
        key.lookup_tags(u32::MAX - 1, 5),
        [key.lookup_tag(u32::MAX - 1), key.lookup_tag(u32::MAX)]
    );
    assert_eq!(window[0].len(), LOOKUP_TAG_LEN);
}

#[test]
fn tagged_outputs_open_at_their_index_only() {
    let (_, payer, recipient) = channel();
    let outputs = [
        output(0, 0),
        output(1, 7),
        output(MAX_AMOUNT, u32::MAX),
        output(25_000_000_000_000_000_000, 2),
    ];
    let window = recipient.lookup_tags(0, 8);
    for (payment_index, sent_output) in outputs.iter().enumerate() {
        let payment_index = payment_index as u32;
        let sent = payer
            .send_tagged_output(payment_index, sent_output)
            .unwrap();
        assert_eq!(sent.tagged_output.len(), TAGGED_OUTPUT_LEN);
        let tag: [u8; LOOKUP_TAG_LEN] = sent.tagged_output[..LOOKUP_TAG_LEN].try_into().unwrap();
        let found = window.iter().position(|t| *t == tag).unwrap() as u32;
        assert_eq!(found, payment_index);
        let opened = recipient
            .open_tagged_output(found, &sent.tagged_output)
            .unwrap();
        assert_output(&opened, sent_output, &sent.note_secret);
        assert!(
            recipient
                .open_tagged_output(found + 1, &sent.tagged_output)
                .is_none()
        );
    }

    let sent = payer.send_tagged_output(9, &output(1000, 3)).unwrap();
    let mut altered = sent.tagged_output;
    altered[0] ^= 1;
    assert!(recipient.open_tagged_output(9, &altered).is_none());
    // The output has no authentication tag: an altered output byte opens to
    // another amount, which the note id check rejects.
    let mut altered = sent.tagged_output;
    altered[LOOKUP_TAG_LEN + 11] ^= 1;
    let opened = recipient.open_tagged_output(9, &altered).unwrap();
    assert_eq!(opened.amount, 1000 ^ 1);
    assert_eq!(*opened.note_secret, *sent.note_secret);

    let (_, unrelated, _) = channel();
    assert!(
        unrelated
            .open_tagged_output(9, &sent.tagged_output)
            .is_none()
    );
    assert_ne!(
        payer
            .send_tagged_output(1, &output(5, 1))
            .unwrap()
            .note_secret,
        payer
            .send_tagged_output(2, &output(5, 1))
            .unwrap()
            .note_secret
    );
    assert_eq!(
        payer
            .send_tagged_output(0, &output(MAX_AMOUNT + 1, 0))
            .unwrap_err(),
        SendError::AmountTooLarge { output_index: 0 }
    );
}

#[test]
fn a_rekey_replaces_the_channel_key_on_both_sides() {
    let (view_key, payer, recipient) = channel();
    let outputs = [output(40, 1), output(2, 9)];
    let sent = payer
        .send_rekey(3, view_key.view_public_key(), &outputs)
        .unwrap();
    assert_eq!(sent.rekey.len(), MIN_REKEY_LEN + OUTPUT_LEN);
    assert_eq!(sent.rekey[..LOOKUP_TAG_LEN], payer.lookup_tag(3));
    assert_ne!(sent.channel_key, payer);

    let opened = recipient
        .open_rekey(&view_key, 3, &sent.rekey)
        .unwrap()
        .unwrap();
    assert_eq!(opened.channel_key, sent.channel_key);
    for ((received, sent_output), note_secret) in
        opened.outputs.iter().zip(&outputs).zip(&sent.note_secrets)
    {
        assert_output(received, sent_output, note_secret);
    }

    // The announcement inside opens the channel a first contact would; the
    // re-keyed key also depends on the replaced key.
    let inner = view_key
        .scan_announcement(&sent.rekey[LOOKUP_TAG_LEN..])
        .unwrap()
        .unwrap();
    assert_eq!(inner.outputs, opened.outputs);
    assert_ne!(inner.channel_key, opened.channel_key);

    // Later payments use index 0 of the new key.
    let next = sent
        .channel_key
        .send_tagged_output(0, &output(77, 1))
        .unwrap();
    assert!(
        recipient
            .open_tagged_output(0, &next.tagged_output)
            .is_none()
    );
    let opened_next = opened
        .channel_key
        .open_tagged_output(0, &next.tagged_output)
        .unwrap();
    assert_eq!(opened_next.amount, 77);
}

#[test]
fn rekeys_open_only_at_their_index_for_their_view_key() {
    let (view_key, payer, recipient) = channel();
    let sent = payer
        .send_rekey(0, view_key.view_public_key(), &[output(1, 1)])
        .unwrap();
    assert_eq!(sent.rekey.len(), MIN_REKEY_LEN);
    assert_eq!(recipient.open_rekey(&view_key, 1, &sent.rekey), Ok(None));

    let (other_view_key, _, _) = channel();
    assert_eq!(
        recipient.open_rekey(&other_view_key, 0, &sent.rekey),
        Ok(None)
    );
    let mut altered = sent.rekey.clone();
    altered[LOOKUP_TAG_LEN + 100] ^= 1;
    assert_eq!(recipient.open_rekey(&view_key, 0, &altered), Ok(None));

    for len in [
        0,
        LOOKUP_TAG_LEN,
        MIN_ANNOUNCEMENT_LEN,
        MIN_REKEY_LEN - 1,
        MIN_REKEY_LEN + 1,
    ] {
        let bytes = vec![0_u8; len];
        assert_eq!(
            recipient.open_rekey(&view_key, 0, &bytes),
            Err(InvalidRekeyLength(len))
        );
    }
    assert_eq!(
        payer
            .send_rekey(0, view_key.view_public_key(), &[])
            .unwrap_err(),
        SendError::NoOutputs
    );
}

#[cfg(feature = "mlkem-fast-scan")]
#[test]
fn fast_mode_opens_rekeys_like_conformant_mode() {
    use curvy_core::mlkem_delivery::ScanMode;
    let (mut view_key, payer, recipient) = channel();
    let sent = payer
        .send_rekey(4, view_key.view_public_key(), &[output(9, 9)])
        .unwrap();
    let conformant = recipient.open_rekey(&view_key, 4, &sent.rekey).unwrap();
    view_key.set_scan_mode(ScanMode::Fast);
    assert_eq!(
        recipient.open_rekey(&view_key, 4, &sent.rekey).unwrap(),
        conformant
    );
}

#[test]
fn self_channels_differ_per_key_version_and_survive_the_phrase() {
    let (secret, _) = AccountSecret::generate().unwrap();
    let version_0 = MlKem1024ViewKey::from_account_secret(&secret, 0);
    let version_1 = MlKem1024ViewKey::from_account_secret(&secret, 1);
    assert_ne!(version_0.self_channel_key(), version_1.self_channel_key());
    let restored = AccountSecret::from_phrase(&secret.phrase()).unwrap();
    let again = MlKem1024ViewKey::from_view_key_seed(&restored.mlkem1024_view_key_seed(0));
    assert_eq!(again.self_channel_key(), version_0.self_channel_key());

    let change = output(123, 4);
    let sent = version_0
        .self_channel_key()
        .send_tagged_output(0, &change)
        .unwrap();
    let opened = again
        .self_channel_key()
        .open_tagged_output(0, &sent.tagged_output)
        .unwrap();
    assert_output(&opened, &change, &sent.note_secret);
}
