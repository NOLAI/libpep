//! The `parallel` feature must change only where the work runs, not what is computed: every item of
//! a batch must equal the single-item operation with that item's rng, bit for bit.

#![cfg(all(feature = "parallel", feature = "json", not(feature = "elgamal3")))]
#![allow(clippy::expect_used, clippy::unwrap_used)]

use libpep::client::{decrypt_batch, encrypt, encrypt_batch};
use libpep::data::json::{EncryptedPepJsonValue, PepJsonBuilder, PepJsonValue};
use libpep::data::traits::Transcryptable;
use libpep::prelude::*;
use libpep::transcryptor::transcrypt_batch;
use rand::rngs::{ChaCha20Rng, StdRng};
use rand::{Rng, SeedableRng};
use serde_json::json;
use std::collections::HashSet;

const N: usize = 300;

/// The rng each item gets: seeded with 32 bytes from the caller's rng, in order.
fn item_rngs(rng: &mut impl Rng) -> Vec<StdRng> {
    (0..N)
        .map(|_| {
            let mut seed = [0u8; 32];
            rng.fill_bytes(&mut seed);
            StdRng::from_seed(seed)
        })
        .collect()
}

struct Setup {
    from: SessionKeys,
    to: SessionKeys,
    info: TranscryptionInfo,
}

fn setup() -> Setup {
    let (_, global) = make_global_keys(&mut rand::rng());
    let pseudonymization_secret = PseudonymizationSecret::from(b"pseudonymization".to_vec());
    let rekeying_secret = RekeyingSecret::from(b"rekeying".to_vec());
    let (session_from, session_to) = (EncryptionContext::from("a"), EncryptionContext::from("b"));
    Setup {
        from: make_session_keys(&global, &session_from, &rekeying_secret),
        to: make_session_keys(&global, &session_to, &rekeying_secret),
        info: TranscryptionInfo::new(
            &PseudonymizationDomain::from("domain-a"),
            &PseudonymizationDomain::from("domain-b"),
            &session_from,
            &session_to,
            &pseudonymization_secret,
            &rekeying_secret,
        ),
    }
}

fn records() -> Vec<PepJsonValue> {
    (0..N)
        .map(|i| {
            let value = json!({"id": format!("patient-{i:04}"), "note": format!("a longer attribute value {i:04}"), "n": i});
            PepJsonBuilder::from_json(&value, &["id"]).expect("an object").build()
        })
        .collect()
}

fn serialized(item: &EncryptedPepJsonValue) -> String {
    serde_json::to_string(item).expect("serializes")
}

#[test]
fn encryption_equals_single_item_encryption() {
    let keys = setup().from.public();
    let records = records();
    let batch = encrypt_batch(&records, &keys, &mut ChaCha20Rng::seed_from_u64(1)).unwrap();
    let mut rngs = item_rngs(&mut ChaCha20Rng::seed_from_u64(1));
    for ((encrypted, record), rng) in batch.iter().zip(&records).zip(&mut rngs) {
        assert_eq!(
            serialized(encrypted),
            serialized(&encrypt(record, &keys, rng))
        );
    }
}

#[test]
fn transcryption_equals_single_item_transcryption() {
    let Setup { from, to, info } = setup();
    let keys = from.public();
    let encrypted = encrypt_batch(&records(), &keys, &mut rand::rng())
        .unwrap()
        .into_items();

    let batch =
        transcrypt_batch(&encrypted, &info, &keys, &mut ChaCha20Rng::seed_from_u64(2)).unwrap();
    let mut rngs = item_rngs(&mut ChaCha20Rng::seed_from_u64(2));
    let single: Vec<_> = encrypted
        .iter()
        .zip(&mut rngs)
        .map(|(item, rng)| item.transcrypt(&info, &keys, rng))
        .collect();

    // The same ciphertexts, in another order.
    let batch_text: Vec<_> = batch.iter().map(serialized).collect();
    let single_text: Vec<_> = single.iter().map(serialized).collect();
    assert_ne!(batch_text, single_text, "the batch should be shuffled");
    assert_eq!(
        batch_text.iter().collect::<HashSet<_>>(),
        single_text.iter().collect::<HashSet<_>>()
    );

    // Decryption preserves the order and equals single-item decryption.
    let decrypted = decrypt_batch(&batch, &to).unwrap();
    for (item, decrypted) in batch.iter().zip(&decrypted) {
        assert_eq!(&libpep::client::decrypt(item, &to), decrypted);
    }
}

/// `gb = r * G` is equal for two ciphertexts exactly when their randomness `r` is. A repeated `r`
/// would reveal the difference of the plaintexts.
#[test]
fn no_randomness_is_reused() {
    let Setup { from, info, .. } = setup();
    let key = from.public().pseudonym;
    let rng = &mut rand::rng();
    // Equal plaintexts, so that only the randomness can tell the ciphertexts apart.
    let pseudonyms = vec![Pseudonym::random(rng); 2000];
    let encrypted = encrypt_batch(&pseudonyms, &key, rng).unwrap().into_items();
    let transcrypted = pseudonymize_batch(&encrypted, &info.pseudonym, &key, rng).unwrap();
    let again = pseudonymize_batch(&encrypted, &info.pseudonym, &key, rng).unwrap();
    let gbs: HashSet<_> = [&encrypted, &transcrypted, &again]
        .into_iter()
        .flatten()
        .map(|c| c.value().gb)
        .collect();
    assert_eq!(gbs.len(), 3 * pseudonyms.len());
}

#[test]
fn result_does_not_depend_on_the_number_of_threads() {
    let keys = setup().from.public();
    let records = records();
    let run = |threads| {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let batch = pool
            .install(|| encrypt_batch(&records, &keys, &mut ChaCha20Rng::seed_from_u64(3)))
            .unwrap();
        batch.iter().map(serialized).collect::<Vec<_>>()
    };
    assert_eq!(run(1), run(8));
}
