//! Batch pseudonymization, rekeying and transcryption with shuffling.
//!
//! A batch is transcrypted item by item after a uniformly random shuffle, so that the order of
//! the output does not reveal the order of the input. The items of a batch must share one
//! structure (see [`HasStructure`]), otherwise they could be linked through it.
//!
//! The operations are methods of [`EncryptedBatch`], whose constructor validates the structure,
//! and free functions over a slice, which validate it themselves. With the `batch-pk` feature
//! (and without `elgamal3`), the batch carries the public key its items are encrypted under and
//! converts it along, so the operations need no key argument.

use crate::data::batch::{
    map_items_with_rng, shuffle, validate_structure, BatchError, EncryptedBatch,
};
#[cfg(not(feature = "elgamal3"))]
use crate::data::traits::Encryptable;
use crate::data::traits::{HasStructure, Pseudonymizable, Rekeyable, Transcryptable};
use crate::factors::types::{PseudonymizationInfo, TranscryptionInfo};
use crate::group::Group;
#[cfg(not(feature = "elgamal3"))]
use crate::keys::KeyProvider;
#[cfg(all(not(feature = "elgamal3"), feature = "batch-pk"))]
use crate::keys::RekeyPublicKey;
use rand_core::{CryptoRng, Rng};

/// The public key type of the data an encrypted type decrypts to.
#[cfg(not(feature = "elgamal3"))]
type PublicKeyOf<E> =
    <<E as crate::data::traits::Encrypted>::UnencryptedType as Encryptable>::PublicKeyType;

#[cfg(all(not(feature = "elgamal3"), feature = "batch-pk"))]
impl<G: Group, E: Pseudonymizable<Group = G> + HasStructure> EncryptedBatch<E>
where
    PseudonymizationInfo<G>: RekeyPublicKey<PublicKeyOf<E>>,
{
    /// Pseudonymize every item and shuffle. The batch's public key is converted along.
    pub fn pseudonymize<R: Rng + CryptoRng>(
        &mut self,
        info: &PseudonymizationInfo<G>,
        rng: &mut R,
    ) {
        let key = self.public_key;
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| {
            item.pseudonymize(info, &key, rng)
        });
        self.public_key = info.rekey_public_key(&key);
    }
}

#[cfg(all(not(feature = "elgamal3"), feature = "batch-pk"))]
impl<G: Group, E: Rekeyable<Group = G> + HasStructure> EncryptedBatch<E>
where
    E::RekeyInfo: RekeyPublicKey<PublicKeyOf<E>>,
{
    /// Rekey every item and shuffle. The batch's public key is converted along.
    pub fn rekey<R: Rng + CryptoRng>(&mut self, info: &E::RekeyInfo, rng: &mut R) {
        let key = self.public_key;
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| item.rekey(info, &key, rng));
        self.public_key = info.rekey_public_key(&key);
    }
}

#[cfg(all(not(feature = "elgamal3"), feature = "batch-pk"))]
impl<G: Group, E: Transcryptable<Group = G> + HasStructure> EncryptedBatch<E>
where
    TranscryptionInfo<G>: RekeyPublicKey<PublicKeyOf<E>>,
{
    /// Transcrypt every item and shuffle. The batch's public key is converted along.
    pub fn transcrypt<R: Rng + CryptoRng>(&mut self, info: &TranscryptionInfo<G>, rng: &mut R) {
        let key = self.public_key;
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| {
            item.transcrypt(info, &key, rng)
        });
        self.public_key = info.rekey_public_key(&key);
    }
}

#[cfg(all(not(feature = "elgamal3"), not(feature = "batch-pk")))]
impl<G: Group, E: Pseudonymizable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Pseudonymize every item and shuffle. `public_key` is the key the items are currently
    /// encrypted under.
    pub fn pseudonymize<R: Rng + CryptoRng>(
        &mut self,
        info: &PseudonymizationInfo<G>,
        public_key: &PublicKeyOf<E>,
        rng: &mut R,
    ) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| {
            item.pseudonymize(info, public_key, rng)
        });
    }
}

#[cfg(all(not(feature = "elgamal3"), not(feature = "batch-pk")))]
impl<G: Group, E: Rekeyable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Rekey every item and shuffle. `public_key` is the key the items are currently encrypted
    /// under.
    pub fn rekey<R: Rng + CryptoRng>(
        &mut self,
        info: &E::RekeyInfo,
        public_key: &PublicKeyOf<E>,
        rng: &mut R,
    ) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| {
            item.rekey(info, public_key, rng)
        });
    }
}

#[cfg(all(not(feature = "elgamal3"), not(feature = "batch-pk")))]
impl<G: Group, E: Transcryptable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Transcrypt every item and shuffle. `public_key` is the key the items are currently
    /// encrypted under.
    pub fn transcrypt<R: Rng + CryptoRng>(
        &mut self,
        info: &TranscryptionInfo<G>,
        public_key: &PublicKeyOf<E>,
        rng: &mut R,
    ) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| {
            item.transcrypt(info, public_key, rng)
        });
    }
}

#[cfg(feature = "elgamal3")]
impl<G: Group, E: Pseudonymizable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Pseudonymize every item and shuffle.
    pub fn pseudonymize<R: Rng + CryptoRng>(
        &mut self,
        info: &PseudonymizationInfo<G>,
        rng: &mut R,
    ) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| item.pseudonymize(info, rng));
    }
}

#[cfg(feature = "elgamal3")]
impl<G: Group, E: Rekeyable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Rekey every item and shuffle.
    pub fn rekey<R: Rng + CryptoRng>(&mut self, info: &E::RekeyInfo, rng: &mut R) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| item.rekey(info, rng));
    }
}

#[cfg(feature = "elgamal3")]
impl<G: Group, E: Transcryptable<Group = G> + HasStructure> EncryptedBatch<E> {
    /// Transcrypt every item and shuffle.
    pub fn transcrypt<R: Rng + CryptoRng>(&mut self, info: &TranscryptionInfo<G>, rng: &mut R) {
        shuffle(&mut self.items, rng);
        self.items = map_items_with_rng(&self.items, rng, |item, rng| item.transcrypt(info, rng));
    }
}

/// `items` in a uniformly random order.
fn shuffled<E, R: Rng + CryptoRng>(mut items: Vec<E>, rng: &mut R) -> Vec<E> {
    shuffle(&mut items, rng);
    items
}

/// Pseudonymize a slice of encrypted pseudonyms; the results are shuffled.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(feature = "elgamal3")]
pub fn pseudonymize_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &PseudonymizationInfo<G>,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Pseudonymizable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| item.pseudonymize(info, rng));
    Ok(shuffled(out, rng))
}

/// Pseudonymize a slice of encrypted pseudonyms; the results are shuffled. `public_key` is the key they
/// are currently encrypted under.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(not(feature = "elgamal3"))]
pub fn pseudonymize_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &PseudonymizationInfo<G>,
    public_key: &impl KeyProvider<PublicKeyOf<E>>,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Pseudonymizable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    let key = public_key.get_key();
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| {
        item.pseudonymize(info, &key, rng)
    });
    Ok(shuffled(out, rng))
}

/// Rekey a slice of encrypted values; the results are shuffled.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(feature = "elgamal3")]
pub fn rekey_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &E::RekeyInfo,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Rekeyable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| item.rekey(info, rng));
    Ok(shuffled(out, rng))
}

/// Rekey a slice of encrypted values; the results are shuffled. `public_key` is the key they are
/// currently encrypted under.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(not(feature = "elgamal3"))]
pub fn rekey_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &E::RekeyInfo,
    public_key: &impl KeyProvider<PublicKeyOf<E>>,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Rekeyable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    let key = public_key.get_key();
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| item.rekey(info, &key, rng));
    Ok(shuffled(out, rng))
}

/// Transcrypt a slice of encrypted values; the results are shuffled.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(feature = "elgamal3")]
pub fn transcrypt_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &TranscryptionInfo<G>,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Transcryptable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| item.transcrypt(info, rng));
    Ok(shuffled(out, rng))
}

/// Transcrypt a slice of encrypted values; the results are shuffled. `public_key` is the key they are
/// currently encrypted under.
///
/// # Errors
///
/// Returns an error if the items do not all have the same structure.
#[cfg(not(feature = "elgamal3"))]
pub fn transcrypt_batch<G: Group, E, R>(
    encrypted: &[E],
    info: &TranscryptionInfo<G>,
    public_key: &impl KeyProvider<PublicKeyOf<E>>,
    rng: &mut R,
) -> Result<Vec<E>, BatchError>
where
    E: Transcryptable<Group = G> + HasStructure,
    R: Rng + CryptoRng,
{
    let key = public_key.get_key();
    validate_structure(encrypted)?;
    let out = map_items_with_rng(encrypted, rng, |item, rng| item.transcrypt(info, &key, rng));
    Ok(shuffled(out, rng))
}
