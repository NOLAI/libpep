//! Core traits for encryption and decryption operations.

use crate::factors::types::{PseudonymizationInfo, RerandomizeFactor, TranscryptionInfo};
use crate::group::Group;
use rand_core::{CryptoRng, Rng};

/// A trait for encryptable data types that can be encrypted into [`Encrypted`] types.
///
/// Each type declares the key it needs via associated types:
/// - Simple types (Pseudonym, Attribute) use their specific session/global keys
/// - Long types (LongPseudonym, LongAttribute) use the same keys as their block type
/// - Complex types (PepJsonValue, EncryptedRecord) use key bundles (SessionPublicKeys,
///   GlobalPublicKeys), as they contain both pseudonyms and attributes
///
/// A caller may pass that key, or a bundle to project it from; see
/// [`KeyProvider`](crate::keys::KeyProvider). Since the key type comes from the data, a bundle
/// only ever yields the matching half, so the separation of pseudonym and attribute keys cannot
/// be crossed by passing a different argument.
///
/// # Examples
///
/// ```
/// use libpep::client::encrypt;
/// use libpep::contexts::EncryptionContext;
/// use libpep::data::simple::{ElGamalEncryptable, Pseudonym};
/// use libpep::group::Ristretto255;
/// use libpep::factors::RekeyingSecret;
/// use libpep::keys::{make_global_keys, make_session_keys};
/// use libpep::ciphersuite::Ristretto255Sha512;
///
/// let rng = &mut rand::rng();
/// let (_global_public, global_secret) = make_global_keys(rng);
/// let secret = RekeyingSecret::from(b"rekeying secret".to_vec());
/// let keys = make_session_keys(&global_secret, &EncryptionContext::from("session"), &secret);
/// let pseudonym = Pseudonym::<Ristretto255>::random(rng);
///
/// // Pseudonym uses PseudonymSessionPublicKey.
/// encrypt(&pseudonym, &keys.pseudonym.public, rng);
///
/// // Or let the session's public keys select the right half:
/// encrypt(&pseudonym, &keys.public(), rng);
///
/// // LongPseudonym uses the same key (it encrypts each block), and PepJsonValue and
/// // EncryptedRecord need the SessionPublicKeys bundle, as they contain both
/// // pseudonyms and attributes.
/// ```
pub trait Encryptable: Sized + Send + Sync {
    /// The group the data is encrypted over.
    type Group: Group;

    /// The encrypted version of this type.
    type EncryptedType: Encrypted<UnencryptedType = Self, Group = Self::Group>;

    /// The session public key type required for encryption.
    ///
    /// `Copy` so that a key can be projected out of a bundle by value; see
    /// [`KeyProvider`](crate::keys::KeyProvider). Every key type is a wrapper around a group
    /// element, so this is no restriction.
    type PublicKeyType: Copy + Send + Sync;

    /// The global public key type required for offline encryption.
    #[cfg(feature = "offline")]
    type GlobalPublicKeyType: Copy + Send + Sync;

    /// Encrypt this value using a session key.
    fn encrypt<R>(&self, public_key: &Self::PublicKeyType, rng: &mut R) -> Self::EncryptedType
    where
        R: Rng + CryptoRng;

    /// Encrypt this value using a global key (offline encryption).
    #[cfg(feature = "offline")]
    fn encrypt_global<R>(
        &self,
        public_key: &Self::GlobalPublicKeyType,
        rng: &mut R,
    ) -> Self::EncryptedType
    where
        R: Rng + CryptoRng;
}

/// A trait for encrypted data types that can be decrypted back into [`Encryptable`] types.
pub trait Encrypted: Sized + Send + Sync {
    /// The group the data is encrypted over.
    type Group: Group;

    /// The unencrypted version of this type.
    type UnencryptedType: Encryptable<EncryptedType = Self, Group = Self::Group>;

    /// The session secret key type required for decryption.
    ///
    /// `Copy` for the same reason as [`Encryptable::PublicKeyType`]: so that the key can be
    /// projected out of a bundle by value.
    type SecretKeyType: Copy + Send + Sync;

    /// The global secret key type required for offline decryption.
    #[cfg(all(feature = "offline", feature = "insecure"))]
    type GlobalSecretKeyType: Copy + Send + Sync;

    /// Decrypt this value using a session key.
    /// With the `elgamal3` feature, returns `None` if the secret key doesn't match.
    #[cfg(feature = "elgamal3")]
    fn decrypt(&self, secret_key: &Self::SecretKeyType) -> Option<Self::UnencryptedType>;

    /// Decrypt this value using a session key.
    #[cfg(not(feature = "elgamal3"))]
    fn decrypt(&self, secret_key: &Self::SecretKeyType) -> Self::UnencryptedType;

    /// Decrypt this value using a global key (offline decryption).
    /// With the `elgamal3` feature, returns `None` if the secret key doesn't match.
    #[cfg(all(feature = "offline", feature = "insecure", feature = "elgamal3"))]
    fn decrypt_global(
        &self,
        secret_key: &Self::GlobalSecretKeyType,
    ) -> Option<Self::UnencryptedType>;

    /// Decrypt this value using a global key (offline decryption).
    #[cfg(all(feature = "offline", feature = "insecure", not(feature = "elgamal3")))]
    fn decrypt_global(&self, secret_key: &Self::GlobalSecretKeyType) -> Self::UnencryptedType;

    /// Rerandomize this encrypted value, creating a binary unlinkable copy of the same message.
    #[cfg(feature = "elgamal3")]
    fn rerandomize<R>(&self, rng: &mut R) -> Self
    where
        R: Rng + CryptoRng;

    /// Rerandomize this encrypted value, creating a binary unlinkable copy of the same message.
    #[cfg(not(feature = "elgamal3"))]
    fn rerandomize<R>(
        &self,
        public_key: &<Self::UnencryptedType as Encryptable>::PublicKeyType,
        rng: &mut R,
    ) -> Self
    where
        R: Rng + CryptoRng;

    /// Rerandomize this encrypted value using a known rerandomization factor.
    #[cfg(feature = "elgamal3")]
    fn rerandomize_known(&self, factor: &RerandomizeFactor<Self::Group>) -> Self;

    /// Rerandomize this encrypted value using a known rerandomization factor.
    #[cfg(not(feature = "elgamal3"))]
    fn rerandomize_known(
        &self,
        public_key: &<Self::UnencryptedType as Encryptable>::PublicKeyType,
        factor: &RerandomizeFactor<Self::Group>,
    ) -> Self;
}

// Transcryption traits
//
// Every transcryption operation rerandomizes its input before applying the reshuffle and rekey
// factors: `pseudonymize` is an RRSK, `rekey` an RRK, and `transcrypt` one of the two.
// Rerandomization mixes fresh randomness and the current public key into the ciphertext, so that
// even a malformed input (a plaintext placed directly in the ciphertext) yields a result that is
// hidden under the receiver's key. Without it, a malicious sender could obtain the reshuffled
// pseudonym in the clear, bypassing rekeying.
//
// The `*_raw` variants apply the factors only. They are the building blocks of the rerandomizing
// variants and exist for callers that have already rerandomized (or that prove rerandomization
// separately); they must not be applied to input from an untrusted sender.
//
// Without the `elgamal3` feature a ciphertext does not carry the public key it is encrypted under,
// so the caller supplies it, as for [`Encrypted::rerandomize`]. For a single transcryptor
// this is the sender's session public key; in the distributed setting it is the key the previous
// transcryptor transcrypted towards.

/// A trait for encrypted pseudonyms that can be pseudonymized (reshuffled + rekeyed).
///
/// Pseudonymization applies both a reshuffle operation (to change the pseudonymization domain)
/// and a rekey operation (to change the encryption context), after rerandomizing the input.
///
/// This trait is only implemented by [`EncryptedPseudonym`](super::simple::EncryptedPseudonym) and `LongEncryptedPseudonym` (with the `long` feature),
/// as attributes cannot be reshuffled (they have no pseudonymization domain).
pub trait Pseudonymizable: Encrypted {
    /// Reshuffle and rekey without rerandomization (RSK). Not for untrusted input.
    fn pseudonymize_raw(&self, info: &PseudonymizationInfo<Self::Group>) -> Self;

    /// Rerandomize, reshuffle and rekey (RRSK) from one domain and context to another.
    #[cfg(feature = "elgamal3")]
    fn pseudonymize<R>(&self, info: &PseudonymizationInfo<Self::Group>, rng: &mut R) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(rng).pseudonymize_raw(info)
    }

    /// Rerandomize, reshuffle and rekey (RRSK) from one domain and context to another.
    /// `public_key` is the key the ciphertext is currently encrypted under.
    #[cfg(not(feature = "elgamal3"))]
    fn pseudonymize<R>(
        &self,
        info: &PseudonymizationInfo<Self::Group>,
        public_key: &<Self::UnencryptedType as Encryptable>::PublicKeyType,
        rng: &mut R,
    ) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(public_key, rng).pseudonymize_raw(info)
    }
}

/// A trait for encrypted types that can be rekeyed (encryption context change).
///
/// Rekeying changes the encryption context without changing the underlying value.
/// For pseudonyms, this only changes the encryption key (not the domain).
/// For attributes, this is the only transcryption operation available.
pub trait Rekeyable: Encrypted {
    /// The type of rekey information required for this encrypted type.
    type RekeyInfo: Send + Sync;

    /// Rekey without rerandomization (RK). Not for untrusted input.
    fn rekey_raw(&self, info: &Self::RekeyInfo) -> Self;

    /// Rerandomize and rekey (RRK) from one encryption context to another.
    #[cfg(feature = "elgamal3")]
    fn rekey<R>(&self, info: &Self::RekeyInfo, rng: &mut R) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(rng).rekey_raw(info)
    }

    /// Rerandomize and rekey (RRK) from one encryption context to another.
    /// `public_key` is the key the ciphertext is currently encrypted under.
    #[cfg(not(feature = "elgamal3"))]
    fn rekey<R>(
        &self,
        info: &Self::RekeyInfo,
        public_key: &<Self::UnencryptedType as Encryptable>::PublicKeyType,
        rng: &mut R,
    ) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(public_key, rng).rekey_raw(info)
    }
}

/// A trait for encrypted types that can be transcrypted.
///
/// Transcryption combines domain change and encryption context change:
/// - For pseudonyms: applies both pseudonymization (reshuffle + rekey)
/// - For attributes: applies only rekeying (no reshuffle possible)
/// - For JSON values: recursively transcrypts all nested values
pub trait Transcryptable: Encrypted {
    /// Transcrypt without rerandomization. Not for untrusted input.
    fn transcrypt_raw(&self, info: &TranscryptionInfo<Self::Group>) -> Self;

    /// Rerandomize and transcrypt (RRSK for pseudonyms, RRK for attributes).
    #[cfg(feature = "elgamal3")]
    fn transcrypt<R>(&self, info: &TranscryptionInfo<Self::Group>, rng: &mut R) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(rng).transcrypt_raw(info)
    }

    /// Rerandomize and transcrypt (RRSK for pseudonyms, RRK for attributes).
    /// `public_key` is the key the ciphertext is currently encrypted under.
    #[cfg(not(feature = "elgamal3"))]
    fn transcrypt<R>(
        &self,
        info: &TranscryptionInfo<Self::Group>,
        public_key: &<Self::UnencryptedType as Encryptable>::PublicKeyType,
        rng: &mut R,
    ) -> Self
    where
        R: Rng + CryptoRng,
    {
        self.rerandomize(public_key, rng).transcrypt_raw(info)
    }
}

/// A trait for encrypted types that have a structure that must be validated during batch operations.
///
/// Types implementing this trait require all items in a batch to have the same structure
/// (e.g., same number of pseudonyms/attributes in records, same JSON shape, etc.).
#[cfg(feature = "batch")]
pub trait HasStructure {
    /// The type representing the structure of this encrypted value.
    type Structure: PartialEq + std::fmt::Debug;

    /// Get the structure of this encrypted value.
    fn structure(&self) -> Self::Structure;
}
