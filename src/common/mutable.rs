//! Helper functions and structs for mutable items.

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use k256::schnorr::{
    signature::{Signer, Verifier},
    Signature, SigningKey, VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha1_smol::Sha1;

use crate::Id;

use super::{verifying_key_bytes, PutMutableRequestArguments};

/// Maximum salt length in BEP 44.
const MAX_SALT_SIZE: usize = 64;

/// Kind of the Nostr event used as a signing envelope for Pakrr packets.
const NOSTR_EVENT_KIND: u64 = 20007;

/// BEP44 mutable-item message layout.
///
/// The `sig` field is a Pakrr Nostr event signature, not BEP44's bencode
/// signature.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MutableItem {
    /// hash of the key and optional salt
    target: Id,
    /// secp256k1 (BIP340 x-only) public key
    key: [u8; 32],
    /// sequence number
    pub(crate) seq: i64,
    /// mutable value
    pub(crate) value: Box<[u8]>,
    /// secp256k1 (BIP340) signature
    #[serde(with = "serde_bytes")]
    signature: [u8; 64],
    /// Optional salt
    salt: Option<Box<[u8]>>,
}

impl MutableItem {
    /// Create a new mutable item from a signing key, value, sequence number and optional salt.
    ///
    /// The value is signed through the Pakrr Nostr event envelope. `seq` is in
    /// microseconds, while the signed event's `created_at` is the corresponding
    /// whole second.
    #[must_use]
    pub fn new(signer: &SigningKey, value: &[u8], seq: i64, salt: Option<&[u8]>) -> Self {
        let key = verifying_key_bytes(signer.verifying_key());
        let created_at = u64::try_from(seq).unwrap_or_default() / 1_000_000;
        let event = nostr_event(&key, created_at, value);
        let signature = signer.sign(event.as_bytes());

        Self::new_signed_unchecked(key, signature.to_bytes(), value, seq, salt)
    }

    /// Return the target of a [`MutableItem`] by hashing its `public_key` and an optional `salt`
    #[must_use]
    pub fn target_from_key(public_key: &[u8; 32], salt: Option<&[u8]>) -> Id {
        let mut encoded = vec![];

        encoded.extend(public_key);

        if let Some(salt) = salt {
            encoded.extend(salt);
        }

        let mut hasher = Sha1::new();
        hasher.update(&encoded);
        let bytes = hasher.digest().bytes();

        bytes.into()
    }

    /// Create a new mutable item from an already signed value.
    #[must_use]
    pub fn new_signed_unchecked(
        key: [u8; 32],
        signature: [u8; 64],
        value: &[u8],
        seq: i64,
        salt: Option<&[u8]>,
    ) -> Self {
        Self {
            target: MutableItem::target_from_key(&key, salt),
            key,
            value: value.into(),
            seq,
            signature,
            salt: salt.map(std::convert::Into::into),
        }
    }

    pub(crate) fn from_dht_message(
        target: Id,
        key: &[u8],
        v: Box<[u8]>,
        seq: i64,
        signature: &[u8],
        salt: Option<Box<[u8]>>,
    ) -> Result<Self, MutableError> {
        if salt
            .as_deref()
            .is_some_and(|salt| salt.len() > MAX_SALT_SIZE)
        {
            return Err(MutableError::SaltTooLong);
        }

        let key =
            VerifyingKey::from_slice(key).map_err(|_| MutableError::InvalidMutablePublicKey)?;

        let signature =
            Signature::from_slice(signature).map_err(|_| MutableError::InvalidMutableSignature)?;

        if !verify_nostr_event(&key, &v, seq, &signature) {
            return Err(MutableError::InvalidMutableSignature);
        }

        let key = verifying_key_bytes(&key);
        let derived = MutableItem::target_from_key(&key, salt.as_deref());
        if derived != target {
            return Err(MutableError::TargetMismatch);
        }

        Ok(Self {
            target,
            key,
            value: v,
            seq,
            signature: signature.to_bytes(),
            salt,
        })
    }

    // === Getters ===

    /// Returns the target (info hash) of this item.
    #[must_use]
    pub fn target(&self) -> &Id {
        &self.target
    }

    /// Returns a reference to the 32 bytes secp256k1 (BIP340 x-only) public key of this item.
    #[must_use]
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Returns a byte slice of the value of this item.
    #[must_use]
    pub fn value(&self) -> &[u8] {
        &self.value
    }

    /// Returns the `seq` (sequence) number of this item.
    #[must_use]
    pub fn seq(&self) -> i64 {
        self.seq
    }

    /// Returns the signature over this item.
    #[must_use]
    pub fn signature(&self) -> &[u8; 64] {
        &self.signature
    }

    /// Returns the `Salt` value used for generating the
    /// [`Self::target`] if any.
    #[must_use]
    pub fn salt(&self) -> Option<&[u8]> {
        self.salt.as_deref()
    }

    // === Compare ===

    /// Returns whether `self` replaces `other` as the most recent item.
    ///
    /// A higher `seq` wins. It compares the values only when the two `seq`
    /// values are equal.
    #[must_use]
    pub(crate) fn is_more_recent_than(&self, other: &MutableItem) -> bool {
        self.seq() > other.seq() || (self.seq() == other.seq() && self.value() > other.value())
    }
}

/// Verify a Pakrr packet signature.
///
/// Pakrr signs a NIP-01 Nostr event with kind `20007`, no tags, `created_at`
/// equal to the DHT sequence number divided by 1,000,000 (the packet timestamp
/// in seconds), and the packet bytes base64-encoded in `content`. The DHT
/// stores the packet bytes directly, so the event is reconstructed here instead
/// of being stored.
fn verify_nostr_event(key: &VerifyingKey, value: &[u8], seq: i64, signature: &Signature) -> bool {
    let timestamp_micros = u64::try_from(seq).unwrap_or_default();
    let created_at = timestamp_micros / 1_000_000;
    let event = nostr_event(&verifying_key_bytes(key), created_at, value);

    key.verify(event.as_bytes(), signature).is_ok()
}

fn nostr_event(public_key: &[u8; 32], created_at: u64, value: &[u8]) -> String {
    let pubkey: String = public_key
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let content = BASE64.encode(value);

    format!("[0,\"{pubkey}\",{created_at},{NOSTR_EVENT_KIND},[],\"{content}\"]")
}

/// Error returned when a mutable item is invalid.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum MutableError {
    /// Invalid mutable item signature
    #[error("Invalid mutable item signature")]
    InvalidMutableSignature,

    /// Invalid mutable item public key
    #[error("Invalid mutable item public key")]
    InvalidMutablePublicKey,

    /// The item's target is not `sha1(k[+salt])` of its public key
    #[error("Mutable item target does not match its public key")]
    TargetMismatch,

    /// The salt is longer than the BEP 44 limit
    #[error("Mutable item salt is longer than 64 bytes")]
    SaltTooLong,
}

impl PutMutableRequestArguments {
    /// Create the arguments of a put request for a mutable item.
    ///
    /// `cas` is usually the [`MutableItem::seq`] of the most recent item.
    #[must_use]
    pub fn from_item(item: MutableItem, cas: Option<i64>) -> Self {
        Self {
            target: item.target,
            v: item.value,
            k: item.key,
            seq: item.seq,
            sig: item.signature,
            salt: item.salt,
            cas,
        }
    }

    /// Return the target that the key and the salt hash to.
    #[must_use]
    pub fn target(&self) -> &Id {
        &self.target
    }
}

impl From<MutableItem> for PutMutableRequestArguments {
    fn from(item: MutableItem) -> Self {
        Self::from_item(item, None)
    }
}

impl From<PutMutableRequestArguments> for MutableItem {
    fn from(request: PutMutableRequestArguments) -> Self {
        Self {
            target: request.target,
            value: request.v,
            key: request.k,
            seq: request.seq,
            signature: request.sig,
            salt: request.salt,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::test_signing_key;

    #[test]
    fn nostr_event_signature_is_accepted() {
        let signer = test_signing_key([7; 32]);
        let key = verifying_key_bytes(signer.verifying_key());
        let value = b"packet bytes";
        let seq = 1_700_000_000_123_456_i64;
        let created_at = u64::try_from(seq).unwrap_or_default() / 1_000_000;

        let event = nostr_event(&key, created_at, value);
        let signature = signer.sign(event.as_bytes());
        let target = MutableItem::target_from_key(&key, None);

        let result = MutableItem::from_dht_message(
            target,
            &key,
            value.to_vec().into(),
            seq,
            &signature.to_bytes(),
            None,
        );

        assert!(result.is_ok());
    }

    #[test]
    fn nostr_event_signature_is_bound_to_value_and_created_at_second() {
        let signer = test_signing_key([7; 32]);
        let key = verifying_key_bytes(signer.verifying_key());
        let value = b"packet bytes";
        let seq = 1_700_000_000_000_000_i64;
        let created_at = u64::try_from(seq).unwrap_or_default() / 1_000_000;
        let target = MutableItem::target_from_key(&key, None);

        let event = nostr_event(&key, created_at, value);
        let signature = signer.sign(event.as_bytes());

        let other_value = b"other packet bytes";

        assert!(matches!(
            MutableItem::from_dht_message(
                target,
                &key,
                other_value.to_vec().into(),
                seq,
                &signature.to_bytes(),
                None,
            ),
            Err(MutableError::InvalidMutableSignature)
        ));

        // The signature binds the timestamp at whole-second precision.
        assert!(MutableItem::from_dht_message(
            target,
            &key,
            value.to_vec().into(),
            seq + 1,
            &signature.to_bytes(),
            None,
        )
        .is_ok());

        assert!(matches!(
            MutableItem::from_dht_message(
                target,
                &key,
                value.to_vec().into(),
                seq + 1_000_000,
                &signature.to_bytes(),
                None,
            ),
            Err(MutableError::InvalidMutableSignature)
        ));
    }

    /// A mutable item must be bound to its key: BEP 44 defines
    /// `target = sha1(k[+salt])`, so an item signed by key `K` may only be
    /// stored/served at `target_from_key(K, salt)`. we used to accept an
    /// item at any target as long as its signature verified against its own
    /// `k`, letting an attacker substitute a record they signed with their own
    /// key at a victim's target (see the nostrline "record substitution" `PoC`).
    ///
    /// Thanks to daniel@makrotopia.org for disclosure.
    #[test]
    fn mutable_item_must_be_bound_to_its_key() {
        let attacker = test_signing_key([0xa1; 32]);
        let victim = test_signing_key([0xfe; 32]);
        let victim_key = verifying_key_bytes(victim.verifying_key());
        let victim_target = MutableItem::target_from_key(&victim_key, None);

        let value = b"ATTACKER-CONTROLLED RECORD";
        let seq = 1;
        let attacker_key = verifying_key_bytes(attacker.verifying_key());
        let created_at = u64::try_from(seq).unwrap_or_default() / 1_000_000;
        let event = nostr_event(&attacker_key, created_at, value);
        let signature = attacker.sign(event.as_bytes());

        let result = MutableItem::from_dht_message(
            victim_target,
            &attacker_key,
            value.to_vec().into(),
            seq,
            &signature.to_bytes(),
            None,
        );

        assert!(result.is_err());
    }

    #[test]
    fn mutable_item_rejects_invalid_key_and_signature() {
        // `0xff..ff` is larger than the field modulus, so it is not a valid
        // x-only secp256k1 public key.
        let invalid_key: [u8; 32] = [0xff; 32];
        let target = MutableItem::target_from_key(&invalid_key, None);

        let result = MutableItem::from_dht_message(
            target,
            &invalid_key,
            b"value".to_vec().into(),
            1,
            &[0; 64],
            None,
        );

        assert!(matches!(result, Err(MutableError::InvalidMutablePublicKey)));

        // A valid key with an all-zero signature must be rejected too.
        let signer = test_signing_key([7; 32]);
        let key = verifying_key_bytes(signer.verifying_key());
        let target = MutableItem::target_from_key(&key, None);

        let result = MutableItem::from_dht_message(
            target,
            &key,
            b"value".to_vec().into(),
            1,
            &[0; 64],
            None,
        );

        assert!(matches!(result, Err(MutableError::InvalidMutableSignature)));
    }

    #[test]
    fn mutable_item_salt_is_at_most_64_bytes() {
        let signer = test_signing_key([7; 32]);
        let validate = |salt: &[u8]| {
            let item = MutableItem::new(&signer, b"value", 1, Some(salt));
            MutableItem::from_dht_message(
                *item.target(),
                &verifying_key_bytes(signer.verifying_key()),
                item.value().to_vec().into(),
                item.seq(),
                item.signature(),
                Some(salt.to_vec().into()),
            )
        };

        assert!(validate(&[0x55; 64]).is_ok());
        assert!(validate(&[0x55; 65]).is_err());
    }

    #[test]
    fn higher_seq_is_more_recent() {
        let signer = test_signing_key([7; 32]);
        let item = |seq, value: &[u8]| MutableItem::new(&signer, value, seq, None);
        // A higher seq wins, whatever the value.
        assert!(item(2, b"a").is_more_recent_than(&item(1, b"b")));
        assert!(!item(1, b"b").is_more_recent_than(&item(2, b"a")));
        // For equal seq the greater value wins, so all readers settle on the same item.
        assert!(item(1, b"b").is_more_recent_than(&item(1, b"a")));
        assert!(!item(1, b"a").is_more_recent_than(&item(1, b"b")));
        assert!(!item(1, b"a").is_more_recent_than(&item(1, b"a")));
    }
}
