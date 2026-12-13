//! End-to-end smoke test for mutable items and signed peers using
//! secp256k1/BIP340 keys.
//!
//! It runs against an in-process testnet, so it never touches the public DHT
//! (whose nodes only accept Ed25519 signatures).
//!
//! ```sh
//! cargo run --example local_secp256k1
//! ```

use eyre::{eyre, Result};
use nostrline::{Dht, Id, MutableItem, SigningKey, Testnet};

fn main() -> Result<()> {
    let testnet = Testnet::new(10)?;
    let dht = Dht::builder().bootstrap(&testnet.bootstrap).build()?;

    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| eyre!("failed to generate random bytes"))?;
    let signer = SigningKey::from_slice(&seed).map_err(|_| eyre!("invalid signing key"))?;

    let mut public_key = [0; 32];
    public_key.copy_from_slice(signer.verifying_key().to_bytes().as_slice());

    let value = b"hello secp256k1";
    let item = MutableItem::new(&signer, value, 1, None);
    dht.put_mutable(item, None)?;

    let found = dht
        .get_mutable_most_recent(&public_key, None)
        .ok_or_else(|| eyre!("mutable item was not found"))?;

    if found.value() != value.as_slice() {
        return Err(eyre!("mutable item value mismatch"));
    }
    println!(
        "mutable item round-trip: ok ({} bytes, seq {})",
        found.value().len(),
        found.seq()
    );

    let info_hash = Id::random();
    dht.announce_signed_peer(info_hash, &signer)?;

    let peers = dht
        .get_signed_peers(info_hash)
        .next()
        .ok_or_else(|| eyre!("signed peers were not found"))?;

    if !peers.iter().any(|peer| peer.key() == &public_key) {
        return Err(eyre!("announced key not found in signed peers"));
    }
    println!("signed peer round-trip: ok");

    Ok(())
}
