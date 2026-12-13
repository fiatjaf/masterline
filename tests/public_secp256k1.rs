//! Integration test against a live, public secp256k1 DHT.
//!
//! Ignored by default because it requires deployed seed nodes. Start seeds with
//! `cargo run --release --example seed`, then run:
//!
//! ```sh
//! SECP256K1_DHT_BOOTSTRAP=203.0.113.10:6881,198.51.100.20:6881 \
//!     cargo test --test public_secp256k1 -- --ignored --nocapture
//! ```

use std::env;
use std::thread;
use std::time::Duration;

use eyre::{eyre, Result};
use nostrline::{Dht, Id, MutableItem, SigningKey};

fn bootstrap_nodes() -> Result<Vec<String>> {
    let raw = env::var("SECP256K1_DHT_BOOTSTRAP").map_err(|_| {
        eyre!("set SECP256K1_DHT_BOOTSTRAP to a comma-separated list of seed addresses")
    })?;

    let nodes = raw
        .split(',')
        .map(str::trim)
        .filter(|node| !node.is_empty())
        .map(ToString::to_string)
        .collect::<Vec<_>>();

    if nodes.is_empty() {
        return Err(eyre!("SECP256K1_DHT_BOOTSTRAP contains no addresses"));
    }

    Ok(nodes)
}

fn random_signer() -> Result<SigningKey> {
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|_| eyre!("failed to generate random bytes"))?;
    SigningKey::from_slice(&seed).map_err(|_| eyre!("generated an invalid signing key"))
}

#[test]
#[ignore = "requires a live secp256k1 DHT and SECP256K1_DHT_BOOTSTRAP"]
fn public_mutable_and_signed_peer_round_trip() -> Result<()> {
    let seeds = bootstrap_nodes()?;

    let dht = Dht::builder().bootstrap(&seeds).build()?;
    if !dht.bootstrapped() {
        return Err(eyre!("failed to bootstrap from {seeds:?}"));
    }

    let signer = random_signer()?;
    let public_key: [u8; 32] = signer.verifying_key().to_bytes().into();

    let value = b"public secp256k1 DHT round-trip";
    let item = MutableItem::new(&signer, value, 1, None);
    dht.put_mutable(item, None)?;

    let mut found = None;
    for _ in 0..10 {
        if let Some(item) = dht.get_mutable_most_recent(&public_key, None) {
            found = Some(item);
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }

    let found = found.ok_or_else(|| eyre!("mutable item was not found"))?;
    assert_eq!(found.value(), value.as_slice());

    let info_hash = Id::random();
    dht.announce_signed_peer(info_hash, &signer)?;

    let mut found = false;
    for _ in 0..10 {
        found = dht
            .get_signed_peers(info_hash)
            .flatten()
            .any(|peer| peer.key() == &public_key);
        if found {
            break;
        }
        thread::sleep(Duration::from_secs(1));
    }

    assert!(found, "signed peer announcement was not found");
    Ok(())
}
