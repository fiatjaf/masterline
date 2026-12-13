# nostrline

a DHT like BitTorrent Mainline, but with secp256k1 keys.

`nostrline` is a separate DHT network, it uses the same Kademlia routing and BEP 5 message format, but identities, mutable items, and signed peer announcements use secp256k1 keys and BIP-340/NIP-01 Nostr signatures instead of ed25519.

this library is a fork of https://github.com/nuhvi/mainline and mostly tailored to be used with https://github.com/fiatjaf/pakrr.

## usage

```rust,no_run
use nostrline::{Config, Dht};

let dht = Dht::new(Config::default()).unwrap();
println!("{}", dht.info().routing_table_size());
```
