# Mainline

Simple, robust, `BitTorrent`'s [Mainline DHT](https://en.wikipedia.org/wiki/Mainline_DHT) implementation.

This library is focused on being the best and simplest Rust client for Mainline, especially focused on reliable and fast time-to-first-response.

It should work as a routing / storing node (server mode) as well, and has been running in production for many months without an issue.
However if you are concerned about spam or `DoS`, you should consider implementing [rate limiting](#rate-limiting).

**[API Docs](https://docs.rs/dht/latest/dht/)**

## Getting started

Check the [Examples](https://github.com/nuhvi/mainline/tree/main/examples).

## Features

> **Note:** This fork uses secp256k1 with [BIP340](https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki)
> Schnorr signatures over x-only public keys for mutable items and signed peer
> announcements, instead of Ed25519. It is not wire-compatible with standard
> Mainline DHT implementations for those two features. Routing, peer discovery
> and immutable values are unaffected.

### Client

Running as a client, means you can store and query for values on the DHT, but not accept any incoming requests.

```rust
use dht::Dht;

let dht = Dht::client().unwrap();
```

Supported BEPs:
- [x] [BEP_0005 DHT Protocol](https://www.bittorrent.org/beps/bep_0005.html)
- [x] [BEP_0042 DHT Security extension](https://www.bittorrent.org/beps/bep_0042.html)
- [x] [BEP_0043 Read-only DHT Nodes](https://www.bittorrent.org/beps/bep_0043.html)
- [x] [BEP_0044 Storing arbitrary data in the DHT](https://www.bittorrent.org/beps/bep_0044.html)
- [x] [BEP_???? Announce and lookup signed peers](https://github.com/bittorrent/bittorrent.org/pull/174).

This implementation also includes [measures against Vertical Sybil Attacks](https://github.com/Nuhvi/mainline/blob/main/docs/censorship-resistance.md#vertical-sybil-attacks).

### Server

Running as a server is the same as a client, but you also respond to incoming requests and serve as a routing and storing node, supporting the general routing of the DHT, and contributing to the storage capacity of the DHT.

```rust
use dht::Dht;

let dht = Dht::server().unwrap(); // or `Dht::builder().server_mode().build();`
```

Supported BEPs:
- [x] [BEP_0005 DHT Protocol](https://www.bittorrent.org/beps/bep_0005.html)
- [x] [BEP_0042 DHT Security extension](https://www.bittorrent.org/beps/bep_0042.html)
- [x] [BEP_0043 Read-only DHT Nodes](https://www.bittorrent.org/beps/bep_0043.html)
- [x] [BEP_0044 Storing arbitrary data in the DHT](https://www.bittorrent.org/beps/bep_0044.html)
- [x] [BEP_???? Announce and lookup signed peers](https://github.com/bittorrent/bittorrent.org/pull/174).

#### Rate limiting

The server implementation has no rate-limiting, you can run your own [request filter](./examples/request_filter.rs) and apply your custom rate-limiting.
However, that limit/block will only apply _after_ parsing incoming messages, and it won't affect handling incoming responses.

### Adaptive mode

The default Adaptive mode starts the node in client mode. After 15 minutes, it switches to server mode if a self-ping confirms the public address.
This way nodes that can serve as routing nodes (accessible and less likely to churn) serve as such.

The self-ping is a best-effort heuristic. NAT hairpinning can give a false positive. A blocked hairpin path can give a false negative.
A false positive mainly costs other nodes: they may add the node to their routing tables, send probes, and evict it after their stale timeout.
The node itself may receive no inbound traffic if it is unreachable. A false positive cannot forge writes, because the write token binds to the source IP and target.

If you port-forward the node or run a public service such as iroh-dns-server, start in Server mode instead of relying on adaptive mode.
Call `Dht::builder().server_mode().build()`. You can optionally add your known public IP so the node does not depend on votes from responding nodes:
`Dht::builder().server_mode().public_ip(ip).build()`, where `ip` is your `Ipv4Addr`.

## Bootstrapping a new secp256k1 network

The public Mainline DHT only accepts Ed25519-signed mutable items and signed peer announcements, so a secp256k1 network needs its own seed nodes. Routing, node IDs, immutable values and peer discovery are curve-agnostic; the networks differ operationally in their bootstrap lists.

1. Run at least one long-lived, publicly reachable seed node with UDP open:

   ```sh
   cargo run --release --example seed -- --port 6881 --public-ip 203.0.113.10
   ```

2. Run additional seeds that bootstrap from the existing ones:

   ```sh
   cargo run --release --example seed -- --port 6881 --public-ip 198.51.100.20 \
       --bootstrap 203.0.113.10:6881
   ```

3. Configure clients to use only those seeds:

   ```rust,no_run
   use dht::Dht;

   let dht = Dht::builder()
       .bootstrap(&["203.0.113.10:6881", "198.51.100.20:6881"])
       .build()
       .unwrap();
   ```

   Do not use `Dht::client()` or `extra_bootstrap()` with the default Mainline routers: routing is curve-agnostic, so a client that talks to Mainline will merge both networks. A distinct port and a published seed list are the only network separation the protocol provides.

4. Test the live network:

   ```sh
   SECP256K1_DHT_BOOTSTRAP=203.0.113.10:6881,198.51.100.20:6881 \
       cargo test --test public_secp256k1 -- --ignored --nocapture
   ```

There is no decentralized way to start a network with zero nodes: someone has to operate the first reachable seed, and clients have to be told its address. Publishing the seed list via DNS (as Mainline does) is the usual next step.

## Acknowledgment

This implementation was possible thanks to [Webtorrent's Bittorrent-dht](https://github.com/webtorrent/bittorrent-dht) as a reference,
and [Rustydht-lib](https://github.com/raptorswing/rustydht-lib) that saved me a lot of time, especially at the serialization and deserialization of Bencode messages.
