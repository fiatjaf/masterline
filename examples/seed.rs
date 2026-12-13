//! Run a seed/routing node for a secp256k1-based DHT.
//!
//! Start the first node with no bootstrap peers, then point later nodes at it:
//!
//! ```sh
//! # First seed (public host, UDP port reachable from the internet).
//! cargo run --release --example seed -- --port 6881 --public-ip 203.0.113.10
//!
//! # Additional seed joining the first one.
//! cargo run --release --example seed -- --port 6881 --public-ip 198.51.100.20 \
//!     --bootstrap 203.0.113.10:6881
//! ```
//!
//! It prints routing-table changes and how many records it currently stores.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use clap::Parser;
use eyre::Result;
use nostrline::Dht;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// UDP port to listen on.
    #[arg(long, default_value_t = 6881)]
    port: u16,

    /// Public IPv4 address, used to derive a BEP 42 secure node Id.
    #[arg(long)]
    public_ip: Option<Ipv4Addr>,

    /// Existing seed nodes to bootstrap from, comma-separated.
    #[arg(long, value_delimiter = ',')]
    bootstrap: Vec<String>,

    /// Seconds between peer and storage statistics.
    #[arg(long, default_value_t = 60)]
    stats_interval: u64,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let mut builder = Dht::builder();
    builder.port(cli.port).server_mode();

    if let Some(public_ip) = cli.public_ip {
        builder.public_ip(public_ip);
    }

    if cli.bootstrap.is_empty() {
        builder.no_bootstrap();
    } else {
        builder.bootstrap(&cli.bootstrap);
    }

    let dht = builder.build()?;

    if !cli.bootstrap.is_empty() {
        let _ = dht.bootstrapped();
    }

    let info = dht.info();

    println!("node id: {}", info.id());
    println!("listening on: {}", info.local_addr());

    if let Some(public_address) = info.public_address() {
        println!("public address: {public_address}");
        println!("share as --bootstrap {public_address}");
    } else {
        println!(
            "share as --bootstrap <public-ip>:{}",
            info.local_addr().port()
        );
    }

    println!("seed node running, press Ctrl-C to stop");

    let start = Instant::now();
    let mut known_peers = HashSet::new();
    let interval = Duration::from_secs(cli.stats_interval.max(1));

    loop {
        print_status(&dht, &mut known_peers, start);
        std::thread::sleep(interval);
    }
}

fn print_status(dht: &Dht, known_peers: &mut HashSet<String>, start: Instant) {
    let peers = dht.to_bootstrap().into_iter().collect::<HashSet<_>>();

    for peer in peers.difference(known_peers) {
        println!(
            "[{:>7.1}s] peer joined: {peer}",
            start.elapsed().as_secs_f64()
        );
    }

    for peer in known_peers.difference(&peers) {
        println!(
            "[{:>7.1}s] peer left:   {peer}",
            start.elapsed().as_secs_f64()
        );
    }

    *known_peers = peers;

    let info = dht.info();
    let stats = info.storage_stats();
    let dht_size = info.dht_size_estimate().size;

    println!(
        "[{:>7.1}s] routing nodes: {} (signed peers table: {}), dht size estimate: {} | \
         stored: {} immutable + {} mutable values, {} peers in {} infohashes, \
         {} signed peers in {} infohashes",
        start.elapsed().as_secs_f64(),
        info.routing_table_size(),
        info.signed_peers_routing_table_size(),
        dht_size,
        stats.immutable_values,
        stats.mutable_values,
        stats.peers,
        stats.peer_info_hashes,
        stats.signed_peers,
        stats.signed_peer_info_hashes,
    );
}
