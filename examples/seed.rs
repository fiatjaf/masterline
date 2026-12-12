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

use std::net::Ipv4Addr;
use std::time::Duration;

use clap::Parser;
use dht::Dht;
use eyre::Result;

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

    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
