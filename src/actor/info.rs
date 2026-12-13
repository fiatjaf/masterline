use std::net::SocketAddrV4;

use crate::{DhtSizeEstimate, Id};

use super::Actor;

/// Information and statistics about this nostrline node.
#[derive(Debug, Clone)]
pub struct Info {
    id: Id,
    local_addr: SocketAddrV4,
    public_address: Option<SocketAddrV4>,
    firewalled: bool,
    dht_size_estimate: DhtSizeEstimate,
    server_mode: bool,

    routing_table_size: usize,
    signed_peers_routing_table_size: usize,
    storage_stats: StorageStats,
}

/// Counts of records currently stored by a server-mode node.
///
/// The stores are bounded LRU caches, not time-based expiry. Items are only
/// removed when a store is full, or when the node restarts.
#[derive(Debug, Clone, Copy, Default)]
pub struct StorageStats {
    /// Number of immutable values.
    pub immutable_values: usize,
    /// Number of mutable values.
    pub mutable_values: usize,
    /// Number of info hashes with announced peers.
    pub peer_info_hashes: usize,
    /// Number of announced peers.
    pub peers: usize,
    /// Number of info hashes with announced signed peers.
    pub signed_peer_info_hashes: usize,
    /// Number of announced signed peers.
    pub signed_peers: usize,
}

impl Info {
    /// This Node's [Id]
    #[must_use]
    pub fn id(&self) -> &Id {
        &self.id
    }
    /// Local UDP IPv4 socket address that this node is listening on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local_addr
    }
    /// Returns the best guess for this node's Public address.
    ///
    /// If [`crate::DhtBuilder::public_ip`] was set, this is what will be returned
    /// (plus the local port), otherwise it will rely on consensus from
    /// responding nodes voting on our public IP and port.
    #[must_use]
    pub fn public_address(&self) -> Option<SocketAddrV4> {
        self.public_address
    }
    /// Returns `true` if we cannot confirm that [`Self::public_address`] is publicly addressable.
    ///
    /// This is a best-effort flag, not a reachability proof. NAT hairpinning can make it
    /// false when external peers cannot reach us. A blocked hairpin path can make it true
    /// when they can.
    ///
    /// A false positive mainly costs other nodes. They may add us to their routing tables,
    /// send probes, and evict us after their stale timeout. If we are unreachable, we
    /// receive no inbound requests. A false positive does not allow forged writes, because
    /// tokens bind to the source IP and target.
    ///
    /// In adaptive mode, `true` prevents the switch to server mode. An explicit
    /// [`crate::DhtBuilder::server_mode`] ignores this flag. If the node is port-forwarded
    /// or public, start it in server mode.
    #[must_use]
    pub fn firewalled(&self) -> bool {
        self.firewalled
    }

    /// Returns whether or not this node is running in server mode.
    #[must_use]
    pub fn server_mode(&self) -> bool {
        self.server_mode
    }

    /// Return the estimated DHT size and the standard deviation of the estimate.
    ///
    /// [Read more](https://github.com/fiatjaf/nostrline/blob/main/docs/dht_size_estimate.md)
    #[must_use]
    pub fn dht_size_estimate(&self) -> DhtSizeEstimate {
        self.dht_size_estimate
    }

    /// Returns the size of the main routing table
    #[must_use]
    pub fn routing_table_size(&self) -> usize {
        self.routing_table_size
    }

    /// Returns the size of the routing table of nodes that support the signed peers BEP.
    #[must_use]
    pub fn signed_peers_routing_table_size(&self) -> usize {
        self.signed_peers_routing_table_size
    }

    /// Returns counts of the records currently stored by this node.
    #[must_use]
    pub fn storage_stats(&self) -> StorageStats {
        self.storage_stats
    }
}

impl From<&Actor> for Info {
    fn from(actor: &Actor) -> Self {
        Self {
            id: *actor.id(),
            public_address: actor.core.public_address,
            firewalled: actor.core.firewalled,
            server_mode: actor.core.server_mode,
            local_addr: actor.socket.local_addr(),
            dht_size_estimate: actor.core.routing_table.dht_size_estimate(),
            routing_table_size: actor.core.routing_table.size(),
            signed_peers_routing_table_size: actor.core.signed_peers_routing_table.size(),
            storage_stats: StorageStats {
                immutable_values: actor.core.server.immutable_values_len(),
                mutable_values: actor.core.server.mutable_values_len(),
                peer_info_hashes: actor.core.server.peers_info_hashes_len(),
                peers: actor.core.server.peers_len(),
                signed_peer_info_hashes: actor.core.server.signed_peers_info_hashes_len(),
                signed_peers: actor.core.server.signed_peers_len(),
            },
        }
    }
}
