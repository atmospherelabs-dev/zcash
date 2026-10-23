use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use parking_lot::RwLock;
use ziggurat_core_crawler::connection::KnownConnection;
use ziggurat_zcash::protocol::payload::{ProtocolVersion, VarStr};

/// The elapsed time before a connection should be regarded as inactive.
pub const LAST_SEEN_CUTOFF: u64 = 10 * 60;
pub const VERIFIED_WINDOW_SECS: u64 = 60 * 60;
pub const CHAIN_PROOF_TIMEOUT_SECS: u64 = 30;
pub const CHAIN_PROOF: &str = "zcash-mainnet-checkpoint-v1";
pub const CHAIN_BLOCK_HASH: &str =
    "00000000001cfe8c0d46d5f8a7f107546d56168fb5ab1cd66c8033390de10418";
/// Match the crawler wire decoder's maximum addresses per Addr frame.
pub const MAX_GOSSIP_TARGETS_PER_SOURCE: usize = 1_000;

/// A directed address advertisement received in the advertiser's current session.
/// The peer's advertised address timestamp is deliberately not used.
#[derive(Debug, Clone, Copy)]
pub struct GossipObservation {
    pub observed_at: Instant,
    pub observed_at_ms: u64,
}

pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub enum ConnectionState {
    /// The node is not connected.
    #[default]
    Disconnected,
    /// The node is connected.
    Connected,
}

/// A node encountered in the network or obtained from one of the peers.
#[derive(Debug, Default, Clone)]
pub struct KnownNode {
    // The address is omitted, as it's a key in the owning HashMap.
    /// The last time the node was successfully connected to.
    pub last_connected: Option<Instant>,
    pub last_attempt: Option<Instant>,
    pub version_received: bool,
    pub verack_received: bool,
    pub last_verified: Option<Instant>,
    pub last_verified_at_ms: Option<u64>,
    /// A proof is scoped to the current TCP session, never inferred from a user agent or port.
    pub chain_proof_requested_at: Option<Instant>,
    pub chain_proof_completed: bool,
    pub last_chain_verified: Option<Instant>,
    pub chain_verified_at_ms: Option<u64>,
    /// Current-session gossip only; candidate targets have no reachability implied.
    pub gossip: HashMap<SocketAddr, GossipObservation>,
    /// The time it took to complete a connection.
    pub handshake_time: Option<Duration>,
    /// The node's protocol version.
    pub protocol_version: Option<ProtocolVersion>,
    /// The node's user agent.
    pub user_agent: Option<VarStr>,
    /// The node's block height.
    pub start_height: Option<i32>,
    /// The number of services supported by the node.
    pub services: Option<u64>,
    /// The number of subsequent connection errors.
    pub connection_failures: u8,
    /// The node's state.
    pub state: ConnectionState,
}

impl KnownNode {
    /// Discard prior session evidence before attempting a new connection. A failed
    /// or wrong-chain reconnect must not inherit an endpoint's old qualification.
    pub fn begin_attempt(&mut self, now: Instant) {
        self.last_attempt = Some(now);
        self.version_received = false;
        self.verack_received = false;
        self.invalidate_chain_proof();
    }

    pub fn invalidate_chain_proof(&mut self) {
        self.gossip.clear();
        self.chain_proof_requested_at = None;
        self.chain_proof_completed = false;
        self.last_chain_verified = None;
        self.chain_verified_at_ms = None;
    }

    pub fn recently_verified(&self) -> bool {
        self.chain_proof_completed
            && self
                .last_verified
                .is_some_and(|t| t.elapsed().as_secs() < VERIFIED_WINDOW_SECS)
            && self
                .last_chain_verified
                .is_some_and(|t| t.elapsed().as_secs() < VERIFIED_WINDOW_SECS)
    }

    /// Record the actual version/verack time once, and request one chain proof.
    /// Returns true only when this session has newly completed its handshake.
    pub fn record_verification(&mut self) -> bool {
        if self.version_received
            && self.verack_received
            && self.chain_proof_requested_at.is_none()
            && !self.chain_proof_completed
        {
            self.handshake_time = self.last_attempt.map(|t| t.elapsed());
            let now = Instant::now();
            self.last_verified = Some(now);
            self.last_verified_at_ms = Some(unix_ms());
            self.chain_proof_requested_at = Some(now);
            return true;
        }
        false
    }

    pub fn chain_proof_pending(&self) -> bool {
        self.version_received
            && self.verack_received
            && self
                .chain_proof_requested_at
                .is_some_and(|t| t.elapsed().as_secs() < CHAIN_PROOF_TIMEOUT_SECS)
            && !self.chain_proof_completed
    }

    pub fn chain_proof_timed_out(&self) -> bool {
        self.chain_proof_requested_at.is_some_and(|t| {
            !self.chain_proof_completed && t.elapsed().as_secs() >= CHAIN_PROOF_TIMEOUT_SECS
        })
    }

    /// Called only after the requested header's hash and parent were checked.
    /// An unsolicited, duplicate, or late response cannot extend freshness.
    pub fn record_chain_verification(&mut self) -> bool {
        if !self.chain_proof_pending() {
            return false;
        }
        self.last_chain_verified = Some(Instant::now());
        self.chain_verified_at_ms = Some(unix_ms());
        self.chain_proof_completed = true;
        true
    }
}

/// The list of nodes and connections the crawler is aware of.
#[derive(Default)]
pub struct KnownNetwork {
    pub nodes: RwLock<HashMap<SocketAddr, KnownNode>>,
    pub connections: RwLock<HashSet<KnownConnection>>,
}

impl KnownNetwork {
    /// Atomically qualify the advertiser and record directed, bounded gossip.
    /// Targets enter discovery as candidates, never as verified active nodes.
    pub fn record_qualified_addrs(
        &self,
        source: SocketAddr,
        listening_addrs: &[SocketAddr],
    ) -> bool {
        let mut nodes = self.nodes.write();
        {
            let Some(node) = nodes.get_mut(&source) else {
                return false;
            };
            if !node.recently_verified() {
                return false;
            }
            node.gossip.retain(|_, observation| {
                observation.observed_at.elapsed().as_secs() < LAST_SEEN_CUTOFF
            });
            let observation = GossipObservation {
                observed_at: Instant::now(),
                observed_at_ms: unix_ms(),
            };
            for addr in listening_addrs.iter().take(MAX_GOSSIP_TARGETS_PER_SOURCE) {
                if *addr != source
                    && (node.gossip.contains_key(addr)
                        || node.gossip.len() < MAX_GOSSIP_TARGETS_PER_SOURCE)
                {
                    // Replacement refreshes a repeated observation; HashSet::insert
                    // on the legacy undirected connection cannot do this.
                    node.gossip.insert(*addr, observation);
                }
            }
        }
        for addr in listening_addrs.iter().take(MAX_GOSSIP_TARGETS_PER_SOURCE) {
            nodes.entry(*addr).or_default();
        }
        drop(nodes);

        // Preserve legacy diagnostics; these pairs are not proof-qualified output.
        let mut connections = self.connections.write();
        for addr in listening_addrs.iter().take(MAX_GOSSIP_TARGETS_PER_SOURCE) {
            connections.insert(KnownConnection::new(source, *addr));
        }
        true
    }

    /// Sets the node's connection state.
    pub fn set_node_state(&self, addr: SocketAddr, state: ConnectionState) {
        if let Some(node) = self.nodes.write().get_mut(&addr) {
            node.state = state;
        }
    }

    /// Returns a snapshot of the known connections.
    pub fn connections(&self) -> HashSet<KnownConnection> {
        self.connections.read().clone()
    }

    /// Returns a snapshot of the known nodes.
    pub fn nodes(&self) -> HashMap<SocketAddr, KnownNode> {
        self.nodes.read().clone()
    }

    /// Returns the number of known connections.
    pub fn num_connections(&self) -> usize {
        self.connections.read().len()
    }

    /// Returns the number of known nodes.
    pub fn num_nodes(&self) -> usize {
        self.nodes.read().len()
    }

    /// Prunes the list of known connections by removing connections last seen long ago.
    pub fn remove_old_connections(&self) {
        let mut old_conns: HashSet<KnownConnection> = HashSet::new();
        for conn in self.connections() {
            if conn.last_seen.elapsed().as_secs() > LAST_SEEN_CUTOFF {
                old_conns.insert(conn);
            }
        }

        if !old_conns.is_empty() {
            let mut conns = self.connections.write();
            for conn in old_conns {
                conns.remove(&conn);
            }
        }

        for node in self.nodes.write().values_mut() {
            if node.recently_verified() {
                node.gossip.retain(|_, observation| {
                    observation.observed_at.elapsed().as_secs() < LAST_SEEN_CUTOFF
                });
            } else {
                node.gossip.clear();
            }
        }
    }
}

#[cfg(test)]
mod gossip_tests {
    use super::*;

    fn qualified() -> KnownNode {
        let mut node = KnownNode {
            version_received: true,
            verack_received: true,
            ..Default::default()
        };
        assert!(node.record_verification());
        assert!(node.record_chain_verification());
        node
    }

    #[test]
    fn gossip_requires_fresh_proof_and_does_not_qualify_target() {
        let network = KnownNetwork::default();
        let source = "192.0.2.1:8233".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        assert!(!network.record_qualified_addrs(source, &[target]));
        network.nodes.write().insert(source, KnownNode::default());
        assert!(!network.record_qualified_addrs(source, &[target]));
        assert_eq!(network.num_nodes(), 1);
        network.nodes.write().insert(source, qualified());
        assert!(network.record_qualified_addrs(source, &[target]));
        assert!(!network.nodes.read()[&target].recently_verified());
        assert!(network.nodes.read()[&target].gossip.is_empty());
        network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .last_chain_verified = Some(Instant::now() - Duration::from_secs(VERIFIED_WINDOW_SECS));
        assert!(!network.record_qualified_addrs(source, &[target]));
    }

    #[test]
    fn gossip_is_directed_repeated_receipts_refresh_and_sessions_clear() {
        let network = KnownNetwork::default();
        let source = "192.0.2.1:8233".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        network
            .nodes
            .write()
            .extend([(source, qualified()), (target, qualified())]);
        network.record_qualified_addrs(source, &[source, target]);
        assert_eq!(network.nodes.read()[&source].gossip.len(), 1);
        assert!(network.nodes.read()[&target].gossip.is_empty());
        let old = Instant::now() - Duration::from_secs(30);
        network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .gossip
            .get_mut(&target)
            .unwrap()
            .observed_at = old;
        network.record_qualified_addrs(source, &[target]);
        assert!(network.nodes.read()[&source].gossip[&target].observed_at > old);
        network.record_qualified_addrs(target, &[source]);
        assert!(network.nodes.read()[&target].gossip.contains_key(&source));
        network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .begin_attempt(Instant::now());
        assert!(network.nodes.read()[&source].gossip.is_empty());
        assert!(!network.record_qualified_addrs(source, &[target]));
        network
            .nodes
            .write()
            .get_mut(&target)
            .unwrap()
            .invalidate_chain_proof();
        assert!(network.nodes.read()[&target].gossip.is_empty());
    }

    #[test]
    fn gossip_storage_is_bounded_and_expired_receipts_are_pruned() {
        let network = KnownNetwork::default();
        let source = "192.0.2.1:8233".parse().unwrap();
        network.nodes.write().insert(source, qualified());
        let targets = (1..=MAX_GOSSIP_TARGETS_PER_SOURCE + 1)
            .map(|port| SocketAddr::from(([192, 0, 2, 2], port as u16)))
            .collect::<Vec<_>>();
        network.record_qualified_addrs(source, &targets);
        assert_eq!(
            network.nodes.read()[&source].gossip.len(),
            MAX_GOSSIP_TARGETS_PER_SOURCE
        );
        network.record_qualified_addrs(source, &targets[MAX_GOSSIP_TARGETS_PER_SOURCE..]);
        assert_eq!(
            network.nodes.read()[&source].gossip.len(),
            MAX_GOSSIP_TARGETS_PER_SOURCE
        );
        for observation in network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .gossip
            .values_mut()
        {
            observation.observed_at = Instant::now() - Duration::from_secs(LAST_SEEN_CUTOFF);
        }
        network.remove_old_connections();
        assert!(network.nodes.read()[&source].gossip.is_empty());
    }
}
