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
/// An address with no advertisement, attempt, connection or verification for this long
/// is forgotten. Without this the known set grows with every stale address ever gossiped,
/// and random connection sampling starves once most of the set is dead.
pub const NODE_RETENTION_SECS: u64 = 6 * 60 * 60;
/// Hard bound on the known set, applied after age-based pruning.
pub const MAX_KNOWN_NODES: usize = 25_000;
/// Attempts in flight are never pruned (connect timeout plus handshake and proof).
const IN_FLIGHT_GRACE_SECS: u64 = 10 * 60;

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
    /// The last time a chain-verified peer advertised this address.
    pub last_advertised: Option<Instant>,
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

    /// The most recent evidence that this address is worth keeping.
    pub fn last_evidence(&self) -> Option<Instant> {
        [
            self.last_advertised,
            self.last_attempt,
            self.last_connected,
            self.last_verified,
            self.last_chain_verified,
        ]
        .into_iter()
        .flatten()
        .max()
    }

    /// True while a connection, handshake or chain proof may still be in progress.
    fn in_flight(&self) -> bool {
        self.state == ConnectionState::Connected
            || self.chain_proof_pending()
            || self
                .last_attempt
                .is_some_and(|t| t.elapsed().as_secs() < IN_FLIGHT_GRACE_SECS)
    }

    fn is_stale(&self) -> bool {
        !self.in_flight()
            && !self.recently_verified()
            && self
                .last_evidence()
                .map_or(true, |t| t.elapsed().as_secs() >= NODE_RETENTION_SECS)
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
        let advertised_at = Instant::now();
        for addr in listening_addrs.iter().take(MAX_GOSSIP_TARGETS_PER_SOURCE) {
            if *addr != source {
                nodes.entry(*addr).or_default().last_advertised = Some(advertised_at);
            }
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

    /// Forgets stale addresses, then enforces [`MAX_KNOWN_NODES`] by evicting the
    /// entries with the oldest evidence. Protected addresses (the seeds) and anything
    /// connected, mid-attempt or recently verified are always kept.
    /// Returns the number of addresses removed.
    pub fn prune_nodes(&self, protected: &HashSet<SocketAddr>) -> usize {
        let mut nodes = self.nodes.write();
        let before = nodes.len();
        nodes.retain(|addr, node| protected.contains(addr) || !node.is_stale());

        if nodes.len() > MAX_KNOWN_NODES {
            let mut evictable: Vec<(Option<Instant>, SocketAddr)> = nodes
                .iter()
                .filter(|(addr, node)| {
                    !protected.contains(addr) && !node.in_flight() && !node.recently_verified()
                })
                .map(|(addr, node)| (node.last_evidence(), *addr))
                .collect();
            // None (never any evidence) sorts first, then oldest evidence.
            evictable.sort_unstable();
            let excess = nodes.len() - MAX_KNOWN_NODES;
            for (_, addr) in evictable.into_iter().take(excess) {
                nodes.remove(&addr);
            }
        }
        before - nodes.len()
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
mod prune_tests {
    use super::*;

    fn ago(secs: u64) -> Option<Instant> {
        Some(Instant::now() - Duration::from_secs(secs))
    }

    fn addr(n: u32) -> SocketAddr {
        SocketAddr::from((std::net::Ipv4Addr::from(0xC000_0000 + n), 8233))
    }

    #[test]
    fn stale_addresses_are_forgotten_and_fresh_ones_kept() {
        let network = KnownNetwork::default();
        let old = NODE_RETENTION_SECS + 60;
        let cases = [
            (addr(1), KnownNode::default(), false), // never any evidence
            (
                addr(2),
                KnownNode {
                    last_advertised: ago(old),
                    ..Default::default()
                },
                false,
            ),
            (
                addr(3),
                KnownNode {
                    last_advertised: ago(60),
                    ..Default::default()
                },
                true,
            ),
            (
                addr(4),
                KnownNode {
                    last_attempt: ago(old),
                    last_advertised: ago(old),
                    connection_failures: 5,
                    ..Default::default()
                },
                false,
            ),
            (
                addr(5),
                KnownNode {
                    last_attempt: ago(60),
                    ..Default::default()
                },
                true,
            ), // in flight
            (
                addr(6),
                KnownNode {
                    last_advertised: ago(old),
                    state: ConnectionState::Connected,
                    ..Default::default()
                },
                true,
            ),
            (
                addr(7),
                KnownNode {
                    last_verified: ago(3600),
                    ..Default::default()
                },
                true,
            ),
        ];
        network
            .nodes
            .write()
            .extend(cases.iter().map(|(a, n, _)| (*a, n.clone())));
        let removed = network.prune_nodes(&HashSet::new());
        assert_eq!(removed, cases.iter().filter(|(_, _, keep)| !keep).count());
        for (a, _, keep) in &cases {
            assert_eq!(network.nodes.read().contains_key(a), *keep, "{a}");
        }
    }

    #[test]
    fn seeds_are_never_pruned() {
        let network = KnownNetwork::default();
        let seed = addr(1);
        network.nodes.write().insert(seed, KnownNode::default());
        assert_eq!(network.prune_nodes(&HashSet::from([seed])), 0);
        assert!(network.nodes.read().contains_key(&seed));
    }

    #[test]
    fn known_set_is_capped_evicting_oldest_evidence_first() {
        let network = KnownNetwork::default();
        let total = MAX_KNOWN_NODES as u32 + 100;
        {
            let mut nodes = network.nodes.write();
            for n in 0..total {
                // Higher n = older advertisement, all still inside retention.
                let age = 3600 + u64::from(n % 10_000);
                nodes.insert(
                    addr(n),
                    KnownNode {
                        last_advertised: ago(age),
                        ..Default::default()
                    },
                );
            }
        }
        let seed = addr(total - 1); // among the oldest, but protected
        assert_eq!(network.prune_nodes(&HashSet::from([seed])), 100);
        assert_eq!(network.num_nodes(), MAX_KNOWN_NODES);
        assert!(network.nodes.read().contains_key(&seed));
        let nodes = network.nodes.read();
        let kept_oldest = nodes
            .iter()
            .filter(|(a, _)| **a != seed)
            .map(|(_, n)| n.last_advertised.unwrap())
            .min()
            .unwrap();
        let evicted_youngest = (0..total)
            .filter(|n| !nodes.contains_key(&addr(*n)))
            .map(|n| 3600 + u64::from(n % 10_000))
            .min()
            .unwrap();
        assert!(kept_oldest.elapsed().as_secs() <= evicted_youngest);
    }

    #[test]
    fn advertisement_refreshes_targets_but_not_the_source() {
        let network = KnownNetwork::default();
        let source = addr(1);
        let target = addr(2);
        let mut node = KnownNode {
            version_received: true,
            verack_received: true,
            ..Default::default()
        };
        assert!(node.record_verification());
        assert!(node.record_chain_verification());
        network.nodes.write().insert(source, node);
        assert!(network.record_qualified_addrs(source, &[source, target]));
        assert!(network.nodes.read()[&target].last_advertised.is_some());
        assert!(network.nodes.read()[&source].last_advertised.is_none());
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
