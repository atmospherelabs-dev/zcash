use std::{collections::HashMap, net::SocketAddr};

use serde::Serialize;
use spectre::{edge::Edge, graph::Graph};
use ziggurat_core_crawler::summary::{NetworkSummary, NetworkType};

use crate::{
    network::{unix_ms, KnownNode, CHAIN_BLOCK_HASH, CHAIN_PROOF, LAST_SEEN_CUTOFF},
    Crawler,
};

pub const ZCASH_P2P_DEFAULT_MAINNET_PORT: u16 = 8233;
pub const GOSSIP_PROVENANCE: &str = "zcash-mainnet-qualified-addr-v1";
pub const MAX_GOSSIP_EDGES: usize = 40_000;

/// Recent address advertisement from a same-session chain-qualified source.
/// Direction means "source advertised target", never a confirmed remote link.
#[derive(Debug, Clone, Serialize)]
pub struct GossipEdge {
    pub source: String,
    pub target: String,
    pub observed_at_ms: u64,
}

/// Bound the wire payload deterministically, preferring actual recent receipts.
fn bound_gossip_edges(edges: &mut Vec<GossipEdge>) -> bool {
    edges.sort_by(|a, b| {
        b.observed_at_ms
            .cmp(&a.observed_at_ms)
            .then_with(|| (&a.source, &a.target).cmp(&(&b.source, &b.target)))
    });
    let truncated = edges.len() > MAX_GOSSIP_EDGES;
    edges.truncate(MAX_GOSSIP_EDGES);
    truncated
}

/// Per-node info exposed in the extended summary for the cruncher.
#[derive(Debug, Clone, Serialize)]
pub struct NodeInfo {
    pub addr: String,
    pub last_verified_at_ms: Option<u64>,
    pub chain_verified_at_ms: Option<u64>,
    pub chain_block_hash: &'static str,
    pub chain_proof: &'static str,
    pub user_agent: Option<String>,
    pub protocol_version: Option<u32>,
    pub start_height: Option<i32>,
    pub services: Option<u64>,
    pub handshake_time_ms: Option<u64>,
}

/// Extended summary that includes per-node metadata alongside the standard NetworkSummary.
///
/// The standard `summary` (node_addrs / nodes_indices) is filtered to *good*
/// (reachable, handshake- and chain-verified) nodes only. The `all_*` fields below expose
/// the FULL known-network graph — every address the crawler has heard about via
/// gossip, including nodes it could not reach — so downstream consumers can render
/// the reachable core plus the wider known-address space ("off"/unreachable nodes).
#[derive(Clone, Serialize)]
pub struct ExtendedSummary {
    #[serde(flatten)]
    pub summary: NetworkSummary,
    pub generated_at_ms: u64,
    pub node_info: Vec<NodeInfo>,
    pub gossip_provenance: &'static str,
    pub gossip_edges: Vec<GossipEdge>,
    pub gossip_truncated: bool,
    /// All known node addresses (reachable + unreachable), stable order matching `all_nodes_indices`.
    pub all_node_addrs: Vec<String>,
    /// Adjacency list over `all_node_addrs` (indices refer to positions in that vec).
    pub all_nodes_indices: Vec<Vec<usize>>,
    /// Parallel to `all_node_addrs`: true if a recent same-session handshake and Zcash chain proof succeeded.
    pub all_node_reachable: Vec<bool>,
}

#[derive(Default)]
pub struct NetworkMetrics {
    graph: Graph<SocketAddr>,
}

impl NetworkMetrics {
    /// Updates the network graph with new connections.
    pub fn update_graph(&mut self, crawler: &Crawler) {
        for conn in crawler.known_network.connections() {
            let edge = Edge::new(conn.a, conn.b);
            if conn.last_seen.elapsed().as_secs() > LAST_SEEN_CUTOFF {
                self.graph.remove(&edge);
            } else {
                self.graph.insert(edge);
            }
        }
    }

    /// Requests a summary of the network metrics (extended with per-node info).
    pub fn request_summary(&mut self, crawler: &Crawler) -> ExtendedSummary {
        let nodes = crawler.known_network.nodes();
        let generated_at_ms = unix_ms();
        let summary = new_network_summary(crawler, &self.graph, &nodes);

        let node_info: Vec<NodeInfo> = summary
            .node_addrs
            .iter()
            .map(|addr| {
                let known = nodes.get(addr);
                NodeInfo {
                    addr: addr.to_string(),
                    last_verified_at_ms: known.and_then(|n| n.last_verified_at_ms),
                    chain_verified_at_ms: known.and_then(|n| n.chain_verified_at_ms),
                    chain_block_hash: CHAIN_BLOCK_HASH,
                    chain_proof: CHAIN_PROOF,
                    user_agent: known.and_then(|n| n.user_agent.as_ref().map(|v| v.0.clone())),
                    protocol_version: known.and_then(|n| n.protocol_version.map(|v| v.0)),
                    start_height: known.and_then(|n| n.start_height),
                    services: known.and_then(|n| n.services),
                    handshake_time_ms: known
                        .and_then(|n| n.handshake_time.map(|d| d.as_millis() as u64)),
                }
            })
            .collect();

        // Use exactly the same cloned node/session evidence as node_info. The
        // legacy undirected graph cannot establish advertiser provenance.
        let mut gossip_edges = Vec::new();
        for addr in &summary.node_addrs {
            let node = &nodes[addr];
            let (Some(handshake_at), Some(proof_at)) =
                (node.last_verified_at_ms, node.chain_verified_at_ms)
            else {
                continue;
            };
            if !node.recently_verified() || handshake_at > proof_at {
                continue;
            }
            for (target, observation) in &node.gossip {
                if observation.observed_at.elapsed().as_secs() < LAST_SEEN_CUTOFF
                    && proof_at <= observation.observed_at_ms
                    && observation.observed_at_ms <= generated_at_ms
                    && target != addr
                {
                    gossip_edges.push(GossipEdge {
                        source: addr.to_string(),
                        target: target.to_string(),
                        observed_at_ms: observation.observed_at_ms,
                    });
                }
            }
        }
        let gossip_truncated = bound_gossip_edges(&mut gossip_edges);

        // Full known-network graph: every address heard about, connected as observed
        // in the gossip graph. `get_filtered_adjacency_indices` returns adjacency whose
        // indices reference positions in the passed slice, so we build the addr vec once
        // and reuse its ordering for addrs, indices, and reachability.
        let all_addrs: Vec<SocketAddr> = nodes.keys().cloned().collect();
        let all_nodes_indices = self.graph.get_filtered_adjacency_indices(&all_addrs);
        let all_node_reachable: Vec<bool> = all_addrs
            .iter()
            .map(|a| nodes.get(a).is_some_and(|n| n.recently_verified()))
            .collect();
        let all_node_addrs: Vec<String> = all_addrs.iter().map(|a| a.to_string()).collect();

        ExtendedSummary {
            summary,
            generated_at_ms,
            node_info,
            gossip_provenance: GOSSIP_PROVENANCE,
            gossip_edges,
            gossip_truncated,
            all_node_addrs,
            all_nodes_indices,
            all_node_reachable,
        }
    }
}

// Every good node has answered the pinned Zcash mainnet chain challenge.
// Ports, software names, and advertised heights are descriptive, not identity.
fn recognize_network_types(good_nodes: &[SocketAddr]) -> Vec<NetworkType> {
    vec![NetworkType::Zcash; good_nodes.len()]
}

/// Constructs a new NetworkSummary from given nodes.
///
/// Accepts a pre-cloned `nodes` snapshot so callers that also need the map
/// (e.g. `request_summary`) avoid cloning it a second time.
pub fn new_network_summary(
    crawler: &Crawler,
    graph: &Graph<SocketAddr>,
    nodes: &HashMap<SocketAddr, KnownNode>,
) -> NetworkSummary {
    let connections = crawler.known_network.connections();

    let num_known_nodes = nodes.len();
    let num_known_connections = connections.len();

    let good_nodes = nodes
        .iter()
        .filter_map(|(addr, node)| node.recently_verified().then_some(*addr))
        .collect::<Vec<_>>();

    let num_good_nodes = good_nodes.len();

    let mut protocol_versions = HashMap::with_capacity(num_known_nodes);
    let mut user_agents = HashMap::with_capacity(num_known_nodes);

    for addr in &good_nodes {
        let node = &nodes[addr];
        if node.protocol_version.is_some() {
            protocol_versions
                .entry(node.protocol_version.unwrap().0)
                .and_modify(|count| *count += 1)
                .or_insert(1);
            user_agents
                .entry(node.user_agent.clone().unwrap().0)
                .and_modify(|count| *count += 1)
                .or_insert(1);
        }
    }

    let node_network_types = recognize_network_types(&good_nodes);

    let num_versions = protocol_versions.values().sum();
    let nodes_indices = graph.get_filtered_adjacency_indices(&good_nodes);

    NetworkSummary {
        num_known_nodes,
        num_good_nodes,
        num_known_connections,
        num_versions,
        protocol_versions,
        user_agents,
        crawler_runtime: crawler.start_time.elapsed(),
        node_addrs: good_nodes,
        node_network_types,
        nodes_indices,
    }
}

#[cfg(test)]
mod gossip_summary_tests {
    use super::*;
    use crate::network::{GossipObservation, VERIFIED_WINDOW_SECS};
    use pea2pea::Pea2Pea;
    use std::time::{Duration, Instant};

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

    #[tokio::test]
    async fn summary_preserves_direction_proof_clocks_and_unverified_candidates() {
        let crawler = Crawler::new().await;
        let source = "192.0.2.1:8233".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        crawler
            .known_network
            .nodes
            .write()
            .insert(source, qualified());
        crawler
            .known_network
            .record_qualified_addrs(source, &[target]);
        let mut metrics = NetworkMetrics::default();
        let first = metrics.request_summary(&crawler);
        assert_eq!(first.gossip_provenance, GOSSIP_PROVENANCE);
        assert_eq!(first.node_info.len(), 1);
        assert_eq!(first.node_info[0].addr, source.to_string());
        assert_eq!(first.gossip_edges.len(), 1);
        let edge = &first.gossip_edges[0];
        assert_eq!(edge.source, source.to_string());
        assert_eq!(edge.target, target.to_string());
        let wire = jsonrpsee::core::to_json_value(&first).unwrap();
        assert_eq!(wire["gossip_provenance"], GOSSIP_PROVENANCE);
        assert_eq!(wire["gossip_truncated"], false);
        assert_eq!(wire["gossip_edges"][0]["source"], source.to_string());
        assert_eq!(wire["gossip_edges"][0]["target"], target.to_string());
        assert_eq!(
            wire["gossip_edges"][0]["observed_at_ms"],
            edge.observed_at_ms
        );
        assert_eq!(wire["gossip_edges"][0].as_object().unwrap().len(), 3);
        assert!(first.node_info[0].last_verified_at_ms <= first.node_info[0].chain_verified_at_ms);
        assert!(first.node_info[0].chain_verified_at_ms.unwrap() <= edge.observed_at_ms);
        assert!(edge.observed_at_ms <= first.generated_at_ms);
        assert!(!crawler.known_network.nodes.read()[&target].recently_verified());
        let second = metrics.request_summary(&crawler);
        assert_eq!(
            second.gossip_edges[0].observed_at_ms, edge.observed_at_ms,
            "publishing a summary is not another advertisement"
        );
        crawler
            .known_network
            .nodes
            .write()
            .insert(target, qualified());
        crawler
            .known_network
            .record_qualified_addrs(target, &[source]);
        let reciprocal = metrics.request_summary(&crawler);
        assert_eq!(
            reciprocal.gossip_edges.len(),
            2,
            "reciprocal advertisements stay distinct"
        );
        crawler
            .known_network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .begin_attempt(Instant::now());
        let reconnected = metrics.request_summary(&crawler);
        assert_eq!(reconnected.gossip_edges.len(), 1);
        assert_eq!(reconnected.gossip_edges[0].source, target.to_string());
        assert_eq!(
            first.gossip_edges.len(),
            1,
            "published snapshots own their captured evidence"
        );
        crawler.node().shut_down().await;
    }

    #[tokio::test]
    async fn summary_rejects_expired_receipts_expired_proofs_and_inconsistent_wall_clocks() {
        let crawler = Crawler::new().await;
        let source = "192.0.2.1:8233".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        let mut metrics = NetworkMetrics::default();
        for invalid in [
            "receipt-expired",
            "proof-expired",
            "before-proof",
            "future-receipt",
            "bad-proof-order",
        ] {
            let mut node = qualified();
            let proof_at = node.chain_verified_at_ms.unwrap();
            let mut observation = GossipObservation {
                observed_at: Instant::now(),
                observed_at_ms: proof_at,
            };
            match invalid {
                "receipt-expired" => {
                    observation.observed_at = Instant::now() - Duration::from_secs(LAST_SEEN_CUTOFF)
                }
                "proof-expired" => {
                    node.last_chain_verified =
                        Some(Instant::now() - Duration::from_secs(VERIFIED_WINDOW_SECS))
                }
                "before-proof" => observation.observed_at_ms = proof_at - 1,
                "future-receipt" => observation.observed_at_ms = unix_ms() + 60_000,
                "bad-proof-order" => node.last_verified_at_ms = Some(proof_at + 1),
                _ => unreachable!(),
            }
            node.gossip.insert(target, observation);
            crawler.known_network.nodes.write().insert(source, node);
            assert!(
                metrics.request_summary(&crawler).gossip_edges.is_empty(),
                "{invalid}"
            );
        }
        crawler.node().shut_down().await;
    }

    #[tokio::test]
    async fn empty_summary_advertises_capability_without_fabricating_edges() {
        let crawler = Crawler::new().await;
        let summary = NetworkMetrics::default().request_summary(&crawler);
        assert_eq!(summary.gossip_provenance, GOSSIP_PROVENANCE);
        assert!(summary.gossip_edges.is_empty());
        assert!(!summary.gossip_truncated);
        assert!(summary.node_info.is_empty());
        assert!(summary.generated_at_ms > 0);
        crawler.node().shut_down().await;
    }

    #[test]
    fn global_export_cap_keeps_newest_receipts_and_stable_endpoint_ties() {
        // Forty-one sources, each within its independent 1,000-target bound.
        let mut edges = (0..=MAX_GOSSIP_EDGES)
            .map(|i| GossipEdge {
                source: format!("192.0.2.{}:8233", i / 1_000 + 1),
                target: format!("198.51.100.1:{}", i % 1_000 + 1),
                observed_at_ms: if i == 0 {
                    999
                } else if i == MAX_GOSSIP_EDGES {
                    1_001
                } else {
                    1_000
                },
            })
            .collect();
        assert!(bound_gossip_edges(&mut edges));
        assert_eq!(edges.len(), MAX_GOSSIP_EDGES);
        assert_eq!(edges[0].observed_at_ms, 1_001);
        assert!(!edges.iter().any(|edge| edge.observed_at_ms == 999));
        for pair in edges[1..].windows(2) {
            assert!((&pair[0].source, &pair[0].target) <= (&pair[1].source, &pair[1].target));
        }
        let wire = jsonrpsee::core::to_json_value(&edges).unwrap();
        assert_eq!(wire[0]["observed_at_ms"], 1_001);
        assert!(
            !bound_gossip_edges(&mut edges),
            "an already bounded payload is not truncated again"
        );
        assert!(!bound_gossip_edges(&mut Vec::new()));
    }
}
