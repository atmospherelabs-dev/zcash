use std::{
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::timeout;

use futures_util::SinkExt;
use pea2pea::{
    protocols::{Handshake, Reading, Writing},
    Config, Connection, ConnectionSide, Node as Pea2PeaNode, Pea2Pea,
};
use tokio_util::codec::Framed;
use tracing::*;
use ziggurat_zcash::{
    protocol::{
        message::Message,
        payload::{
            block::{Headers, LocatorHashes},
            Addr, Hash, Version,
        },
    },
    tools::synthetic_node::MessageCodec,
};

use super::network::KnownNetwork;
use crate::network::{ConnectionState, CHAIN_BLOCK_HASH};

pub const NUM_CONN_ATTEMPTS_PERIODIC: usize = 500;
pub const MAX_CONCURRENT_CONNECTIONS: u16 = 1200;
pub const MAIN_LOOP_INTERVAL_SECS: u64 = 20;
pub const RECONNECT_INTERVAL_SECS: u64 = 5 * 60;
pub const MAX_WAIT_FOR_ADDR_SECS: u64 = 3 * 60;
/// TCP connect timeout. Without this, connects to dead/firewalled peers hang on
/// SYN retries for the OS default (~120s), leaking one FD each until exhaustion.
pub const CONNECT_TIMEOUT_SECS: u64 = 5;

/// Represents the crawler together with network metrics it has collected.
#[derive(Clone)]
pub struct Crawler {
    node: Pea2PeaNode,
    pub known_network: Arc<KnownNetwork>,
    pub start_time: Instant,
    pub socks5_proxy: Option<SocketAddr>,
}

impl Pea2Pea for Crawler {
    fn node(&self) -> &Pea2PeaNode {
        &self.node
    }
}

impl Crawler {
    /// Creates a new instance of the `Crawler` without starting it.
    pub async fn new() -> Self {
        let config = Config {
            name: Some("crawler".into()),
            listener_ip: None,
            max_connections: MAX_CONCURRENT_CONNECTIONS,
            ..Default::default()
        };

        Self {
            node: Pea2PeaNode::new(config),
            known_network: Default::default(),
            start_time: Instant::now(),
            socks5_proxy: None,
        }
    }

    /// Attempts to connect the crawler to the given address.
    pub async fn connect(&self, addr: SocketAddr) -> io::Result<()> {
        trace!(parent: self.node().span(), "attempting to connect to {}", addr);

        let timestamp = Instant::now();

        if let Some(node) = self.known_network.nodes.write().get_mut(&addr) {
            node.begin_attempt(timestamp);
        }
        let connect = async {
            if let Some(proxy) = self.socks5_proxy {
                let stream = tokio_socks::tcp::Socks5Stream::connect(proxy, addr)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                self.node
                    .connect_using_stream(addr, stream.into_inner())
                    .await
            } else {
                self.node.connect(addr).await
            }
        };
        let result = match timeout(
            Duration::from_secs(if self.socks5_proxy.is_some() {
                30
            } else {
                CONNECT_TIMEOUT_SECS
            }),
            connect,
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TCP connect timed out",
            )),
        };

        if let Some(ref mut known_node) = self.known_network.nodes.write().get_mut(&addr) {
            match result {
                Ok(_) => {
                    known_node.connection_failures = 0;
                    known_node.last_connected = Some(timestamp);
                    known_node.state = ConnectionState::Connected;
                }
                Err(_) => {
                    trace!(parent: self.node().span(), "failed to connect to {}", addr);
                    known_node.connection_failures =
                        known_node.connection_failures.saturating_add(1);
                }
            }
        }

        result
    }

    /// Ask for the pinned Zcash mainnet height 3,520,000 header. Both zcashd
    /// and Zebra serve headers independently of block pruning; empty locator
    /// semantics differ, so use its exact parent locator and checkpoint stop.
    /// The post-fork checkpoint prevents shared-history forks from qualifying.
    async fn request_chain_proof(&self, source: SocketAddr) -> io::Result<()> {
        let request = Message::GetHeaders(LocatorHashes::new(
            vec![checkpoint_parent_hash()],
            expected_chain_block_hash(),
        ));
        let _ = self.unicast(source, request)?.await;
        Ok(())
    }

    /// Checks to see if crawler should connect to the given address.
    pub fn should_connect(&self, addr: SocketAddr) -> bool {
        // Membership checks must not clone every node's retained advertisements.
        if self.known_network.nodes.read().contains_key(&addr) {
            // Ensure that crawler is not exceeding the MAX_CONCURRENT_CONNECTIONS.
            if self.node().num_connected() + self.node().num_connecting()
                >= MAX_CONCURRENT_CONNECTIONS.into()
            {
                return false;
            }

            // Ensure that there are no active connections with the given addr.
            if self.node().is_connected(addr) || self.node().is_connecting(addr) {
                return false;
            }

            true
        } else {
            panic!("Logic bug! The crawler should only attempt to connect to known addresses.");
        }
    }
}

/// Hash literals use display order; P2P hashes are serialized little endian.
fn display_hash(hash: &str) -> Hash {
    let mut bytes: [u8; 32] = hex::decode(hash)
        .expect("valid pinned hash")
        .try_into()
        .unwrap();
    bytes.reverse();
    Hash::new(bytes)
}

fn checkpoint_parent_hash() -> Hash {
    display_hash("00000000004cdd2c00f60266d185a2e0992ae8ab0a23d1896982bcf35bb720d6")
}

fn expected_chain_block_hash() -> Hash {
    display_hash(CHAIN_BLOCK_HASH)
}

fn matches_chain_proof(headers: &Headers) -> bool {
    matches!(headers.headers.as_slice(), [header]
        if header.prev_block == checkpoint_parent_hash()
            && header.double_sha256().ok() == Some(expected_chain_block_hash()))
}

#[async_trait::async_trait]
impl Handshake for Crawler {
    // Set handshake timeout to 300ms
    const TIMEOUT_MS: u64 = 300;

    async fn perform_handshake(&self, mut conn: Connection) -> io::Result<Connection> {
        let conn_addr = conn.addr();
        let own_listening_addr: SocketAddr = ([127, 0, 0, 1], 0).into();
        let mut framed_stream = Framed::new(self.borrow_stream(&mut conn), MessageCodec::crawler());

        let own_version = Message::Version(Version::new(conn_addr, own_listening_addr));
        framed_stream.send(own_version).await?;

        // Here should be waiting for remote version message but as some nodes don't send it
        // quickly enough we will wait for it in the process_message function.
        // @see process_message function for more details.

        Ok(conn)
    }
}

#[async_trait::async_trait]
impl Reading for Crawler {
    type Message = Message;
    type Codec = MessageCodec;

    fn codec(&self, _addr: SocketAddr, _side: ConnectionSide) -> Self::Codec {
        MessageCodec::crawler()
    }

    async fn process_message(&self, source: SocketAddr, message: Self::Message) -> io::Result<()> {
        match message {
            Message::Addr(addr) => {
                let len = addr.addrs.len();

                let mut listening_addrs = Vec::with_capacity(len);
                for addr in &addr.addrs {
                    listening_addrs.push(addr.addr);
                }

                // Qualification and recording share one node lock, so a reconnect
                // cannot attach this advertisement to an earlier proof session.
                if !self
                    .known_network
                    .record_qualified_addrs(source, &listening_addrs)
                {
                    return Ok(());
                }
                info!(parent: self.node().span(), "got {} address(es) from {}", len, source);

                // Disconnect after getting more than 1 addresses or if the received address is
                // not the same as the source address.
                // In theory, zero length addr response has no sense but it's not
                // forbidden by the standard so we should handle it. (that's why there is len == 1
                // condition preventing address comparision to source when len would be 0).
                if len > 1 || (len == 1 && addr.addrs[0].addr != source) {
                    self.node().disconnect(source).await;
                    self.known_network
                        .set_node_state(source, ConnectionState::Disconnected);
                }
            }
            Message::Ping(nonce) => {
                let _ = self.unicast(source, Message::Pong(nonce))?.await;
            }
            Message::GetAddr => {
                let _ = self.unicast(source, Message::Addr(Addr::empty()))?.await;
            }
            Message::GetHeaders(_) => {
                let _ = self
                    .unicast(source, Message::Headers(Headers::empty()))?
                    .await;
            }
            Message::GetData(inv) => {
                let _ = self.unicast(source, Message::NotFound(inv.clone()))?.await;
            }
            Message::Verack => {
                let request_proof =
                    if let Some(node) = self.known_network.nodes.write().get_mut(&source) {
                        if node.verack_received {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "duplicate verack",
                            ));
                        }
                        node.verack_received = true;
                        node.record_verification()
                    } else {
                        false
                    };
                if request_proof {
                    self.request_chain_proof(source).await?;
                }
            }
            Message::Version(ver) => {
                let request_proof =
                    if let Some(node) = self.known_network.nodes.write().get_mut(&source) {
                        if node.version_received {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "duplicate version",
                            ));
                        }
                        node.protocol_version = Some(ver.version);
                        node.user_agent = Some(ver.user_agent);
                        node.services = Some(ver.services);
                        node.start_height = Some(ver.start_height);
                        node.version_received = true;
                        node.record_verification()
                    } else {
                        false
                    };
                let _ = self.unicast(source, Message::Verack)?.await;
                if request_proof {
                    self.request_chain_proof(source).await?;
                }
            }
            Message::Headers(headers) => {
                let pending = self
                    .known_network
                    .nodes
                    .read()
                    .get(&source)
                    .is_some_and(|node| node.chain_proof_pending());
                if !pending {
                    // Ordinary unsolicited header announcements are not evidence
                    // of a fresh response to this session's challenge.
                    return Ok(());
                }
                if !matches_chain_proof(&headers) {
                    if let Some(node) = self.known_network.nodes.write().get_mut(&source) {
                        node.invalidate_chain_proof();
                        node.state = ConnectionState::Disconnected;
                    }
                    // pea2pea logs process_message errors without closing the socket,
                    // so a failed proof needs an explicit disconnect here.
                    self.node().disconnect(source).await;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "peer did not supply the requested Zcash mainnet header",
                    ));
                }
                let verified = self
                    .known_network
                    .nodes
                    .write()
                    .get_mut(&source)
                    .is_some_and(|node| node.record_chain_verification());
                if verified {
                    let _ = self.unicast(source, Message::GetAddr)?.await;
                }
            }
            _ => {}
        }

        Ok(())
    }
}

impl Writing for Crawler {
    type Message = Message;
    type Codec = MessageCodec;

    fn codec(&self, _addr: SocketAddr, _side: ConnectionSide) -> Self::Codec {
        MessageCodec::crawler()
    }
}

#[cfg(test)]
mod repair_tests {
    use super::*;
    use crate::metrics::NetworkMetrics;
    use crate::network::KnownNode;
    use tokio::net::TcpListener;

    #[derive(Clone)]
    struct SlowHandshake(Pea2PeaNode);
    impl Pea2Pea for SlowHandshake {
        fn node(&self) -> &Pea2PeaNode {
            &self.0
        }
    }
    #[async_trait::async_trait]
    impl Handshake for SlowHandshake {
        const TIMEOUT_MS: u64 = 60_000;
        async fn perform_handshake(&self, conn: Connection) -> io::Result<Connection> {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(conn)
        }
    }

    #[tokio::test]
    async fn cancelled_connect_releases_capacity_and_allows_retry() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let node = SlowHandshake(Pea2PeaNode::new(Config {
            listener_ip: None,
            ..Default::default()
        }));
        node.enable_handshake().await;
        for _ in 0..3 {
            let (result, accepted) = tokio::join!(
                timeout(Duration::from_millis(30), node.node().connect(addr)),
                listener.accept()
            );
            assert!(result.is_err());
            assert_eq!(node.node().num_connecting(), 0);
            drop(accepted.unwrap());
        }
        node.node().shut_down().await;
    }

    #[tokio::test]
    async fn prepared_stream_uses_destination_identity() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (_peer, _) = listener.accept().await.unwrap();
        let node = Pea2PeaNode::new(Config {
            listener_ip: None,
            ..Default::default()
        });
        let destination = "192.0.2.1:8233".parse().unwrap();
        node.connect_using_stream(destination, stream)
            .await
            .unwrap();
        assert!(node.is_connected(destination));
        assert_eq!(node.num_connecting(), 0);
        node.shut_down().await;
    }

    #[tokio::test]
    async fn empty_graph_summary_advances_and_only_recent_chain_proofs_count() {
        let crawler = Crawler::new().await;
        let good: SocketAddr = "192.0.2.1:8233".parse().unwrap();
        let old: SocketAddr = "192.0.2.2:8233".parse().unwrap();
        let tcp_only: SocketAddr = "192.0.2.3:8233".parse().unwrap();
        let mut verified = KnownNode {
            version_received: true,
            verack_received: true,
            ..Default::default()
        };
        verified.record_verification();
        verified.record_chain_verification();
        let old_node = KnownNode {
            last_verified: Some(Instant::now() - Duration::from_secs(3601)),
            ..Default::default()
        };
        let tcp_node = KnownNode {
            last_connected: Some(Instant::now()),
            ..Default::default()
        };
        crawler.known_network.nodes.write().extend([
            (good, verified),
            (old, old_node),
            (tcp_only, tcp_node),
        ]);
        let mut metrics = NetworkMetrics::default();
        let first = metrics.request_summary(&crawler);
        tokio::time::sleep(Duration::from_millis(5)).await;
        let second = metrics.request_summary(&crawler);
        assert!(second.generated_at_ms > first.generated_at_ms);
        assert!(second.summary.crawler_runtime > first.summary.crawler_runtime);
        assert_eq!(second.summary.num_good_nodes, 1);
        assert_eq!(second.node_info[0].addr, good.to_string());
        assert!(second.node_info[0].last_verified_at_ms.is_some());
        assert_eq!(second.all_node_reachable.iter().filter(|v| **v).count(), 1);
    }

    #[test]
    fn verification_requires_both_version_and_verack() {
        let mut node = KnownNode {
            version_received: true,
            ..Default::default()
        };
        node.record_verification();
        assert!(!node.recently_verified());
        node.verack_received = true;
        assert!(node.record_verification());
        assert!(!node.recently_verified());
        assert!(node.record_chain_verification());
        assert!(node.recently_verified());
    }
}

#[cfg(test)]
mod chain_proof_tests {
    use super::*;
    use crate::{
        metrics::NetworkMetrics,
        network::{KnownNode, CHAIN_PROOF_TIMEOUT_SECS},
    };
    use futures_util::StreamExt;
    use tokio::net::TcpListener;
    use ziggurat_zcash::protocol::payload::{
        block::{Block, Header},
        codec::Codec,
    };

    fn expected_header() -> Header {
        let bytes =
            hex::decode(include_str!("fixtures/mainnet-checkpoint-3520000-header.hex").trim())
                .unwrap();
        Header::decode(&mut &bytes[..]).unwrap()
    }

    fn pending_node() -> KnownNode {
        let mut node = KnownNode {
            last_attempt: Some(Instant::now()),
            version_received: true,
            verack_received: true,
            ..Default::default()
        };
        assert!(node.record_verification());
        node
    }

    #[test]
    fn pinned_header_matches_zcash_mainnet_and_rejects_another_chain() {
        let header = expected_header();
        assert_eq!(header.double_sha256().unwrap(), expected_chain_block_hash());
        assert_eq!(header.prev_block, checkpoint_parent_hash());
        assert!(matches_chain_proof(&Headers::new(vec![header.clone()])));
        // This is a real Zcash testnet header, transported in the same framing
        // as mainnet by the mock below. Network magic alone must never qualify it.
        assert!(!matches_chain_proof(&Headers::new(vec![
            Block::testnet_1().header
        ])));
        // A real mainnet block from before a known fork is also insufficient.
        let historical_bytes =
            hex::decode(include_str!("fixtures/mainnet-block1-header.hex").trim()).unwrap();
        let historical_header = Header::decode(&mut &historical_bytes[..]).unwrap();
        assert!(!matches_chain_proof(&Headers::new(vec![historical_header])));
        assert!(!matches_chain_proof(&Headers::empty()));
        assert!(!matches_chain_proof(&Headers::new(vec![
            header.clone(),
            header
        ])));
    }

    #[test]
    fn proof_is_same_session_once_only_and_expires() {
        let mut node = KnownNode::default();
        assert!(!node.record_chain_verification());
        node = pending_node();
        assert!(!node.recently_verified());
        assert!(node.record_chain_verification());
        assert!(node.recently_verified());
        let proof_at = node.chain_verified_at_ms;
        let handshake_at = node.last_verified_at_ms;
        assert!(proof_at >= handshake_at);
        assert!(!node.record_chain_verification());
        assert!(!node.record_verification());
        assert_eq!(node.chain_verified_at_ms, proof_at);
        assert_eq!(node.last_verified_at_ms, handshake_at);
        node.begin_attempt(Instant::now());
        assert!(!node.recently_verified());
        assert!(!node.record_chain_verification());
        assert_eq!(node.chain_verified_at_ms, None);
        node = pending_node();
        node.chain_proof_requested_at =
            Some(Instant::now() - Duration::from_secs(CHAIN_PROOF_TIMEOUT_SECS));
        assert!(node.chain_proof_timed_out());
        assert!(!node.record_chain_verification());
        assert!(!node.recently_verified());
    }

    #[tokio::test]
    async fn unverified_addr_does_not_seed_the_graph_or_disconnect() {
        let crawler = Crawler::new().await;
        let source = "192.0.2.1:16125".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        crawler
            .known_network
            .nodes
            .write()
            .insert(source, pending_node());
        crawler
            .process_message(
                source,
                Message::Addr(Addr::new(vec![
                    ziggurat_zcash::protocol::payload::addr::NetworkAddr::new(target),
                ])),
            )
            .await
            .unwrap();
        assert_eq!(crawler.known_network.num_connections(), 0);
        assert_eq!(crawler.known_network.num_nodes(), 1);
        assert!(!crawler.known_network.nodes.read()[&source].recently_verified());
        crawler.node().shut_down().await;
    }

    #[tokio::test]
    async fn qualified_addr_records_receipt_time_and_expired_proof_cannot_seed_candidates() {
        let crawler = Crawler::new().await;
        let source = "192.0.2.1:8233".parse().unwrap();
        let target = "192.0.2.2:8233".parse().unwrap();
        let other = "192.0.2.3:8233".parse().unwrap();
        let mut qualified = pending_node();
        assert!(qualified.record_chain_verification());
        crawler
            .known_network
            .nodes
            .write()
            .insert(source, qualified);
        let mut advertised = ziggurat_zcash::protocol::payload::addr::NetworkAddr::new(target);
        advertised.last_seen =
            Some(time::OffsetDateTime::from_unix_timestamp(4_000_000_000).unwrap());
        crawler
            .process_message(source, Message::Addr(Addr::new(vec![advertised])))
            .await
            .unwrap();
        let snapshot = NetworkMetrics::default().request_summary(&crawler);
        assert_eq!(snapshot.gossip_edges.len(), 1);
        assert!(snapshot.gossip_edges[0].observed_at_ms <= snapshot.generated_at_ms);
        assert!(snapshot.gossip_edges[0].observed_at_ms < 4_000_000_000_000);
        assert!(!crawler.known_network.nodes.read()[&target].recently_verified());
        crawler
            .known_network
            .nodes
            .write()
            .get_mut(&source)
            .unwrap()
            .last_chain_verified =
            Some(Instant::now() - Duration::from_secs(crate::network::VERIFIED_WINDOW_SECS));
        crawler
            .process_message(
                source,
                Message::Addr(Addr::new(vec![
                    ziggurat_zcash::protocol::payload::addr::NetworkAddr::new(other),
                ])),
            )
            .await
            .unwrap();
        assert!(!crawler.known_network.nodes.read().contains_key(&other));
        assert!(NetworkMetrics::default()
            .request_summary(&crawler)
            .gossip_edges
            .is_empty());
        crawler.node().shut_down().await;
    }

    async fn mock_peer(proof: Headers, expect_qualified: bool) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let crawler = Crawler::new().await;
        crawler.enable_handshake().await;
        crawler.enable_reading().await;
        crawler.enable_writing().await;
        crawler
            .known_network
            .nodes
            .write()
            .insert(peer_addr, KnownNode::default());
        let server = tokio::spawn(async move {
            let (stream, client_addr) = listener.accept().await.unwrap();
            let mut framed = Framed::new(stream, MessageCodec::crawler());
            assert!(matches!(
                framed.next().await.unwrap().unwrap(),
                Message::Version(_)
            ));
            let mut version = Version::new(client_addr, peer_addr);
            // Clone software names and non-default ports are deliberately not trusted.
            version.user_agent.0 = "/MagicBean:9.1.0/".to_owned();
            version.start_height = 0;
            framed.send(Message::Version(version)).await.unwrap();
            framed.send(Message::Verack).await.unwrap();
            assert_eq!(framed.next().await.unwrap().unwrap(), Message::Verack);
            let challenge = framed.next().await.unwrap().unwrap();
            assert_eq!(
                challenge,
                Message::GetHeaders(LocatorHashes::new(
                    vec![checkpoint_parent_hash()],
                    expected_chain_block_hash()
                ))
            );
            framed.send(Message::Headers(proof)).await.unwrap();
            if expect_qualified {
                assert_eq!(framed.next().await.unwrap().unwrap(), Message::GetAddr);
            } else {
                // The peer must not get address-discovery privileges on a wrong chain.
                assert!(!matches!(framed.next().await, Some(Ok(Message::GetAddr))));
            }
        });
        crawler.connect(peer_addr).await.unwrap();
        timeout(Duration::from_secs(5), server)
            .await
            .unwrap()
            .unwrap();
        let summary = NetworkMetrics::default().request_summary(&crawler);
        assert_eq!(
            summary.summary.num_good_nodes,
            usize::from(expect_qualified)
        );
        assert_eq!(summary.all_node_reachable, vec![expect_qualified]);
        if expect_qualified {
            let info = &summary.node_info[0];
            assert_eq!(info.chain_block_hash, CHAIN_BLOCK_HASH);
            assert_eq!(info.chain_proof, crate::network::CHAIN_PROOF);
            assert!(info.chain_verified_at_ms >= info.last_verified_at_ms);
            assert_eq!(summary.summary.protocol_versions.values().sum::<usize>(), 1);
            let before = crawler.known_network.nodes.read()[&peer_addr].chain_verified_at_ms;
            crawler
                .process_message(
                    peer_addr,
                    Message::Headers(Headers::new(vec![expected_header()])),
                )
                .await
                .unwrap();
            assert_eq!(
                crawler.known_network.nodes.read()[&peer_addr].chain_verified_at_ms,
                before
            );
        } else {
            assert!(summary.node_info.is_empty());
            assert!(summary.summary.protocol_versions.is_empty());
            assert!(summary.summary.user_agents.is_empty());
        }
        crawler.node().shut_down().await;
    }

    #[tokio::test]
    async fn shared_magic_wrong_chain_never_qualifies_or_gets_discovery() {
        mock_peer(Headers::new(vec![Block::testnet_1().header]), false).await;
    }

    #[tokio::test]
    async fn actual_mainnet_header_qualifies_independent_of_agent_port_and_height() {
        mock_peer(Headers::new(vec![expected_header()]), true).await;
    }
}
