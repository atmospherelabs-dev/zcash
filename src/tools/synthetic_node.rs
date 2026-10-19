//! A lightweight node implementation to be used as peers in tests.

use std::{
    collections::HashMap,
    io::{self, Error, ErrorKind},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use assert_matches::assert_matches;
use bytes::{Buf, BufMut, BytesMut};
use futures_util::{sink::SinkExt, TryStreamExt};
use parking_lot::Mutex;
use pea2pea::{
    protocols::{Disconnect, Handshake, Reading, Writing},
    Config as NodeConfig, Connection, ConnectionInfo, ConnectionSide, Node, Pea2Pea,
};
use tokio::{
    sync::mpsc::{self, Receiver, Sender},
    time::timeout,
};
use tokio_util::codec::{Decoder, Encoder, Framed};
use tracing::*;

use crate::{
    protocol::{
        message::{
            checksum,
            constants::{HEADER_LEN, MAGIC, MAGIC_LEN},
            Message, MessageHeader,
        },
        payload::{codec::Codec, Nonce, VarInt, Version},
    },
    tools::message_filter::{Filter, MessageFilter},
};

/// An [`Error`](std::error::Error) type for [`SyntheticNode::inbound_rx`]
pub enum ConnectionError {
    /// The connection was dropped.
    ConnectionDropped,
}

impl std::fmt::Debug for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            ConnectionError::ConnectionDropped => "Connection is dropped".to_string(),
        };

        f.write_str(&str)
    }
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&format!("{self:?}"))
    }
}

impl std::error::Error for ConnectionError {}

/// An [`Error`](std::error::Error) type for [`SyntheticNode::ping_pong_timeout`]
pub enum PingPongError {
    /// The connection was aborted during the [`Ping`](Message::Ping)-[`Pong`](Message::Pong) exchange.
    ConnectionAborted,
    /// An [io::Error] occurred during the [`Ping`](Message::Ping)-[`Pong`](Message::Pong) exchange.
    IoErr(io::Error),
    /// Timeout was exceeded before a [`Pong`](Message::Pong) was received.
    Timeout(Duration),
    /// A message was received which was not [`Pong`](Message::Pong), or the [Pong's nonce](Nonce) did not match.
    Unexpected(Box<Message>),
}

impl std::fmt::Debug for PingPongError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let str = match self {
            PingPongError::ConnectionAborted => "Connection aborted".to_string(),
            PingPongError::IoErr(err) => format!("{err:?}"),
            PingPongError::Timeout(duration) => {
                format!("Timeout after {0:.3}s", duration.as_secs_f32())
            }
            PingPongError::Unexpected(msg) => match &**msg {
                Message::Pong(_) => "Pong nonce did not match".to_string(),
                non_pong => format!("Expected a matching Pong, but got {non_pong:?}"),
            },
        };

        f.write_str(&str)
    }
}

impl std::fmt::Display for PingPongError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // FIXME: Consider specialising the longer debug strings, e.g.
        //        IoErr and Unexpected.
        f.write_str(&format!("{self:?}"))
    }
}

impl std::error::Error for PingPongError {}

impl From<PingPongError> for io::Error {
    fn from(original: PingPongError) -> Self {
        use PingPongError::*;
        match original {
            ConnectionAborted => Error::new(ErrorKind::ConnectionAborted, "Connection aborted"),
            IoErr(err) => err,
            Timeout(duration) => Error::new(
                ErrorKind::TimedOut,
                format!("Timeout after {0:.3}s", duration.as_secs_f64()),
            ),
            Unexpected(msg) => {
                Error::new(ErrorKind::Other, format!("Expected Pong, received {msg:?}"))
            }
        }
    }
}

/// Enables tracing for all [`SyntheticNode`] instances (usually scoped by test).
pub fn enable_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};

    fmt()
        .with_test_writer()
        .with_env_filter(EnvFilter::from_default_env())
        .init();
}

/// Describes the handshake to be performed by a [`SyntheticNode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeKind {
    /// [`Version`] and [`Verack`] in both directions.
    ///
    /// [`Version`]: enum@crate::protocol::message::Message::Version
    /// [`Verack`]: enum@crate::protocol::message::Message::Verack
    Full,
    /// Only [`Version`] messages are exchanged.
    ///
    /// [`Version`]: enum@crate::protocol::message::Message::Version
    VersionOnly,
}

/// A builder for [`SyntheticNode`].
#[derive(Debug, Clone)]
pub struct SyntheticNodeBuilder {
    network_config: NodeConfig,
    handshake: Option<HandshakeKind>,
    message_filter: MessageFilter,
}

impl Default for SyntheticNodeBuilder {
    fn default() -> Self {
        Self {
            network_config: NodeConfig {
                // Set localhost as the default IP.
                listener_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                ..Default::default()
            },
            handshake: None,
            message_filter: MessageFilter::with_all_disabled(),
        }
    }
}

impl SyntheticNodeBuilder {
    /// Creates a [`SyntheticNode`] with the current configuration.
    pub async fn build(&self) -> io::Result<SyntheticNode> {
        // Create the pea2pea node from the config.
        let node = Node::new(self.network_config.clone());

        // Inbound channel size of 100 messages.
        let (tx, rx) = mpsc::channel(100);
        let inner_node =
            InnerNode::new(node, tx, self.message_filter.clone(), self.handshake).await;

        // Enable the read and write protocols
        inner_node.enable_reading().await;
        inner_node.enable_writing().await;
        inner_node.enable_disconnect().await;

        // Always start listening as inner node expects `listening_addr` to be always available.
        inner_node.node().start_listening().await?;

        Ok(SyntheticNode {
            inner_node,
            inbound_rx: rx,
        })
    }

    /// Creates `n` [`SyntheticNode`]'s with the current configuration, and also returns their listening address.
    pub async fn build_n(&self, n: usize) -> io::Result<(Vec<SyntheticNode>, Vec<SocketAddr>)> {
        let mut nodes = Vec::with_capacity(n);
        let mut addrs = Vec::with_capacity(n);
        for _ in 0..n {
            let node = self.build().await?;
            addrs.push(node.listening_addr());
            nodes.push(node);
        }

        Ok((nodes, addrs))
    }

    /// Sets the node's [`MessageFilter`] to [`Filter::AutoReply`].
    pub fn with_all_auto_reply(mut self) -> Self {
        self.message_filter = MessageFilter::with_all_auto_reply();
        self
    }

    /// Enables handshaking with [`HandshakeKind::Full`].
    pub fn with_full_handshake(mut self) -> Self {
        self.handshake = Some(HandshakeKind::Full);
        self
    }

    /// Enables handshaking with [`HandshakeKind::VersionOnly`].
    pub fn with_version_exchange_handshake(mut self) -> Self {
        self.handshake = Some(HandshakeKind::VersionOnly);
        self
    }

    /// Sets the node's [`MessageFilter`].
    pub fn with_message_filter(mut self, filter: MessageFilter) -> Self {
        self.message_filter = filter;
        self
    }

    /// Sets the node's [`NodeConfig`].
    pub fn with_network_config(mut self, config: NodeConfig) -> Self {
        self.network_config = config;
        self
    }
}

/// Convenient abstraction over a `pea2pea` node.
pub struct SyntheticNode {
    inner_node: InnerNode,
    inbound_rx: Receiver<(SocketAddr, Message)>,
}

impl SyntheticNode {
    // FIXME: remove in favour of calling `SyntheticNodeBuilder::default()` or `new` directly?
    pub fn builder() -> SyntheticNodeBuilder {
        SyntheticNodeBuilder::default()
    }

    /// Return a handshake info in form of [`Version`] message.
    pub fn handshake_info(&self, addr: &SocketAddr) -> Option<Version> {
        self.inner_node.handshake_info(addr)
    }

    /// Returns the listening address of the node.
    pub fn listening_addr(&self) -> SocketAddr {
        self.inner_node.node().listening_addr().unwrap()
    }

    /// Connects to the target address.
    ///
    /// If the handshake protocol is enabled it will be executed as well.
    pub async fn connect(&self, target: SocketAddr) -> io::Result<()> {
        self.inner_node.node().connect(target).await?;

        Ok(())
    }

    /// Disconnects from the target address.
    ///
    /// Returns `true` if an actual disconnect took place.
    pub async fn disconnect(&self, target: SocketAddr) -> bool {
        self.inner_node.node().disconnect(target).await
    }

    /// Indicates if the `addr` is registered as a connected peer.
    pub fn is_connected(&self, addr: SocketAddr) -> bool {
        self.inner_node.node().is_connected(addr)
    }

    /// Returns the number of connected peers.
    pub fn num_connected(&self) -> usize {
        self.inner_node.node().num_connected()
    }

    /// Returns the list of active connections for this node.
    pub fn connected_peers(&self) -> Vec<SocketAddr> {
        self.inner_node.node().connected_addrs()
    }

    /// Returns the infos for active connections for this node.
    pub fn connected_peer_infos(&self) -> HashMap<SocketAddr, ConnectionInfo> {
        self.inner_node.node().connection_infos()
    }

    /// Waits until the node has at least one connection, and returns its SocketAddr.
    pub async fn wait_for_connection(&self) -> SocketAddr {
        const SLEEP: Duration = Duration::from_millis(10);
        loop {
            // Mutating the collection is alright since this is a copy of the connections and not the actual list.
            if let Some(addr) = self.connected_peers().pop() {
                return addr;
            }

            tokio::time::sleep(SLEEP).await;
        }
    }

    /// Sends a direct message to the target address.
    pub fn unicast(&self, target: SocketAddr, message: Message) -> io::Result<()> {
        self.inner_node
            .unicast(target, MessageOrBytes::Message(message.into()))?;

        Ok(())
    }

    /// Sends bytes directly to the target address.
    pub fn send_direct_bytes(&self, target: SocketAddr, data: Vec<u8>) -> io::Result<()> {
        self.inner_node
            .unicast(target, MessageOrBytes::Bytes(data))?;

        Ok(())
    }

    /// Reads a message from the inbound (internal) queue of the node.
    /// In case of channel failure, it panics.
    ///
    /// Messages are sent to the queue when unfiltered by the message filter.
    pub async fn recv_message(&mut self) -> (SocketAddr, Message) {
        match self.inbound_rx.recv().await {
            Some(message) => message,
            None => panic!("all senders dropped!"),
        }
    }

    /// Reads a message from the inbound (internal) queue of the node.
    /// In case of channel failure, it returns an [`ConnectionError`].
    ///
    /// Messages are sent to the queue when unfiltered by the message filter.
    pub async fn try_recv_message(&mut self) -> Result<(SocketAddr, Message), ConnectionError> {
        self.inbound_rx
            .recv()
            .await
            .ok_or(ConnectionError::ConnectionDropped)
    }

    // Attempts to read a message from the inbound (internal) queue of the node before the timeout
    // duration has elapsed (seconds).
    // FIXME: logging?
    pub async fn recv_message_timeout(
        &mut self,
        duration: Duration,
    ) -> io::Result<(SocketAddr, Message)> {
        match timeout(duration, self.recv_message()).await {
            Ok(message) => Ok(message),
            Err(_e) => Err(Error::new(
                ErrorKind::TimedOut,
                format!(
                    "could not read message after {0:.3}s",
                    duration.as_secs_f64()
                ),
            )),
        }
    }

    /// Sends [`Ping`], and expects [`Pong`] with a matching [`Nonce`] in reply.
    ///
    /// Uses polling to check that connection is still alive. Returns a [`PingPongError`] if:
    /// - a non-[`Pong`] message is received
    /// - a [`Pong`] with a non-matching [`Nonce`] is receives
    /// - the timeout expires
    /// - the connection breaks
    /// - an [`io::Error`] occurs
    ///
    /// Is useful for checking a node's response to a prior query.
    /// - if it was ignored, this call will succeed with `Ok(())`
    /// - if there was a reply, it will be contained in [`Unexpected`](PingPongError::Unexpected)
    /// - and [`ConnectionAborted`](PingPongError::ConnectionAborted) if the connection was terminated -
    ///
    /// [`Ping`]: enum@crate::protocol::message::Message::Ping
    /// [`Pong`]: enum@crate::protocol::message::Message::Pong
    /// [`Nonce`]: struct@crate::protocol::payload::Nonce
    pub async fn ping_pong_timeout(
        &mut self,
        target: SocketAddr,
        duration: Duration,
    ) -> Result<(), PingPongError> {
        const SLEEP: Duration = Duration::from_millis(10);

        let now = std::time::Instant::now();
        let ping_nonce = Nonce::default();
        if let Err(err) = self.unicast(target, Message::Ping(ping_nonce)) {
            if !self.is_connected(target) {
                return Err(PingPongError::ConnectionAborted);
            } else {
                return Err(PingPongError::IoErr(err));
            }
        }

        while now.elapsed() < duration {
            match self.recv_message_timeout(SLEEP).await {
                Err(_timeout) => {
                    // Check that connection is still alive, so that we can exit sooner
                    if !self.is_connected(target) {
                        return Err(PingPongError::ConnectionAborted);
                    }
                }
                Ok((_, Message::Pong(nonce))) if nonce == ping_nonce => {
                    return Ok(());
                }
                Ok((_, message)) => {
                    return Err(PingPongError::Unexpected(message.into()));
                }
            }
        }

        Err(PingPongError::Timeout(duration))
    }

    /// Waits for the target to disconnect by sending a [`Ping`] request. Errors if
    /// the target responds or doesn't disconnect within the timeout.
    ///
    /// [`Ping`]: enum@crate::protocol::message::Message::Ping
    pub async fn wait_for_disconnect(
        &mut self,
        target: SocketAddr,
        duration: Duration,
    ) -> io::Result<()> {
        match self.ping_pong_timeout(target, duration).await {
            Ok(_) => Err(Error::new(ErrorKind::Other, "connection still active")),
            Err(PingPongError::ConnectionAborted) => Ok(()),
            Err(err) => Err(err.into()),
        }
    }

    /// Gracefully shuts down the node.
    pub async fn shut_down(&self) {
        self.inner_node.node().shut_down().await
    }
}

#[derive(Clone)]
struct InnerNode {
    node: Node,
    handshake: Option<HandshakeKind>,
    inbound_tx: Sender<(SocketAddr, Message)>,
    message_filter: MessageFilter,
    handshake_infos: Arc<Mutex<HashMap<SocketAddr, Version>>>,
}

impl InnerNode {
    async fn new(
        node: Node,
        tx: Sender<(SocketAddr, Message)>,
        message_filter: MessageFilter,
        handshake: Option<HandshakeKind>,
    ) -> Self {
        let node = Self {
            node,
            handshake,
            inbound_tx: tx,
            message_filter,
            handshake_infos: Default::default(),
        };

        if handshake.is_some() {
            node.enable_handshake().await;
        }

        node
    }

    fn handshake_info(&self, addr: &SocketAddr) -> Option<Version> {
        Some(self.handshake_infos.lock().get(addr)?.clone())
    }
}

impl Pea2Pea for InnerNode {
    fn node(&self) -> &Node {
        &self.node
    }
}

// TODO: move to protocol
/// Maximum accepted message body. A full 2,000-header response is nearly 3 MiB.
/// Keep a hard bound while allowing that legitimate response through.
const MAX_FRAME_BODY_LENGTH: usize = 4 * 1024 * 1024;
/// Bound work spent ignoring extension messages before any useful response.
const MAX_CONSECUTIVE_UNKNOWN_MESSAGES: usize = 64;
// These crawler limits bound each unqualified connection before the advertised
// body is buffered. General synthetic-node parsing keeps the larger frame limit.
const MAX_CRAWLER_USER_AGENT_LENGTH: usize = 256;
const MAX_CRAWLER_VERSION_BODY_LENGTH: usize = 80 + 3 + MAX_CRAWLER_USER_AGENT_LENGTH + 5;
const MAX_CRAWLER_ADDR_COUNT: usize = 1_000;
const CRAWLER_ADDR_LENGTH: usize = 30;
const MAX_CRAWLER_ADDR_BODY_LENGTH: usize = 3 + MAX_CRAWLER_ADDR_COUNT * CRAWLER_ADDR_LENGTH;
const CRAWLER_HEADER_LENGTH: usize = 140 + 3 + 1_344 + 1;
const MAX_CRAWLER_HEADERS_BODY_LENGTH: usize = 1 + CRAWLER_HEADER_LENGTH;
const MAX_CRAWLER_LOCATOR_COUNT: usize = 101;
const MAX_CRAWLER_LOCATORS_BODY_LENGTH: usize = 4 + 1 + MAX_CRAWLER_LOCATOR_COUNT * 32 + 32;
const MAX_CRAWLER_IGNORED_BODY_LENGTH: usize = 32 * 1024;

pub struct MessageCodec {
    magic: [u8; MAGIC_LEN],
    consecutive_unknown_messages: usize,
    crawler_only: bool,
}

impl Default for MessageCodec {
    fn default() -> Self {
        Self {
            magic: MAGIC,
            consecutive_unknown_messages: 0,
            crawler_only: false,
        }
    }
}

impl MessageCodec {
    /// Decode only the messages used by the crawler. Other valid frames are
    /// ignored before their payload parser runs, reducing the exposed protocol
    /// surface while retaining full parsing for synthetic-node conformance tests.
    pub fn crawler() -> Self {
        Self {
            crawler_only: true,
            ..Self::default()
        }
    }

    fn accepts_command(&self, command: [u8; 12]) -> bool {
        use crate::protocol::message::constants::*;

        if self.crawler_only {
            matches!(
                command,
                VERSION_COMMAND
                    | VERACK_COMMAND
                    | PING_COMMAND
                    | PONG_COMMAND
                    | GETADDR_COMMAND
                    | ADDR_COMMAND
                    | HEADERS_COMMAND
                    | GETHEADERS_COMMAND
            )
        } else {
            Message::supports_command(command)
        }
    }

    fn max_body_length(&self, command: [u8; 12]) -> usize {
        use crate::protocol::message::constants::*;

        if !self.crawler_only {
            return MAX_FRAME_BODY_LENGTH;
        }
        match command {
            VERSION_COMMAND => MAX_CRAWLER_VERSION_BODY_LENGTH,
            VERACK_COMMAND | GETADDR_COMMAND => 0,
            PING_COMMAND | PONG_COMMAND => 8,
            ADDR_COMMAND => MAX_CRAWLER_ADDR_BODY_LENGTH,
            HEADERS_COMMAND => MAX_CRAWLER_HEADERS_BODY_LENGTH,
            GETHEADERS_COMMAND => MAX_CRAWLER_LOCATORS_BODY_LENGTH,
            _ => MAX_CRAWLER_IGNORED_BODY_LENGTH,
        }
    }

    /// Check all variable counts against the crawler's protocol needs and the
    /// actual encoded bytes before a generic Vec/String parser can allocate.
    fn validate_crawler_body(command: [u8; 12], body: &[u8]) -> io::Result<()> {
        use crate::protocol::message::constants::*;

        let bad_length = || Error::new(ErrorKind::InvalidData, "invalid crawler payload length");
        match command {
            VERSION_COMMAND => {
                let mut variable = body.get(80..).ok_or_else(bad_length)?;
                let user_agent_length =
                    Self::read_bounded_count(&mut variable, MAX_CRAWLER_USER_AGENT_LENGTH)?;
                if variable.len() != user_agent_length + 5 {
                    return Err(bad_length());
                }
            }
            ADDR_COMMAND => {
                let mut addresses = body;
                let count = Self::read_bounded_count(&mut addresses, MAX_CRAWLER_ADDR_COUNT)?;
                if addresses.len() != count * CRAWLER_ADDR_LENGTH {
                    return Err(bad_length());
                }
            }
            HEADERS_COMMAND => {
                let mut headers = body;
                // The pinned proof asks for exactly one header. Empty replies are
                // parsed so qualification can reject them; larger replies fail here.
                let count = Self::read_bounded_count(&mut headers, 1)?;
                if headers.len() != count * CRAWLER_HEADER_LENGTH {
                    return Err(bad_length());
                }
                if count == 1 {
                    let mut solution = &headers[140..];
                    if Self::read_bounded_count(&mut solution, 1_344)? != 1_344 {
                        return Err(bad_length());
                    }
                }
            }
            GETHEADERS_COMMAND => {
                let mut locators = body.get(4..).ok_or_else(bad_length)?;
                let count = Self::read_bounded_count(&mut locators, MAX_CRAWLER_LOCATOR_COUNT)?;
                if locators.len() != count * 32 + 32 {
                    return Err(bad_length());
                }
            }
            _ => (),
        }
        Ok(())
    }

    fn read_bounded_count(bytes: &mut &[u8], maximum: usize) -> io::Result<usize> {
        let original_length = bytes.len();
        let count = *VarInt::decode(bytes)?;
        let encoded_length = original_length - bytes.len();
        let canonical_length = match count {
            0..=252 => 1,
            253..=65_535 => 3,
            _ => 5,
        };
        if count > maximum || encoded_length != canonical_length {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "invalid crawler payload count",
            ));
        }
        Ok(count)
    }
}

impl Decoder for MessageCodec {
    type Item = Message;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        loop {
            if src.len() < HEADER_LEN {
                return Ok(None);
            }

            // Validate the header before buffering its advertised body. Network magic
            // validates framing only; networks sharing magic need a separate chain proof.
            let header = MessageHeader::decode(&mut &src[..HEADER_LEN])?;
            if header.magic != self.magic {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "wrong network message magic",
                ));
            }
            if header.body_length as usize > self.max_body_length(header.command) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "message body exceeds size limit",
                ));
            }
            let frame_length = HEADER_LEN + header.body_length as usize;
            if src.len() < frame_length {
                return Ok(None);
            }

            let mut frame = src.split_to(frame_length);
            frame.advance(HEADER_LEN);
            if checksum(&frame) != header.checksum {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid message checksum",
                ));
            }

            if !self.accepts_command(header.command) {
                self.consecutive_unknown_messages += 1;
                if self.consecutive_unknown_messages > MAX_CONSECUTIVE_UNKNOWN_MESSAGES {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "too many ignored messages",
                    ));
                }
                // Extensions such as sendheaders/sendcmpct must not prevent a peer
                // from answering the next supported request. The bound above also
                // prevents a buffered extension flood from monopolizing the executor.
                continue;
            }

            if self.crawler_only {
                Self::validate_crawler_body(header.command, &frame)?;
            }
            let message = Message::decode(header.command, &mut frame)?;
            self.consecutive_unknown_messages = 0;
            return Ok(Some(message));
        }
    }
}

impl Encoder<Vec<u8>> for MessageCodec {
    type Error = io::Error;

    fn encode(&mut self, message: Vec<u8>, dst: &mut BytesMut) -> Result<(), Self::Error> {
        dst.put_slice(&message);

        Ok(())
    }
}

impl Encoder<Message> for MessageCodec {
    type Error = io::Error;

    fn encode(&mut self, message: Message, dst: &mut BytesMut) -> Result<(), Self::Error> {
        message.encode(dst)
    }
}

impl Encoder<MessageOrBytes> for MessageCodec {
    type Error = io::Error;

    fn encode(&mut self, message: MessageOrBytes, dst: &mut BytesMut) -> Result<(), Self::Error> {
        match message {
            MessageOrBytes::Bytes(message) => Encoder::<Vec<u8>>::encode(self, message, dst),
            MessageOrBytes::Message(message) => Encoder::<Message>::encode(self, *message, dst),
        }
    }
}

// TODO: move to protocol
enum MessageOrBytes {
    Message(Box<Message>),
    Bytes(Vec<u8>),
}

#[async_trait::async_trait]
impl Reading for InnerNode {
    type Message = Message;
    type Codec = MessageCodec;

    fn codec(&self, _addr: SocketAddr, _side: ConnectionSide) -> Self::Codec {
        Default::default()
    }

    async fn process_message(&self, source: SocketAddr, message: Self::Message) -> io::Result<()> {
        let span = self.node().span().clone();

        info!(parent: span.clone(), "processing {:?}", message);
        match self.message_filter.message_filter_type(&message) {
            Filter::AutoReply => {
                // Autoreply with the appropriate response.
                let response = self.message_filter.reply_message(&message);

                debug!(parent: span, "auto replying with {:?}", response);
                self.unicast(source, MessageOrBytes::Message(response.into()))?;
            }

            Filter::Disabled => {
                // Send the message to the node's inbound queue.
                debug!(
                    parent: span,
                    "sending the message to the node's inbound queue"
                );
                self.inbound_tx
                    .send((source, message))
                    .await
                    .map_err(|e| io::Error::new(io::ErrorKind::ConnectionAborted, e))?;
            }

            Filter::Enabled => {
                // Ignore the message.
                debug!(parent: span, "message was ignored by the filter");
            }
        }

        Ok(())
    }
}

impl Writing for InnerNode {
    type Message = MessageOrBytes;
    type Codec = MessageCodec;

    fn codec(&self, _addr: SocketAddr, _side: ConnectionSide) -> Self::Codec {
        Default::default()
    }
}

#[async_trait::async_trait]
impl Handshake for InnerNode {
    async fn perform_handshake(&self, mut conn: Connection) -> io::Result<Connection> {
        let mut version_data: Option<Version> = None;
        let node_conn_side = !conn.side();
        let conn_addr = conn.addr();
        let own_listening_addr = self.node().listening_addr().unwrap();
        let mut framed_stream = Framed::new(self.borrow_stream(&mut conn), MessageCodec::default());

        match (self.handshake, node_conn_side) {
            (Some(HandshakeKind::Full), ConnectionSide::Initiator) => {
                // Send and receive Version.
                let own_version = Message::Version(Version::new(conn_addr, own_listening_addr));
                framed_stream.send(own_version).await?;

                let peer_version = framed_stream.try_next().await?;
                match peer_version {
                    Some(Message::Version(version)) => {
                        // Send and receive Verack.
                        framed_stream.send(Message::Verack).await?;

                        let peer_verack = framed_stream.try_next().await?;
                        assert_matches!(peer_verack, Some(Message::Verack));

                        version_data = Some(version);
                    }
                    Some(other) => {
                        let span = self.node().span().clone();
                        error!(
                            parent: span,
                            "received non-version message during handshake: {:?}", other
                        );
                        panic!("Expected Version, got {other:?}");
                    }
                    None => {
                        // Connection was refused by main node, quietly abort handshake.
                        return Err(io::ErrorKind::ConnectionRefused.into());
                    }
                }
            }
            (Some(HandshakeKind::Full), ConnectionSide::Responder) => {
                // Receive and send Version.
                let peer_version = framed_stream.try_next().await?;
                let node_addr = match peer_version {
                    Some(Message::Version(version)) => {
                        let addr = version.addr_from.addr;
                        version_data = Some(version);
                        addr
                    }
                    Some(other) => {
                        let span = self.node().span().clone();
                        error!(
                            parent: span,
                            "received non-version message during handshake: {:?}", other
                        );
                        panic!("Expected Version, got {other:?}");
                    }
                    None => return Err(io::ErrorKind::InvalidData.into()),
                };

                let own_version = Message::Version(Version::new(node_addr, own_listening_addr));
                framed_stream.send(own_version).await?;

                // Receive and send Verack.
                let peer_verack = framed_stream.try_next().await?;
                assert_matches!(peer_verack, Some(Message::Verack));

                framed_stream.send(Message::Verack).await?;
            }
            (Some(HandshakeKind::VersionOnly), ConnectionSide::Initiator) => {
                let own_version = Message::Version(Version::new(conn_addr, own_listening_addr));
                framed_stream.send(own_version).await?;

                let peer_version = framed_stream.try_next().await?;
                match peer_version {
                    Some(Message::Version(version)) => version_data = Some(version),
                    Some(other) => {
                        let span = self.node().span().clone();
                        error!(
                            parent: span,
                            "received non-version message during handshake: {:?}", other
                        );
                        panic!("Expected Version, got {other:?}");
                    }
                    None => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
            (Some(HandshakeKind::VersionOnly), ConnectionSide::Responder) => {
                // Receive and send Version.
                let peer_version = framed_stream.try_next().await?;
                let node_addr = match peer_version {
                    Some(Message::Version(version)) => {
                        let addr = version.addr_from.addr;
                        version_data = Some(version);
                        addr
                    }
                    Some(other) => {
                        let span = self.node().span().clone();
                        error!(
                            parent: span,
                            "received non-version message during handshake: {:?}", other
                        );
                        panic!("Expected Version, got {other:?}");
                    }
                    None => return Err(io::ErrorKind::InvalidData.into()),
                };

                let own_version = Message::Version(Version::new(node_addr, own_listening_addr));
                framed_stream.send(own_version).await?;
            }
            (None, _) => {}
        }

        // Let's print some info about our new connection.
        if let Some(version) = version_data {
            info!("Handshake done with {conn_addr} => {version:?}");
            self.handshake_infos.lock().insert(conn_addr, version);
        }

        Ok(conn)
    }
}

#[async_trait::async_trait]
impl Disconnect for InnerNode {
    async fn handle_disconnect(&self, addr: SocketAddr) {
        self.handshake_infos.lock().remove(&addr);
    }
}

#[cfg(test)]
mod codec_tests {
    use super::*;
    use crate::protocol::message::constants::{
        ADDR_COMMAND, BLOCK_COMMAND, COMMAND_LEN, GETADDR_COMMAND, GETDATA_COMMAND,
        GETHEADERS_COMMAND, HEADERS_COMMAND, MAGIC_MAINNET, MAGIC_TESTNET, PING_COMMAND,
        PONG_COMMAND, REJECT_COMMAND, TX_COMMAND, VERACK_COMMAND, VERSION_COMMAND,
    };

    fn codec(magic: [u8; MAGIC_LEN]) -> MessageCodec {
        MessageCodec {
            magic,
            consecutive_unknown_messages: 0,
            crawler_only: false,
        }
    }

    fn frame(magic: [u8; MAGIC_LEN], command: [u8; COMMAND_LEN], body: &[u8]) -> BytesMut {
        let mut bytes = BytesMut::new();
        let mut header = MessageHeader::new(command, body);
        header.magic = magic;
        header.encode(&mut bytes).unwrap();
        bytes.put_slice(body);
        bytes
    }

    #[test]
    fn validates_mainnet_and_testnet_framing_without_claiming_chain_identity() {
        for magic in [MAGIC_MAINNET, MAGIC_TESTNET] {
            let mut bytes = frame(magic, VERACK_COMMAND, &[]);
            assert_eq!(
                codec(magic).decode(&mut bytes).unwrap(),
                Some(Message::Verack)
            );
            assert!(bytes.is_empty());
        }
        // A fork sharing mainnet magic also passes framing; only the crawler's
        // separate known-header challenge establishes that the peer serves Zcash.
        let mut shared_magic_frame = frame(MAGIC_MAINNET, VERACK_COMMAND, &[]);
        assert!(codec(MAGIC_MAINNET)
            .decode(&mut shared_magic_frame)
            .unwrap()
            .is_some());
    }

    #[test]
    fn rejects_wrong_magic_before_waiting_for_body() {
        let mut bytes = frame(MAGIC_TESTNET, PING_COMMAND, &[0; 8]);
        bytes.truncate(HEADER_LEN);
        let err = codec(MAGIC_MAINNET).decode(&mut bytes).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_corrupt_checksum_before_parsing_or_ignoring() {
        for command in [PING_COMMAND, *b"sendcmpct\0\0\0"] {
            let mut bytes = frame(MAGIC_MAINNET, command, &[0; 8]);
            bytes[HEADER_LEN] ^= 1;
            assert_eq!(
                codec(MAGIC_MAINNET).decode(&mut bytes).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn buffers_partial_frames_and_rejects_truncated_eof() {
        let mut bytes = frame(MAGIC_MAINNET, PING_COMMAND, &[0; 8]);
        let last_byte = bytes.split_off(bytes.len() - 1);
        let mut decoder = codec(MAGIC_MAINNET);
        let original = bytes.clone();
        assert!(decoder.decode(&mut bytes).unwrap().is_none());
        assert_eq!(bytes, original);
        assert!(decoder.decode_eof(&mut bytes).is_err());
        bytes.extend_from_slice(&last_byte);
        assert!(matches!(
            decoder.decode(&mut bytes).unwrap(),
            Some(Message::Ping(_))
        ));
    }

    #[test]
    fn rejects_oversized_advertised_body_without_buffering() {
        let mut bytes = frame(MAGIC_MAINNET, HEADERS_COMMAND, &[]);
        bytes[16..20].copy_from_slice(&((MAX_FRAME_BODY_LENGTH + 1) as u32).to_le_bytes());
        assert_eq!(
            codec(MAGIC_MAINNET).decode(&mut bytes).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    }

    #[test]
    fn rejects_supported_messages_with_trailing_or_missing_body_bytes() {
        for (command, body) in [
            (VERACK_COMMAND, vec![0]),
            (PING_COMMAND, vec![0; 9]),
            (PING_COMMAND, vec![0; 7]),
        ] {
            let mut bytes = frame(MAGIC_MAINNET, command, &body);
            assert_eq!(
                codec(MAGIC_MAINNET).decode(&mut bytes).unwrap_err().kind(),
                ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn ignores_extension_commands_and_delivers_following_supported_message() {
        let mut bytes = BytesMut::new();
        for command in [*b"sendheaders\0", *b"sendcmpct\0\0\0", *b"cmpctheaders"] {
            bytes.extend_from_slice(&frame(MAGIC_MAINNET, command, &[]));
        }
        bytes.extend_from_slice(&frame(MAGIC_MAINNET, VERACK_COMMAND, &[]));
        assert_eq!(
            codec(MAGIC_MAINNET).decode(&mut bytes).unwrap(),
            Some(Message::Verack)
        );
        assert!(bytes.is_empty());
    }

    #[test]
    fn bounds_unknown_message_floods_even_across_read_chunks() {
        let mut decoder = codec(MAGIC_MAINNET);
        for _ in 0..MAX_CONSECUTIVE_UNKNOWN_MESSAGES {
            let mut bytes = frame(MAGIC_MAINNET, *b"sendheaders\0", &[]);
            assert!(decoder.decode(&mut bytes).unwrap().is_none());
        }
        let mut bytes = frame(MAGIC_MAINNET, *b"sendheaders\0", &[]);
        assert_eq!(
            decoder.decode(&mut bytes).unwrap_err().kind(),
            ErrorKind::InvalidData
        );

        let mut bytes = BytesMut::new();
        for _ in 0..=MAX_CONSECUTIVE_UNKNOWN_MESSAGES {
            bytes.extend_from_slice(&frame(MAGIC_MAINNET, *b"sendheaders\0", &[]));
        }
        assert!(codec(MAGIC_MAINNET).decode(&mut bytes).is_err());
    }

    #[test]
    fn supported_messages_reset_unknown_message_budget() {
        let mut decoder = codec(MAGIC_MAINNET);
        for _ in 0..2 {
            let mut bytes = BytesMut::new();
            for _ in 0..MAX_CONSECUTIVE_UNKNOWN_MESSAGES {
                bytes.extend_from_slice(&frame(MAGIC_MAINNET, *b"sendheaders\0", &[]));
            }
            bytes.extend_from_slice(&frame(MAGIC_MAINNET, VERACK_COMMAND, &[]));
            assert_eq!(decoder.decode(&mut bytes).unwrap(), Some(Message::Verack));
        }
    }

    #[test]
    fn accepts_bounded_two_thousand_header_response() {
        let mut body = BytesMut::new();
        VarInt::new(2_000).encode(&mut body).unwrap();
        for _ in 0..2_000 {
            body.put_slice(&[0; 140]);
            VarInt::new(1_344).encode(&mut body).unwrap();
            body.put_slice(&[0; 1_344]);
            body.put_u8(0);
        }
        assert!(body.len() > 2 * 1024 * 1024);
        let mut bytes = frame(MAGIC_MAINNET, HEADERS_COMMAND, &body);
        match codec(MAGIC_MAINNET).decode(&mut bytes).unwrap() {
            Some(Message::Headers(headers)) => assert_eq!(headers.headers.len(), 2_000),
            other => panic!("expected headers, got {other:?}"),
        }
        assert!(bytes.is_empty());
    }

    #[test]
    fn crawler_ignores_unneeded_payload_parsers_but_still_checks_framing() {
        let mut decoder = MessageCodec::crawler();
        decoder.magic = MAGIC_MAINNET;
        let mut bytes = BytesMut::new();
        for command in [TX_COMMAND, BLOCK_COMMAND, REJECT_COMMAND, GETDATA_COMMAND] {
            // An incomplete v5 transaction can panic in the legacy general Tx
            // parser. Crawler mode never exposes that parser to unsolicited data.
            bytes.extend_from_slice(&frame(MAGIC_MAINNET, command, &[5, 0, 0, 0x80]));
        }
        bytes.extend_from_slice(&frame(MAGIC_MAINNET, VERACK_COMMAND, &[]));
        assert_eq!(decoder.decode(&mut bytes).unwrap(), Some(Message::Verack));

        let mut bytes = frame(MAGIC_MAINNET, TX_COMMAND, &[5, 0, 0, 0x80]);
        bytes[20] ^= 1;
        assert!(decoder.decode(&mut bytes).is_err());
    }

    #[test]
    fn crawler_supported_parsers_handle_short_malformed_bodies_without_panicking() {
        for command in [
            VERSION_COMMAND,
            VERACK_COMMAND,
            PING_COMMAND,
            PONG_COMMAND,
            ADDR_COMMAND,
            GETADDR_COMMAND,
            HEADERS_COMMAND,
            GETHEADERS_COMMAND,
            GETDATA_COMMAND,
        ] {
            for byte in [0, 0xff] {
                for body_length in 0..100 {
                    let mut decoder = MessageCodec::crawler();
                    decoder.magic = MAGIC_MAINNET;
                    let mut bytes = frame(MAGIC_MAINNET, command, &vec![byte; body_length]);
                    let _ = decoder.decode(&mut bytes);
                }
            }
        }
    }

    #[test]
    fn crawler_rejects_oversized_announced_bodies_before_buffering() {
        for (command, maximum) in [
            (VERSION_COMMAND, MAX_CRAWLER_VERSION_BODY_LENGTH),
            (VERACK_COMMAND, 0),
            (PING_COMMAND, 8),
            (ADDR_COMMAND, MAX_CRAWLER_ADDR_BODY_LENGTH),
            (HEADERS_COMMAND, MAX_CRAWLER_HEADERS_BODY_LENGTH),
            (GETHEADERS_COMMAND, MAX_CRAWLER_LOCATORS_BODY_LENGTH),
            (GETDATA_COMMAND, MAX_CRAWLER_IGNORED_BODY_LENGTH),
            (*b"sendheaders\0", MAX_CRAWLER_IGNORED_BODY_LENGTH),
        ] {
            let mut bytes = frame(MAGIC_MAINNET, command, &[]);
            bytes[16..20].copy_from_slice(&((maximum + 1) as u32).to_le_bytes());
            let mut decoder = MessageCodec::crawler();
            decoder.magic = MAGIC_MAINNET;
            let error = decoder.decode(&mut bytes).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::InvalidData);
            assert_eq!(error.to_string(), "message body exceeds size limit");
            assert_eq!(bytes.len(), HEADER_LEN);
        }
    }

    #[test]
    fn crawler_checks_counts_without_invoking_allocating_payload_parsers() {
        for (command, prefix_length, count) in [
            (VERSION_COMMAND, 80, MAX_CRAWLER_USER_AGENT_LENGTH + 1),
            (ADDR_COMMAND, 0, MAX_CRAWLER_ADDR_COUNT + 1),
            (HEADERS_COMMAND, 0, 2),
            (GETHEADERS_COMMAND, 4, MAX_CRAWLER_LOCATOR_COUNT + 1),
            (VERSION_COMMAND, 80, 1_000_000),
            (ADDR_COMMAND, 0, 1_000_000),
            (HEADERS_COMMAND, 0, 1_000_000),
            (GETHEADERS_COMMAND, 4, 1_000_000),
        ] {
            let mut body = BytesMut::from(&vec![0; prefix_length][..]);
            VarInt::new(count).encode(&mut body).unwrap();
            // The validator only reads a fixed prefix and CompactSize value;
            // it rejects before Message::decode can construct a Vec or String.
            let error = MessageCodec::validate_crawler_body(command, &body).unwrap_err();
            assert_eq!(error.to_string(), "invalid crawler payload count");
            let mut bytes = frame(MAGIC_MAINNET, command, &body);
            let mut decoder = MessageCodec::crawler();
            decoder.magic = MAGIC_MAINNET;
            assert_eq!(
                decoder.decode(&mut bytes).unwrap_err().to_string(),
                error.to_string()
            );
        }
    }

    #[test]
    fn crawler_rejects_impossible_lengths_and_noncanonical_counts_before_typed_decode() {
        for (command, prefix_length, count) in [
            (VERSION_COMMAND, 80, MAX_CRAWLER_USER_AGENT_LENGTH),
            (ADDR_COMMAND, 0, MAX_CRAWLER_ADDR_COUNT),
            (HEADERS_COMMAND, 0, 1),
            (GETHEADERS_COMMAND, 4, MAX_CRAWLER_LOCATOR_COUNT),
        ] {
            let mut body = BytesMut::from(&vec![0; prefix_length][..]);
            VarInt::new(count).encode(&mut body).unwrap();
            assert_eq!(
                MessageCodec::validate_crawler_body(command, &body)
                    .unwrap_err()
                    .to_string(),
                "invalid crawler payload length"
            );
        }
        assert_eq!(
            MessageCodec::validate_crawler_body(ADDR_COMMAND, &[0xfd, 0, 0])
                .unwrap_err()
                .to_string(),
            "invalid crawler payload count"
        );
    }

    #[test]
    fn crawler_accepts_valid_payloads_at_each_allocation_limit() {
        let mut version = BytesMut::from(&[0; 80][..]);
        VarInt::new(MAX_CRAWLER_USER_AGENT_LENGTH)
            .encode(&mut version)
            .unwrap();
        version.extend_from_slice(&[b'a'; MAX_CRAWLER_USER_AGENT_LENGTH]);
        version.extend_from_slice(&[0; 5]);
        assert_eq!(version.len(), MAX_CRAWLER_VERSION_BODY_LENGTH);

        let mut addresses = BytesMut::new();
        VarInt::new(MAX_CRAWLER_ADDR_COUNT)
            .encode(&mut addresses)
            .unwrap();
        addresses.extend_from_slice(&vec![0; MAX_CRAWLER_ADDR_COUNT * CRAWLER_ADDR_LENGTH]);
        assert_eq!(addresses.len(), MAX_CRAWLER_ADDR_BODY_LENGTH);

        let mut locators = BytesMut::from(&[0; 4][..]);
        VarInt::new(MAX_CRAWLER_LOCATOR_COUNT)
            .encode(&mut locators)
            .unwrap();
        locators.extend_from_slice(&vec![0; MAX_CRAWLER_LOCATOR_COUNT * 32 + 32]);
        assert_eq!(locators.len(), MAX_CRAWLER_LOCATORS_BODY_LENGTH);

        for (command, body) in [
            (VERSION_COMMAND, version),
            (ADDR_COMMAND, addresses),
            (GETHEADERS_COMMAND, locators),
        ] {
            let mut decoder = MessageCodec::crawler();
            decoder.magic = MAGIC_MAINNET;
            let mut bytes = frame(MAGIC_MAINNET, command, &body);
            assert!(decoder.decode(&mut bytes).unwrap().is_some());
        }
    }

    #[test]
    fn crawler_accepts_pinned_checkpoint_header_frame() {
        let header = hex::decode(
            include_str!("crawler/fixtures/mainnet-checkpoint-3520000-header.hex").trim(),
        )
        .unwrap();
        assert_eq!(header.len(), CRAWLER_HEADER_LENGTH);
        let mut body = BytesMut::from(&[1][..]);
        body.extend_from_slice(&header);
        assert_eq!(body.len(), MAX_CRAWLER_HEADERS_BODY_LENGTH);
        let mut bytes = frame(MAGIC_MAINNET, HEADERS_COMMAND, &body);
        let mut decoder = MessageCodec::crawler();
        decoder.magic = MAGIC_MAINNET;
        assert!(
            matches!(decoder.decode(&mut bytes).unwrap(), Some(Message::Headers(headers)) if headers.headers.len() == 1)
        );
        assert!(bytes.is_empty());
    }
}
