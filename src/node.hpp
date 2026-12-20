#pragma once
/// @file node.hpp
/// @brief Top-level P2P node orchestrating all subsystems.
///
/// The Node class ties together:
///   - Identity (keypair, NodeID)
///   - Transport (TCP listener, connections)
///   - Configuration
///
/// Later stages will add:
///   - DHT (k-bucket, routing table, lookup)
///   - Tunnel management
///   - Application services
///   - Metrics

#include "config/config.hpp"
#include "dht/lookup_engine.hpp"
#include "dht/node_record.hpp"
#include "dht/record_store.hpp"
#include "dht/routing_table.hpp"
#include "identity/keypair.hpp"
#include "transport/tcp_connection.hpp"
#include "transport/tcp_listener.hpp"
#include "tunnel/tunnel_manager.hpp"
#include "app/app_messages.hpp"
#include "app/file_transfer.hpp"
#include "app/message_service.hpp"

#include <asio.hpp>

#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <unordered_map>

namespace p2p {

/// Top-level P2P overlay node.
class Node {
public:
    /// Construct a node with the given configuration.
    explicit Node(config::Config cfg);

    /// Initialize identity, start listener, connect to bootstrap peers.
    void start();

    /// Graceful shutdown.
    void stop();

    /// Run the event loop (blocks until stop() is called).
    void run();

    /// Get this node's identity.
    [[nodiscard]] const identity::Keypair& keypair() const { return *keypair_; }
    [[nodiscard]] NodeID node_id() const { return keypair_->node_id(); }

    /// Get the listen port.
    [[nodiscard]] uint16_t listen_port() const;

    /// Connect to a peer by address.
    void connect_to_peer(const std::string& host, uint16_t port);

    /// Send a PING to all connected peers.
    void ping_all();

    /// Get number of active connections.
    [[nodiscard]] std::size_t connection_count() const;

    /// Access routing table.
    [[nodiscard]] const dht::RoutingTable& routing_table() const { return *routing_table_; }
    [[nodiscard]] dht::RoutingTable& routing_table() { return *routing_table_; }

    /// Access record store (Stage 3 DHT storage).
    [[nodiscard]] const dht::RecordStore& record_store() const { return *record_store_; }
    [[nodiscard]] dht::RecordStore& record_store() { return *record_store_; }

    /// Access tunnel manager (Stage 5 onion routing).
    [[nodiscard]] const tunnel::TunnelManager& tunnel_manager() const { return *tunnel_manager_; }
    [[nodiscard]] tunnel::TunnelManager& tunnel_manager() { return *tunnel_manager_; }

    /// Access application messaging service (Stage 6).
    [[nodiscard]] const app::MessageService& message_service() const { return *message_service_; }
    [[nodiscard]] app::MessageService& message_service() { return *message_service_; }

    /// Access chunked file transfer manager (Stage 6).
    [[nodiscard]] const app::FileTransferManager& file_transfer_manager() const { return *file_transfer_manager_; }
    [[nodiscard]] app::FileTransferManager& file_transfer_manager() { return *file_transfer_manager_; }

    /// Send an application message with delivery confirmation (Stage 6).
    /// Automatically uses 3-hop onion tunnel + E2E + AKE when >= 3 diverse relays exist,
    /// or AKE + E2E direct transport in 2-node networks, with automatic relay failure recovery.
    RequestID send_message(const NodeID& recipient,
                           const std::string& text,
                           app::DeliveryCallback cb = nullptr);

    /// Explicitly send an E2E-encrypted application message via a multi-hop onion tunnel
    /// with automatic relay failure recovery. hop_count == 0 uses config_.tunnel.min_relay_hops.
    RequestID send_message_via_tunnel(const NodeID& recipient,
                                      const std::string& text,
                                      app::DeliveryCallback cb = nullptr,
                                      std::size_t hop_count = 0);

    /// Send a local file to recipient in chunks with SHA-256 integrity (Stage 6).
    bool send_file(const NodeID& recipient,
                   const std::filesystem::path& filepath,
                   app::FileSenderSession::ProgressFunc progress_cb = nullptr,
                   app::FileSenderSession::CompletionFunc completion_cb = nullptr);

    /// Query closest nodes to target ID from local routing table.
    [[nodiscard]] std::vector<PeerInfo> find_closest_nodes(const NodeID& target,
                                                           std::size_t count = 4) const;

    /// Send a FIND_NODE request to a specific connected peer.
    void send_find_node(transport::TcpConnection::Ptr conn, const NodeID& target);

    /// Start an asynchronous iterative DHT lookup across the network for target NodeID.
    /// Employs alpha=3 parallelism, auto-connects to newly discovered contacts,
    /// and invokes callback when the lookup converges to the k closest nodes.
    void async_lookup(const NodeID& target,
                      std::function<void(const std::vector<PeerInfo>&, const dht::LookupMetrics&)> callback);

    /// Create and cryptographically sign a NodeRecord for this node (E3-1).
    [[nodiscard]] dht::NodeRecord create_self_record(const std::string& alias = "");

    /// Store a record in DHT across R closest nodes (E3-4).
    /// Quorum: successful if at least 2 confirmations received (or min(2, keepers.size())).
    void publish_record(const NodeID& key,
                        const dht::NodeRecord& record,
                        std::function<void(bool success, std::size_t acks)> callback = nullptr);

    /// Publish this node's own record under its NodeID key (and alias key if set) (E3-4, E3-8).
    void publish_self_record(const std::string& alias = "",
                             std::function<void(bool success, std::size_t acks)> callback = nullptr);

    /// Asynchronously find a value in DHT by key (E3-3).
    /// First checks local store; if not found, queries closest nodes iteratively.
    void async_find_value(const NodeID& key,
                          std::function<void(std::optional<dht::NodeRecord>, const dht::LookupMetrics&)> callback);

    /// Asynchronously resolve an alias by looking up SHA256("alias:" || normalize(alias)) (E3-8).
    void async_resolve_alias(std::string_view alias,
                             std::function<void(std::optional<dht::NodeRecord>, const dht::LookupMetrics&)> callback);

    /// Export routing table state to JSON string (satisfies E2-8 and proof of non-degeneracy).
    [[nodiscard]] std::string export_routing_table_json() const;

    /// Access underlying io_context (used by optional CLI control server).
    [[nodiscard]] asio::io_context& io_context() { return io_; }

    /// Add or update a contact in routing table, triggering network probe of LRU on overflow (E2-4).
    void add_contact(const PeerInfo& peer);

    /// Probe the least recently seen contact in a full bucket (E2-4).
    void probe_lru_contact(const PeerInfo& lru);

    /// Establish an authenticated, encrypted AKE session with a peer (Stage 4, E4-8).
    void initiate_handshake(transport::TcpConnection::Ptr conn,
                            std::function<void(bool success)> callback = nullptr,
                            std::optional<NodeID> expected_peer_id = std::nullopt);

    /// Build a multi-hop onion tunnel (>= 3 hops) to destination (Stage 5).
    void build_tunnel(const NodeID& destination,
                      std::size_t hop_count = 3,
                      tunnel::TunnelBuildCallback callback = nullptr,
                      const std::vector<NodeID>& extra_excluded = {});

    /// Send data through an active tunnel (Stage 5).
    bool send_tunnel_data(const tunnel::CircuitID& circuit_id, ByteSpan payload);

    /// Find an active connection to the given NodeID.
    [[nodiscard]] transport::TcpConnection::Ptr get_connection_to(const NodeID& id);

private:
    /// Handle a new incoming connection.
    void on_accept(transport::TcpConnection::Ptr conn);

    /// Handle a frame from any connection.
    void on_frame(transport::TcpConnection::Ptr conn, const transport::Frame& frame);

    /// Handle disconnection.
    void on_disconnect(transport::TcpConnection::Ptr conn, const std::string& reason);

    /// Register a connection and set up handlers.
    void register_connection(transport::TcpConnection::Ptr conn);

    /// Schedule periodic TTL purge (E3-7).
    void schedule_purge();

    /// Schedule periodic republishing of self-record (E3-7).
    void schedule_republish();

    /// Schedule periodic DHT routing table refresh (config_.dht.refresh_interval_sec).
    void schedule_refresh();

    /// Schedule periodic connection keepalive pings (config_.transport.keepalive_interval_ms).
    void schedule_keepalive();

    /// Retry connecting to bootstrap peers if routing table is still empty (Stage 7 parallel boot).
    void schedule_bootstrap_retry();

    /// Return reachable advertised host (never 0.0.0.0) (E2-5).
    [[nodiscard]] std::string advertised_host() const;

    /// Construct a frame with protocol_version from config (E1-2).
    [[nodiscard]] transport::Frame make_frame(transport::MessageType type, const RequestID& rid) const;

    config::Config                     config_;
    asio::io_context                   io_;
    std::unique_ptr<identity::Keypair> keypair_;
    std::unique_ptr<dht::RoutingTable> routing_table_;
    std::unique_ptr<dht::RecordStore>  record_store_;
    std::unique_ptr<tunnel::TunnelManager> tunnel_manager_;
    std::unique_ptr<app::MessageService> message_service_;
    std::unique_ptr<app::FileTransferManager> file_transfer_manager_;
    transport::TcpListener::Ptr        listener_;

    uint64_t                           record_seq_ = 0;
    std::string                        node_alias_;
    bool                               has_published_self_ = false;
    bool                               has_bootstrapped_ = false;
    std::shared_ptr<asio::steady_timer> purge_timer_;
    std::shared_ptr<asio::steady_timer> republish_timer_;
    std::shared_ptr<asio::steady_timer> refresh_timer_;
    std::shared_ptr<asio::steady_timer> keepalive_timer_;
    std::shared_ptr<asio::steady_timer> bootstrap_retry_timer_;

    // Active connections indexed by remote endpoint string
    mutable std::mutex                 conns_mutex_;
    std::vector<transport::TcpConnection::Ptr> connections_;

    // In-flight RPC request handlers (for request_id correlation)
    mutable std::mutex                 pending_mutex_;
    std::unordered_map<RequestID, std::function<void(const transport::Frame&)>> pending_requests_;

    // In-flight PING requests (E1-6, E2-5)
    struct PendingPing {
        RequestID rid;
        std::optional<NodeID> expected_peer_id;
        std::function<void(bool)> callback;
    };
    mutable std::mutex                 pending_pings_mutex_;
    std::unordered_map<RequestID, PendingPing> pending_pings_;

    /// Send a PING to a connection, correlating request_id and validating response (E1-6, E2-5).
    void send_ping(transport::TcpConnection::Ptr conn,
                   std::optional<NodeID> expected_peer_id = std::nullopt,
                   std::function<void(bool success)> on_result = nullptr);

    /// Ensure an open, PING-verified, AKE-encrypted TCP connection to target_id/address.
    void ensure_secure_connection(const std::optional<NodeID>& target_id,
                                  const PeerAddress& address,
                                  std::function<void(transport::TcpConnection::Ptr)> callback);

    /// Peer Ed25519 public key cache for E2E encryption.
    void cache_peer_pubkey(const NodeID& id,
                           const std::array<uint8_t, identity::ED25519_PK_SIZE>& pk);
    [[nodiscard]] std::optional<std::array<uint8_t, identity::ED25519_PK_SIZE>>
    get_peer_pubkey(const NodeID& id) const;

    /// Persistent owner record sequence counter helpers.
    void load_record_seq();
    void save_record_seq() const;

    /// Route an already-created AppMessage through a 3-hop tunnel (with automatic relay recovery),
    /// or direct AKE link when fewer than hop_count diverse relays exist.
    void deliver_app_message(const app::AppMessage& msg,
                             std::size_t hop_count,
                             bool force_tunnel,
                             const std::vector<NodeID>& excluded_relays,
                             int retries_left,
                             std::optional<PeerAddress> dst_hint = std::nullopt);

    void send_e2e_app_message_over_tunnel(const std::shared_ptr<tunnel::Tunnel>& tunnel,
                                          const app::AppMessage& msg,
                                          const std::optional<PeerAddress>& dst_hint,
                                          std::vector<NodeID> excluded_relays,
                                          int retries_left);

    void handle_tunnel_delivery_failure(const tunnel::CircuitID& cid,
                                        uint64_t seq,
                                        const NodeID& suspected_failed_hop,
                                        const std::string& reason);

    // Concurrent handshake waiters keyed by connection pointer
    struct HandshakeWaiter {
        std::optional<NodeID> expected_peer_id;
        std::function<void(bool)> callback;
    };
    mutable std::mutex handshakes_mutex_;
    std::unordered_map<const transport::TcpConnection*, std::vector<HandshakeWaiter>> pending_handshakes_;

    // Verified peer Ed25519 public keys (NodeID -> pk)
    mutable std::mutex pubkeys_mutex_;
    std::unordered_map<NodeID, std::array<uint8_t, identity::ED25519_PK_SIZE>> peer_pubkeys_;

    // In-flight tunnel deliveries awaiting TUNNEL_ACK (for automatic relay failure recovery)
    struct PendingTunnelDelivery {
        tunnel::CircuitID circuit_id{};
        uint64_t sequence_number{0};
        app::AppMessage app_msg{};
        std::optional<PeerAddress> dst_hint;
        std::vector<NodeID> circuit_hops;
        NodeID entry_hop_id{};
        std::vector<NodeID> excluded_relays;
        int retries_left{0};
        std::shared_ptr<asio::steady_timer> timer;
    };
    mutable std::mutex tunnel_deliveries_mutex_;
    std::unordered_map<std::string, PendingTunnelDelivery> pending_tunnel_deliveries_;

    mutable std::mutex build_timers_mutex_;
    std::unordered_map<tunnel::CircuitID, std::shared_ptr<asio::steady_timer>> build_timers_;
};

} // namespace p2p
