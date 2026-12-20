/// @file node.cpp
/// @brief Top-level P2P node implementation.

#include "node.hpp"
#include "dht/dht_messages.hpp"
#include "identity/node_id.hpp"
#include "security/secure_session.hpp"
#include "security/ake_messages.hpp"

#include <sodium.h>
#include <spdlog/spdlog.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <fstream>

namespace p2p {

// ─── Construction ───────────────────────────────────────────────────

Node::Node(config::Config cfg)
    : config_(std::move(cfg))
{
}

// ─── Start ──────────────────────────────────────────────────────────

void Node::start() {
    // 1. Initialize libsodium
    if (sodium_init() < 0) {
        throw std::runtime_error("Failed to initialize libsodium");
    }

    // 2. Load or generate identity
    auto data_dir = std::filesystem::path(config_.node.data_dir);
    keypair_ = std::make_unique<identity::Keypair>(
        identity::Keypair::load_or_generate(data_dir));
    load_record_seq();

    // Initialize Kademlia routing table
    routing_table_ = std::make_unique<dht::RoutingTable>(
        node_id(), config_.dht.k_bucket_size);

    // Initialize DHT local record store (Stage 3: E3-2, E3-6)
    record_store_ = std::make_unique<dht::RecordStore>();

    // Initialize Tunnel Manager (Stage 5)
    auto profiler = std::make_shared<tunnel::RelayProfiler>(
        config_.tunnel.profiling.ema_alpha_latency,
        config_.tunnel.profiling.ema_alpha_success);
    auto pool = std::make_shared<tunnel::TunnelPool>(config_.tunnel.pool_size);
    tunnel_manager_ = std::make_unique<tunnel::TunnelManager>(
        node_id(), *keypair_, pool, profiler);

    // Initialize Application Services (Stage 6)
    auto download_dir = data_dir / "downloads";
    file_transfer_manager_ = std::make_unique<app::FileTransferManager>(download_dir);
    message_service_ = std::make_unique<app::MessageService>(node_id(), 1000, keypair_.get());
    cache_peer_pubkey(node_id(), keypair_->public_key());

    spdlog::info("═══════════════════════════════════════════════");
    spdlog::info("  P2P Overlay Node starting");
    spdlog::info("  NodeID:  {}", node_id().to_hex());
    spdlog::info("  Listen:  {}:{}", config_.node.listen_address,
                 config_.node.listen_port);
    spdlog::info("  K:       {}", config_.dht.k_bucket_size);
    spdlog::info("  Alpha:   {}", config_.dht.alpha);
    spdlog::info("  R:       {}", config_.dht.replication);
    spdlog::info("═══════════════════════════════════════════════");

    // 3. Start TCP listener
    listener_ = transport::TcpListener::create(
        io_, config_.node.listen_address, config_.node.listen_port);

    listener_->start([this](transport::TcpConnection::Ptr conn) {
        on_accept(std::move(conn));
    });

    // 4. Connect to bootstrap peers
    for (const auto& peer_str : config_.bootstrap.peers) {
        auto colon = peer_str.rfind(':');
        if (colon == std::string::npos) {
            spdlog::warn("Invalid bootstrap peer format: {} (expected host:port)",
                         peer_str);
            continue;
        }
        auto host = peer_str.substr(0, colon);
        auto port = static_cast<uint16_t>(std::stoi(peer_str.substr(colon + 1)));
        transport::TcpConnection::async_connect(
            io_, host, port,
            std::chrono::milliseconds(config_.transport.connect_timeout_ms),
            [this, host, port](transport::TcpConnection::Ptr conn) {
                if (!conn) {
                    spdlog::warn("Initial bootstrap connect failed to {}:{}", host, port);
                    return;
                }
                register_connection(conn);
                send_ping(conn, std::nullopt, [this, conn, host, port](bool ok) {
                    if (ok) {
                        has_bootstrapped_ = true;
                        spdlog::info("Bootstrap peer {}:{} verified; establishing AKE & triggering self-lookup", host, port);
                        initiate_handshake(conn, [this](bool /*ake_ok*/) {
                            async_lookup(node_id(), [](const std::vector<PeerInfo>&, const dht::LookupMetrics&) {});
                        });
                    }
                });
            });
    }

    // 5. Trigger bootstrap self-lookup (E2-7) fallback timer
    if (!config_.bootstrap.peers.empty()) {
        auto timer = std::make_shared<asio::steady_timer>(io_, std::chrono::milliseconds(500));
        timer->async_wait([this, timer](const std::error_code& ec) {
            if (!ec && routing_table_ && routing_table_->total_contacts() > 0) {
                spdlog::info("Triggering bootstrap self-lookup for NodeID {}", node_id().to_short_hex());
                async_lookup(node_id(), [](const std::vector<PeerInfo>& closest, const dht::LookupMetrics& m) {
                    spdlog::info("Bootstrap self-lookup finished: {} peers discovered (RPCs: {}, iterations: {})",
                                 closest.size(), m.total_rpcs, m.iterations);
                });
            }
        });
    }

    // 6. Schedule periodic record maintenance, bucket refresh, keepalive, and bootstrap retry timers
    schedule_purge();
    schedule_republish();
    schedule_refresh();
    schedule_keepalive();
    if (!config_.bootstrap.peers.empty()) {
        schedule_bootstrap_retry();
    }
}

// ─── Stop ───────────────────────────────────────────────────────────

void Node::stop() {
    spdlog::info("Node {} shutting down...", node_id().to_short_hex());

    if (purge_timer_) {
        purge_timer_->cancel();
    }
    if (republish_timer_) {
        republish_timer_->cancel();
    }
    if (refresh_timer_) {
        refresh_timer_->cancel();
    }
    if (keepalive_timer_) {
        keepalive_timer_->cancel();
    }
    if (bootstrap_retry_timer_) {
        bootstrap_retry_timer_->cancel();
    }

    if (listener_) {
        listener_->stop();
    }

    std::vector<transport::TcpConnection::Ptr> to_close;
    {
        std::lock_guard lock(conns_mutex_);
        to_close = std::move(connections_);
    }

    for (auto& conn : to_close) {
        conn->close("Node shutting down");
    }

    io_.stop();
    spdlog::info("Node {} stopped", node_id().to_short_hex());
}

// ─── Run ────────────────────────────────────────────────────────────

void Node::run() {
    spdlog::info("Node {} entering event loop", node_id().to_short_hex());
    io_.run();
}

// ─── Listen port ────────────────────────────────────────────────────

uint16_t Node::listen_port() const {
    return listener_ ? listener_->local_port() : 0;
}

// ─── Helpers (E1-2, E2-5) ───────────────────────────────────────────

std::string Node::advertised_host() const {
    if (!config_.node.advertise_address.empty()) {
        return config_.node.advertise_address;
    }
    if (config_.node.listen_address == "0.0.0.0" || config_.node.listen_address == "::") {
        return "127.0.0.1";
    }
    return config_.node.listen_address;
}

transport::Frame Node::make_frame(transport::MessageType type, const RequestID& rid) const {
    transport::Frame f(type, rid);
    f.version = static_cast<uint8_t>(config_.transport.protocol_version);
    return f;
}

// ─── Helpers (Identity cache, seq persistence, AKE connect) ─────────

void Node::load_record_seq() {
    auto seq_path = std::filesystem::path(config_.node.data_dir) / "record_seq.dat";
    std::ifstream ifs(seq_path);
    uint64_t persisted = 0;
    if (ifs && (ifs >> persisted)) {
        record_seq_ = persisted;
        spdlog::debug("Loaded persistent record_seq={} from {}", record_seq_, seq_path.string());
    }
}

void Node::save_record_seq() const {
    try {
        auto dir = std::filesystem::path(config_.node.data_dir);
        std::filesystem::create_directories(dir);
        auto seq_path = dir / "record_seq.dat";
        std::ofstream ofs(seq_path, std::ios::trunc);
        if (ofs) {
            ofs << record_seq_ << "\n";
        }
    } catch (const std::exception& e) {
        spdlog::warn("Failed to persist record_seq: {}", e.what());
    }
}

void Node::cache_peer_pubkey(const NodeID& id,
                             const std::array<uint8_t, identity::ED25519_PK_SIZE>& pk) {
    if (!identity::verify_node_id(id, pk)) {
        return;
    }
    std::lock_guard lock(pubkeys_mutex_);
    peer_pubkeys_[id] = pk;
}

std::optional<std::array<uint8_t, identity::ED25519_PK_SIZE>>
Node::get_peer_pubkey(const NodeID& id) const {
    std::lock_guard lock(pubkeys_mutex_);
    auto it = peer_pubkeys_.find(id);
    if (it != peer_pubkeys_.end()) {
        return it->second;
    }
    return std::nullopt;
}

void Node::ensure_secure_connection(const std::optional<NodeID>& target_id,
                                    const PeerAddress& address,
                                    std::function<void(transport::TcpConnection::Ptr)> callback) {
    if (target_id && !target_id->is_zero()) {
        auto existing = get_connection_to(*target_id);
        if (existing && existing->is_open()) {
            if (existing->secure_session() && existing->secure_session()->is_active()) {
                if (callback) callback(existing);
                return;
            }
            initiate_handshake(existing, [existing, callback](bool ok) {
                if (callback) callback(ok ? existing : nullptr);
            }, target_id);
            return;
        }
    }

    if (address.host.empty() || address.port == 0) {
        if (callback) callback(nullptr);
        return;
    }

    transport::TcpConnection::async_connect(
        io_, address.host, address.port,
        std::chrono::milliseconds(config_.transport.connect_timeout_ms),
        [this, target_id, callback](transport::TcpConnection::Ptr conn) {
            if (!conn) {
                if (callback) callback(nullptr);
                return;
            }
            register_connection(conn);
            send_ping(conn, target_id, [this, conn, target_id, callback](bool ping_ok) {
                if (!ping_ok) {
                    conn->close("PING verification failed");
                    if (callback) callback(nullptr);
                    return;
                }
                initiate_handshake(conn, [conn, callback](bool ake_ok) {
                    if (callback) callback(ake_ok ? conn : nullptr);
                }, target_id);
            });
        });
}

// ─── Connect to peer (Async E1-3 + AKE) ─────────────────────────────

void Node::connect_to_peer(const std::string& host, uint16_t port) {
    spdlog::info("Connecting asynchronously to peer {}:{}...", host, port);

    transport::TcpConnection::async_connect(
        io_, host, port,
        std::chrono::milliseconds(config_.transport.connect_timeout_ms),
        [this, host, port](transport::TcpConnection::Ptr conn) {
            if (!conn) {
                spdlog::error("Failed to connect to {}:{}", host, port);
                return;
            }
            register_connection(conn);
            send_ping(conn, std::nullopt, [this, conn, host, port](bool ok) {
                if (!ok) {
                    spdlog::warn("Peer {}:{} failed signed PING verification", host, port);
                    conn->close("Signed PING verification failed");
                    return;
                }
                initiate_handshake(conn, [host, port](bool ake_ok) {
                    if (!ake_ok) {
                        spdlog::warn("AKE handshake failed with {}:{}", host, port);
                    }
                });
            });
        });
}

// ─── Ping with correlation & Ed25519 proof-of-possession (E1-6, E2-2, E2-5) ─

namespace {

Bytes build_ping_pong_sign_input(std::string_view tag,
                                 const NodeID& nid,
                                 const RequestID& rid,
                                 uint16_t port) {
    Bytes out;
    out.reserve(tag.size() + NodeID::SIZE + RequestID::SIZE + 2);
    out.insert(out.end(), tag.begin(), tag.end());
    out.insert(out.end(), nid.data.begin(), nid.data.end());
    out.insert(out.end(), rid.data.begin(), rid.data.end());
    out.push_back(static_cast<uint8_t>((port >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    return out;
}

} // namespace

void Node::send_ping(transport::TcpConnection::Ptr conn,
                     std::optional<NodeID> expected_peer_id,
                     std::function<void(bool success)> on_result) {
    if (!conn || !conn->is_open()) {
        if (on_result) on_result(false);
        return;
    }

    auto rid = RequestID::generate();
    auto ping = transport::Frame::make_ping(rid);
    ping.version = static_cast<uint8_t>(config_.transport.protocol_version);

    auto sign_input = build_ping_pong_sign_input("PING:", node_id(), rid, config_.node.listen_port);
    auto sig = keypair_->sign(sign_input);

    nlohmann::json j;
    j["node_id"] = node_id().to_hex();
    j["public_key"] = nlohmann::json::binary_t(
        {keypair_->public_key().begin(), keypair_->public_key().end()});
    j["listen_port"] = config_.node.listen_port;
    j["signature"] = nlohmann::json::binary_t({sig.begin(), sig.end()});
    auto cbor = nlohmann::json::to_cbor(j);
    ping.payload.assign(cbor.begin(), cbor.end());

    auto timer = std::make_shared<asio::steady_timer>(
        io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));

    {
        std::lock_guard lock(pending_pings_mutex_);
        pending_pings_[rid] = PendingPing{
            .rid = rid,
            .expected_peer_id = expected_peer_id,
            .callback = [timer, on_result](bool success) {
                timer->cancel();
                if (on_result) on_result(success);
            }
        };
    }

    timer->async_wait([this, rid, timer](const std::error_code& ec) {
        if (!ec) {
            std::function<void(bool)> cb;
            {
                std::lock_guard lock(pending_pings_mutex_);
                auto it = pending_pings_.find(rid);
                if (it != pending_pings_.end()) {
                    cb = std::move(it->second.callback);
                    pending_pings_.erase(it);
                }
            }
            if (cb) cb(false);
        }
    });

    conn->send(ping);
    spdlog::debug("Sent PING to {} (rid={})", conn->remote_endpoint_str(),
                  rid.to_hex().substr(0, 8));
}

// ─── Ping all ───────────────────────────────────────────────────────

void Node::ping_all() {
    std::vector<transport::TcpConnection::Ptr> active_conns;
    {
        std::lock_guard lock(conns_mutex_);
        active_conns = connections_;
    }
    for (auto& conn : active_conns) {
        send_ping(conn);
    }
}

// ─── Connection count ───────────────────────────────────────────────

std::size_t Node::connection_count() const {
    std::lock_guard lock(conns_mutex_);
    return connections_.size();
}

// ─── Connection handlers ────────────────────────────────────────────

void Node::on_accept(transport::TcpConnection::Ptr conn) {
    spdlog::info("Accepted connection from {}", conn->remote_endpoint_str());
    register_connection(conn);
}

void Node::register_connection(transport::TcpConnection::Ptr conn) {
    // Configure protocol version, max payload, I/O timeout, and write queue limit (E1-2, E1-3, E1-7)
    conn->configure(static_cast<uint8_t>(config_.transport.protocol_version),
                    config_.transport.max_frame_payload,
                    std::chrono::milliseconds(config_.transport.io_timeout_ms),
                    config_.transport.max_write_queue_size);

    // Set up frame handler
    auto weak_conn = std::weak_ptr<transport::TcpConnection>(conn);
    conn->set_frame_handler([this, weak_conn](const transport::Frame& frame) {
        if (auto c = weak_conn.lock()) {
            on_frame(c, frame);
        }
    });

    // Set up disconnect handler
    conn->set_disconnect_handler([this, weak_conn](const std::string& reason) {
        if (auto c = weak_conn.lock()) {
            on_disconnect(c, reason);
        }
    });

    // Start reading
    conn->start_reading();

    // Store the connection
    {
        std::lock_guard lock(conns_mutex_);
        connections_.push_back(conn);
    }
}

void Node::on_frame(transport::TcpConnection::Ptr conn,
                     const transport::Frame& frame) {
    using namespace transport;

    spdlog::debug("Frame from {}: type={}, payload={} bytes",
                  conn->remote_endpoint_str(),
                  message_type_name(frame.type),
                  frame.payload.size());

    // Correlate pending request by request_id (satisfies E2-5)
    std::function<void(const transport::Frame&)> pending_cb;
    if (frame.flags & FrameFlags::IS_RESPONSE) {
        std::lock_guard lock(pending_mutex_);
        auto it = pending_requests_.find(frame.request_id);
        if (it != pending_requests_.end()) {
            pending_cb = std::move(it->second);
            pending_requests_.erase(it);
        }
    }

    // Require active AKE session for protected tunnel and application messages
    bool is_protected_type =
        frame.type == MessageType::TUNNEL_BUILD || frame.type == MessageType::TUNNEL_BUILD_OK ||
        frame.type == MessageType::TUNNEL_BUILD_FAIL || frame.type == MessageType::TUNNEL_DATA ||
        frame.type == MessageType::TUNNEL_ACK || frame.type == MessageType::TUNNEL_CLOSE ||
        frame.type == MessageType::APP_MESSAGE || frame.type == MessageType::APP_ACK ||
        frame.type == MessageType::APP_FILE_META || frame.type == MessageType::APP_FILE_BLOCK ||
        frame.type == MessageType::APP_FILE_ACK || frame.type == MessageType::APP_FILE_COMPLETE;
    if (is_protected_type && (!conn->secure_session() || !conn->secure_session()->is_active())) {
        spdlog::warn("Rejected protected frame {} without active AKE session from {}",
                     message_type_name(frame.type), conn->remote_endpoint_str());
        conn->close("Active AKE session required for protected frames");
        return;
    }

    switch (frame.type) {
        case MessageType::PING: {
            // E2-2: Strict validation of claimed NodeID against public key
            // ONLY accept and answer PING if identity is fully verified!
            if (frame.payload.empty()) {
                spdlog::warn("Rejected PING with empty payload from {}", conn->remote_endpoint_str());
                conn->close("Empty PING payload");
                break;
            }

            try {
                auto j = nlohmann::json::from_cbor(frame.payload);
                if (!j.contains("node_id") || !j.contains("public_key")) {
                    spdlog::warn("Rejected PING missing identity fields from {}", conn->remote_endpoint_str());
                    conn->close("Missing identity in PING");
                    break;
                }

                NodeID peer_id;
                if (!NodeID::from_hex(j["node_id"].get<std::string>(), peer_id)) {
                    spdlog::warn("Malformed NodeID from {}", conn->remote_endpoint_str());
                    conn->close("Malformed NodeID");
                    break;
                }

                auto pk_bytes = j["public_key"].get<nlohmann::json::binary_t>();
                if (pk_bytes.size() != 32) {
                    spdlog::warn("Invalid public key size in PING from {}", conn->remote_endpoint_str());
                    conn->close("Invalid public key size");
                    break;
                }

                std::array<uint8_t, 32> pk;
                std::copy(pk_bytes.begin(), pk_bytes.end(), pk.begin());
                if (!identity::verify_node_id(peer_id, pk)) {
                    spdlog::warn("E2-2 REJECT: Claimed NodeID {} does NOT match public key from {}",
                                 peer_id.to_short_hex(), conn->remote_endpoint_str());
                    conn->close("NodeID mismatch with public key");
                    break;
                }

                // E2-2: Verify proof-of-possession signature in PING
                if (!j.contains("signature")) {
                    spdlog::warn("E2-2 REJECT: PING missing signature from {}", conn->remote_endpoint_str());
                    conn->close("Missing PING signature");
                    break;
                }
                auto sig_bytes = j["signature"].get<nlohmann::json::binary_t>();
                if (sig_bytes.size() != 64) {
                    spdlog::warn("E2-2 REJECT: Invalid signature size in PING from {}", conn->remote_endpoint_str());
                    conn->close("Invalid PING signature size");
                    break;
                }
                std::array<uint8_t, 64> sig{};
                std::copy(sig_bytes.begin(), sig_bytes.end(), sig.begin());
                uint16_t peer_port = j.value("listen_port", conn->remote_port());
                auto ping_sign_input = build_ping_pong_sign_input("PING:", peer_id, frame.request_id, peer_port);
                if (!identity::Keypair::verify(sig, ping_sign_input.data(), ping_sign_input.size(), pk)) {
                    spdlog::warn("E2-2 REJECT: Invalid Ed25519 signature in PING from {}", conn->remote_endpoint_str());
                    conn->close("Invalid PING signature");
                    break;
                }

                // VALIDATION PASSED: Now and only now set peer_id, cache pubkey, add contact, send PONG
                conn->set_peer_id(peer_id);
                cache_peer_pubkey(peer_id, pk);
                spdlog::info("PING from verified NodeID={}", peer_id.to_short_hex());

                PeerInfo peer{
                    .node_id = peer_id,
                    .address = PeerAddress{
                        .host = conn->remote_ip(),
                        .port = peer_port
                    }
                };
                add_contact(peer);

                // Send signed PONG
                auto pong = Frame::make_pong(frame.request_id);
                pong.version = static_cast<uint8_t>(config_.transport.protocol_version);

                auto pong_sign_input = build_ping_pong_sign_input(
                    "PONG:", node_id(), frame.request_id, config_.node.listen_port);
                auto pong_sig = keypair_->sign(pong_sign_input);

                nlohmann::json resp_j;
                resp_j["node_id"] = node_id().to_hex();
                resp_j["public_key"] = nlohmann::json::binary_t(
                    {keypair_->public_key().begin(), keypair_->public_key().end()});
                resp_j["listen_port"] = config_.node.listen_port;
                resp_j["signature"] = nlohmann::json::binary_t({pong_sig.begin(), pong_sig.end()});
                auto cbor = nlohmann::json::to_cbor(resp_j);
                pong.payload.assign(cbor.begin(), cbor.end());

                conn->send(pong);
            } catch (const std::exception& e) {
                spdlog::warn("Failed to parse PING payload from {}: {}", conn->remote_endpoint_str(), e.what());
                conn->close("Invalid CBOR in PING");
            }
            break;
        }

        case MessageType::PONG: {
            // E1-6, E2-5: Correlate PONG by request_id. Unsolicited PONGs must be rejected!
            PendingPing ping_info;
            bool found_pending = false;
            {
                std::lock_guard lock(pending_pings_mutex_);
                auto it = pending_pings_.find(frame.request_id);
                if (it != pending_pings_.end()) {
                    ping_info = it->second;
                    pending_pings_.erase(it);
                    found_pending = true;
                }
            }

            if (!found_pending) {
                spdlog::warn("E1-6 REJECT: Unsolicited or mismatched PONG (request_id={}) from {}",
                             frame.request_id.to_hex().substr(0, 8), conn->remote_endpoint_str());
                break;
            }

            // Strict validation of PONG payload
            if (frame.payload.empty()) {
                spdlog::warn("Rejected PONG with empty payload from {}", conn->remote_endpoint_str());
                if (ping_info.callback) ping_info.callback(false);
                break;
            }

            try {
                auto j = nlohmann::json::from_cbor(frame.payload);
                if (!j.contains("node_id") || !j.contains("public_key")) {
                    spdlog::warn("Rejected PONG missing identity fields from {}", conn->remote_endpoint_str());
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                NodeID peer_id;
                if (!NodeID::from_hex(j["node_id"].get<std::string>(), peer_id)) {
                    spdlog::warn("Malformed NodeID in PONG from {}", conn->remote_endpoint_str());
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                auto pk_bytes = j["public_key"].get<nlohmann::json::binary_t>();
                if (pk_bytes.size() != 32) {
                    spdlog::warn("Invalid public key size in PONG from {}", conn->remote_endpoint_str());
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                std::array<uint8_t, 32> pk;
                std::copy(pk_bytes.begin(), pk_bytes.end(), pk.begin());
                if (!identity::verify_node_id(peer_id, pk)) {
                    spdlog::warn("E2-2 REJECT: Claimed NodeID {} does NOT match public key in PONG from {}",
                                 peer_id.to_short_hex(), conn->remote_endpoint_str());
                    conn->close("NodeID mismatch with public key");
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                // E2-2: Verify proof-of-possession signature in PONG
                if (!j.contains("signature")) {
                    spdlog::warn("E2-2 REJECT: PONG missing signature from {}", conn->remote_endpoint_str());
                    conn->close("Missing PONG signature");
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }
                auto sig_bytes = j["signature"].get<nlohmann::json::binary_t>();
                if (sig_bytes.size() != 64) {
                    spdlog::warn("E2-2 REJECT: Invalid signature size in PONG from {}", conn->remote_endpoint_str());
                    conn->close("Invalid PONG signature size");
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }
                std::array<uint8_t, 64> sig{};
                std::copy(sig_bytes.begin(), sig_bytes.end(), sig.begin());
                uint16_t peer_port = j.value("listen_port", conn->remote_port());
                auto pong_sign_input = build_ping_pong_sign_input("PONG:", peer_id, frame.request_id, peer_port);
                if (!identity::Keypair::verify(sig, pong_sign_input.data(), pong_sign_input.size(), pk)) {
                    spdlog::warn("E2-2 REJECT: Invalid Ed25519 signature in PONG from {}", conn->remote_endpoint_str());
                    conn->close("Invalid PONG signature");
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                // Check expected NodeID if this PING targeted a specific node (E1-6)
                if (ping_info.expected_peer_id && peer_id != *ping_info.expected_peer_id) {
                    spdlog::warn("E1-6 REJECT: Responder NodeID {} does NOT match expected NodeID {}",
                                 peer_id.to_short_hex(), ping_info.expected_peer_id->to_short_hex());
                    conn->close("Unexpected responder NodeID");
                    if (ping_info.callback) ping_info.callback(false);
                    break;
                }

                // VALIDATION PASSED
                conn->set_peer_id(peer_id);
                cache_peer_pubkey(peer_id, pk);
                spdlog::info("PONG from verified NodeID={}", peer_id.to_short_hex());

                PeerInfo peer{
                    .node_id = peer_id,
                    .address = PeerAddress{
                        .host = conn->remote_ip(),
                        .port = peer_port
                    }
                };
                add_contact(peer);

                if (ping_info.callback) {
                    ping_info.callback(true);
                }
            } catch (const std::exception& e) {
                spdlog::warn("Failed to parse PONG payload from {}: {}", conn->remote_endpoint_str(), e.what());
                if (ping_info.callback) ping_info.callback(false);
            }
            break;
        }

        case MessageType::FIND_NODE_REQUEST: {
            dht::FindNodeRequest req;
            if (dht::deserialize_find_node_request(frame.payload, req)) {
                spdlog::debug("FIND_NODE_REQUEST for target {} from {}",
                              req.target.to_short_hex(),
                              req.sender.node_id.to_short_hex());
                // E2-2 & E2-5: Only update routing table if connection identity is verified,
                // and derive IP from TCP socket instead of trusting req.sender.address.host
                if (conn->peer_id() && *conn->peer_id() == req.sender.node_id) {
                    PeerInfo verified_peer{
                        .node_id = *conn->peer_id(),
                        .address = PeerAddress{
                            .host = conn->remote_ip(),
                            .port = req.sender.address.port > 0 ? req.sender.address.port : conn->remote_port()
                        }
                    };
                    add_contact(verified_peer);
                }

                auto closest = routing_table_->find_closest(req.target, config_.dht.k_bucket_size);

                dht::FindNodeResponse resp{.closest_nodes = std::move(closest)};
                auto cbor_payload = dht::serialize_find_node_response(resp);

                auto resp_frame = make_frame(MessageType::FIND_NODE_RESPONSE, frame.request_id);
                resp_frame.flags |= FrameFlags::IS_RESPONSE;
                resp_frame.payload = std::move(cbor_payload);
                conn->send(resp_frame);
            } else {
                spdlog::warn("Malformed FIND_NODE_REQUEST from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::FIND_NODE_RESPONSE: {
            dht::FindNodeResponse resp;
            if (dht::deserialize_find_node_response(frame.payload, resp)) {
                spdlog::debug("FIND_NODE_RESPONSE from {} with {} contacts (candidates only, verified on direct contact)",
                              conn->remote_endpoint_str(),
                              resp.closest_nodes.size());
            } else {
                spdlog::warn("Malformed FIND_NODE_RESPONSE from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::STORE_REQUEST: {
            dht::StoreRequest req;
            if (dht::deserialize_store_request(frame.payload, req)) {
                spdlog::info("STORE_REQUEST for key {} from {}",
                             req.key.to_short_hex(),
                             req.sender.node_id.to_short_hex());
                if (conn->peer_id() && *conn->peer_id() == req.sender.node_id) {
                    PeerInfo verified_peer{
                        .node_id = *conn->peer_id(),
                        .address = PeerAddress{
                            .host = conn->remote_ip(),
                            .port = req.sender.address.port > 0 ? req.sender.address.port : conn->remote_port()
                        }
                    };
                    add_contact(verified_peer);
                }

                uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
                auto err = record_store_->put(
                    req.key, req.record, now,
                    static_cast<std::size_t>(config_.dht.max_record_size));
                bool ok = (err == dht::RecordValidationError::None);
                if (ok) {
                    cache_peer_pubkey(req.record.node_id, req.record.identity_public_key);
                } else {
                    spdlog::warn("STORE_REQUEST rejected: {}", dht::record_validation_error_name(err));
                }

                dht::StoreResponse resp{
                    .key = req.key,
                    .success = ok,
                    .message = ok ? "Stored successfully" : dht::record_validation_error_name(err)
                };
                auto cbor_payload = dht::serialize_store_response(resp);

                auto resp_frame = make_frame(MessageType::STORE_RESPONSE, frame.request_id);
                resp_frame.flags |= FrameFlags::IS_RESPONSE;
                resp_frame.payload = std::move(cbor_payload);
                conn->send(resp_frame);
            } else {
                spdlog::warn("Malformed STORE_REQUEST from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::STORE_RESPONSE: {
            spdlog::debug("STORE_RESPONSE received from {}", conn->remote_endpoint_str());
            break;
        }

        case MessageType::FIND_VALUE_REQUEST: {
            dht::FindValueRequest req;
            if (dht::deserialize_find_value_request(frame.payload, req)) {
                spdlog::info("FIND_VALUE_REQUEST for key {} from {}",
                             req.key.to_short_hex(),
                             req.sender.node_id.to_short_hex());
                if (conn->peer_id() && *conn->peer_id() == req.sender.node_id) {
                    PeerInfo verified_peer{
                        .node_id = *conn->peer_id(),
                        .address = PeerAddress{
                            .host = conn->remote_ip(),
                            .port = req.sender.address.port > 0 ? req.sender.address.port : conn->remote_port()
                        }
                    };
                    add_contact(verified_peer);
                }

                uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
                auto rec_opt = record_store_->get(req.key, now);

                dht::FindValueResponse resp;
                resp.key = req.key;
                if (rec_opt.has_value()) {
                    resp.has_value = true;
                    resp.record = rec_opt;
                    spdlog::info("FIND_VALUE_REQUEST for key {}: value found and returned",
                                 req.key.to_short_hex());
                } else {
                    resp.has_value = false;
                    resp.closest_nodes = routing_table_->find_closest(req.key, config_.dht.k_bucket_size);
                    spdlog::info("FIND_VALUE_REQUEST for key {}: value not found, returning {} closest nodes",
                                 req.key.to_short_hex(), resp.closest_nodes.size());
                }

                auto cbor_payload = dht::serialize_find_value_response(resp);
                auto resp_frame = make_frame(MessageType::FIND_VALUE_RESPONSE, frame.request_id);
                resp_frame.flags |= FrameFlags::IS_RESPONSE;
                resp_frame.payload = std::move(cbor_payload);
                conn->send(resp_frame);
            } else {
                spdlog::warn("Malformed FIND_VALUE_REQUEST from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::FIND_VALUE_RESPONSE: {
            spdlog::debug("FIND_VALUE_RESPONSE received from {}", conn->remote_endpoint_str());
            break;
        }

        case MessageType::HANDSHAKE_INIT: {
            security::HandshakeInit init;
            if (security::deserialize_handshake_init(frame.payload, init)) {
                if (conn->peer_id() && *conn->peer_id() != init.node_id) {
                    spdlog::warn("HANDSHAKE_INIT claimed NodeID {} mismatches verified connection NodeID {}",
                                 init.node_id.to_short_hex(), conn->peer_id()->to_short_hex());
                    conn->close("HANDSHAKE_INIT NodeID mismatch with connection identity");
                    break;
                }
                spdlog::info("Received HANDSHAKE_INIT from claimed NodeID={}", init.node_id.to_short_hex());
                auto session = std::make_shared<security::SecureSession>();
                auto resp = session->process_handshake_init(init, *keypair_);
                if (resp) {
                    cache_peer_pubkey(init.node_id, init.identity_public_key);
                    conn->set_secure_session(session);
                    auto resp_payload = security::serialize_handshake_response(*resp);
                    auto resp_frame = make_frame(MessageType::HANDSHAKE_RESPONSE, frame.request_id);
                    resp_frame.flags |= FrameFlags::IS_RESPONSE;
                    resp_frame.payload = std::move(resp_payload);
                    conn->send(resp_frame);
                    spdlog::info("Sent HANDSHAKE_RESPONSE for session {}", resp->session_id.to_short_hex());
                } else {
                    spdlog::warn("Rejected HANDSHAKE_INIT from {}", conn->remote_endpoint_str());
                    conn->close("HANDSHAKE_INIT validation failed");
                }
            } else {
                spdlog::warn("Malformed HANDSHAKE_INIT from {}", conn->remote_endpoint_str());
                conn->close("Malformed HANDSHAKE_INIT");
            }
            break;
        }

        case MessageType::HANDSHAKE_RESPONSE: {
            spdlog::debug("HANDSHAKE_RESPONSE received from {}", conn->remote_endpoint_str());
            break;
        }

        case MessageType::HANDSHAKE_COMPLETE: {
            security::HandshakeComplete comp;
            if (security::deserialize_handshake_complete(frame.payload, comp)) {
                auto session = conn->secure_session();
                if (session && session->process_handshake_complete(comp)) {
                    conn->set_peer_id(session->peer_node_id());
                    spdlog::info("HANDSHAKE_COMPLETE verified: Secure session {} ACTIVE with peer {}",
                                 session->session_id().to_short_hex(),
                                 session->peer_node_id().to_short_hex());
                } else {
                    spdlog::warn("Invalid HANDSHAKE_COMPLETE from {}", conn->remote_endpoint_str());
                    conn->close("HANDSHAKE_COMPLETE validation failed");
                }
            } else {
                spdlog::warn("Malformed HANDSHAKE_COMPLETE from {}", conn->remote_endpoint_str());
                conn->close("Malformed HANDSHAKE_COMPLETE");
            }
            break;
        }

        // ─── Tunnel Management (Stage 5) ───────────────────────────
        case MessageType::TUNNEL_BUILD: {
            tunnel::TunnelBuildMsg build_msg;
            if (tunnel::deserialize_tunnel_build(frame.payload, build_msg)) {
                NodeID sender_id = conn->peer_id().value_or(NodeID{});
                auto res = tunnel_manager_->handle_tunnel_build(sender_id, build_msg);
                if (std::holds_alternative<tunnel::TunnelBuildOkMsg>(res)) {
                    auto ok_payload = tunnel::serialize_tunnel_build_ok(std::get<tunnel::TunnelBuildOkMsg>(res));
                    auto ok_frame = make_frame(MessageType::TUNNEL_BUILD_OK, frame.request_id);
                    ok_frame.flags |= FrameFlags::IS_RESPONSE;
                    ok_frame.payload = std::move(ok_payload);
                    conn->send(ok_frame);

                    // Forward remaining hop chain to next relay over real network
                    if (build_msg.hop_index + 1 < build_msg.total_hops) {
                        auto next_build = tunnel::TunnelManager::extract_next_hop_build(build_msg);
                        if (!next_build) {
                            tunnel::TunnelBuildFailMsg fail;
                            fail.circuit_id = build_msg.circuit_id;
                            fail.hop_index = static_cast<uint8_t>(build_msg.hop_index + 1);
                            fail.reason = "Missing next hop build descriptor in chain";
                            auto fail_frame = make_frame(MessageType::TUNNEL_BUILD_FAIL, RequestID::generate());
                            fail_frame.payload = tunnel::serialize_tunnel_build_fail(fail);
                            conn->send(fail_frame);
                        } else {
                            auto next_id = build_msg.next_hop_node_id;
                            auto next_addr = build_msg.next_hop_address;
                            auto cid = build_msg.circuit_id;
                            auto prev_conn = conn;
                            ensure_secure_connection(next_id, next_addr,
                                [this, prev_conn, cid, next_build = std::move(*next_build), next_id](transport::TcpConnection::Ptr next_conn) {
                                    if (next_conn && next_conn->is_open()) {
                                        auto fwd = make_frame(MessageType::TUNNEL_BUILD, RequestID::generate());
                                        fwd.payload = tunnel::serialize_tunnel_build(next_build);
                                        next_conn->send(fwd);
                                        spdlog::debug("Forwarded TUNNEL_BUILD circuit {} hop {}/{} to {}",
                                                      cid.to_short_hex(), next_build.hop_index + 1,
                                                      next_build.total_hops, next_id.to_short_hex());
                                    } else {
                                        spdlog::warn("TUNNEL_BUILD forward failed: next relay {} unreachable",
                                                     next_id.to_short_hex());
                                        if (prev_conn && prev_conn->is_open()) {
                                            tunnel::TunnelBuildFailMsg fail;
                                            fail.circuit_id = cid;
                                            fail.hop_index = next_build.hop_index;
                                            fail.reason = "Next relay unreachable during TUNNEL_BUILD";
                                            auto fail_frame = make_frame(MessageType::TUNNEL_BUILD_FAIL, RequestID::generate());
                                            fail_frame.payload = tunnel::serialize_tunnel_build_fail(fail);
                                            prev_conn->send(fail_frame);
                                        }
                                    }
                                });
                        }
                    }
                } else {
                    auto fail_payload = tunnel::serialize_tunnel_build_fail(std::get<tunnel::TunnelBuildFailMsg>(res));
                    auto fail_frame = make_frame(MessageType::TUNNEL_BUILD_FAIL, frame.request_id);
                    fail_frame.flags |= FrameFlags::IS_RESPONSE;
                    fail_frame.payload = std::move(fail_payload);
                    conn->send(fail_frame);
                }
            } else {
                spdlog::warn("Malformed TUNNEL_BUILD from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::TUNNEL_BUILD_OK: {
            tunnel::TunnelBuildOkMsg ok_msg;
            if (tunnel::deserialize_tunnel_build_ok(frame.payload, ok_msg)) {
                auto rstate = tunnel_manager_->get_relay_circuit(ok_msg.circuit_id);
                if (rstate && ok_msg.hop_index > rstate->hop_index && !rstate->prev_hop_node_id.is_zero()) {
                    // Intermediate relay: forward TUNNEL_BUILD_OK back toward initiator
                    auto prev_conn = get_connection_to(rstate->prev_hop_node_id);
                    if (prev_conn && prev_conn->is_open()) {
                        auto fwd = make_frame(MessageType::TUNNEL_BUILD_OK, RequestID::generate());
                        fwd.payload = frame.payload;
                        prev_conn->send(fwd);
                    }
                } else {
                    NodeID sender_id = conn->peer_id().value_or(NodeID{});
                    tunnel_manager_->handle_tunnel_build_ok(sender_id, ok_msg);
                    if (tunnel_manager_->pool()->get_tunnel(ok_msg.circuit_id)) {
                        std::lock_guard lock(build_timers_mutex_);
                        auto it = build_timers_.find(ok_msg.circuit_id);
                        if (it != build_timers_.end()) {
                            it->second->cancel();
                            build_timers_.erase(it);
                        }
                    }
                }
            }
            break;
        }

        case MessageType::TUNNEL_BUILD_FAIL: {
            tunnel::TunnelBuildFailMsg fail_msg;
            if (tunnel::deserialize_tunnel_build_fail(frame.payload, fail_msg)) {
                auto rstate = tunnel_manager_->get_relay_circuit(fail_msg.circuit_id);
                if (rstate && fail_msg.hop_index > rstate->hop_index && !rstate->prev_hop_node_id.is_zero()) {
                    auto prev_conn = get_connection_to(rstate->prev_hop_node_id);
                    if (prev_conn && prev_conn->is_open()) {
                        auto fwd = make_frame(MessageType::TUNNEL_BUILD_FAIL, RequestID::generate());
                        fwd.payload = frame.payload;
                        prev_conn->send(fwd);
                    }
                } else {
                    {
                        std::lock_guard lock(build_timers_mutex_);
                        auto it = build_timers_.find(fail_msg.circuit_id);
                        if (it != build_timers_.end()) {
                            it->second->cancel();
                            build_timers_.erase(it);
                        }
                    }
                    NodeID sender_id = conn->peer_id().value_or(NodeID{});
                    tunnel_manager_->handle_tunnel_build_fail(sender_id, fail_msg);
                }
            }
            break;
        }

        case MessageType::TUNNEL_DATA: {
            tunnel::TunnelDataMsg data_msg;
            if (tunnel::deserialize_tunnel_data(frame.payload, data_msg)) {
                NodeID sender_id = conn->peer_id().value_or(NodeID{});
                auto peeled = tunnel_manager_->handle_tunnel_data(sender_id, data_msg);
                if (peeled) {
                    if (!peeled->is_terminal) {
                        // Forward peeled onion layer to next relay asynchronously over AKE session
                        auto cid = data_msg.circuit_id;
                        auto seq = data_msg.sequence_number;
                        auto next_id = peeled->next_hop_node_id;
                        auto next_addr = peeled->next_hop_address;
                        auto peeled_payload = std::move(peeled->payload);
                        auto prev_conn = conn;
                        auto req_id = frame.request_id;
                        ensure_secure_connection(next_id, next_addr,
                            [this, prev_conn, cid, seq, next_id, peeled_payload = std::move(peeled_payload), req_id](transport::TcpConnection::Ptr next_conn) mutable {
                                if (next_conn && next_conn->is_open()) {
                                    tunnel::TunnelDataMsg fwd_msg;
                                    fwd_msg.circuit_id = cid;
                                    fwd_msg.sequence_number = seq;
                                    fwd_msg.onion_payload = std::move(peeled_payload);
                                    auto fwd_frame = make_frame(MessageType::TUNNEL_DATA, RequestID::generate());
                                    fwd_frame.payload = tunnel::serialize_tunnel_data(fwd_msg);
                                    next_conn->send(fwd_frame);
                                } else {
                                    spdlog::warn("Cannot forward TUNNEL_DATA: next hop {} unreachable",
                                                 next_id.to_short_hex());
                                    if (prev_conn && prev_conn->is_open()) {
                                        tunnel::TunnelAckMsg ack;
                                        ack.circuit_id = cid;
                                        ack.sequence_number = seq;
                                        ack.success = false;
                                        ack.failed_hop_id = next_id;
                                        auto ack_frame = make_frame(MessageType::TUNNEL_ACK, req_id);
                                        ack_frame.payload = tunnel::serialize_tunnel_ack(ack);
                                        prev_conn->send(ack_frame);
                                    }
                                }
                            });
                    } else {
                        // Exit relay (terminal hop)
                        auto dst_id = peeled->next_hop_node_id;
                        auto cid = data_msg.circuit_id;
                        auto seq = data_msg.sequence_number;
                        auto prev_conn = conn;
                        auto req_id = frame.request_id;

                        auto send_exit_ack = [this, prev_conn, cid, seq, req_id](bool ok, const NodeID& failed_hop) {
                            if (prev_conn && prev_conn->is_open()) {
                                tunnel::TunnelAckMsg ack;
                                ack.circuit_id = cid;
                                ack.sequence_number = seq;
                                ack.success = ok;
                                ack.failed_hop_id = failed_hop;
                                auto ack_frame = make_frame(MessageType::TUNNEL_ACK, req_id);
                                ack_frame.payload = tunnel::serialize_tunnel_ack(ack);
                                prev_conn->send(ack_frame);
                            }
                        };

                        if (!dst_id.is_zero() && dst_id != node_id()) {
                            // Forward E2E-encrypted inner frame from exit relay R3 -> Dst over AKE
                            try {
                                auto env = nlohmann::json::from_cbor(peeled->payload.begin(), peeled->payload.end());
                                uint8_t inner_type = env.at("type").get<uint8_t>();
                                auto rid_bin = env.at("rid").get_binary();
                                auto inner_bin = env.at("payload").get_binary();
                                if (rid_bin.size() != RequestID::SIZE) {
                                    send_exit_ack(false, dst_id);
                                    break;
                                }
                                RequestID inner_rid;
                                std::copy_n(rid_bin.begin(), RequestID::SIZE, inner_rid.data.begin());
                                Bytes inner_payload(inner_bin.begin(), inner_bin.end());

                                PeerAddress hint_addr{};
                                if (env.contains("dst_h") && env.contains("dst_p")) {
                                    hint_addr.host = env.at("dst_h").get<std::string>();
                                    hint_addr.port = env.at("dst_p").get<uint16_t>();
                                }

                                auto deliver_to_dst = [this, dst_id, inner_type, inner_rid, inner_payload = std::move(inner_payload), send_exit_ack](const PeerAddress& target_addr) mutable {
                                    ensure_secure_connection(dst_id, target_addr,
                                        [this, dst_id, inner_type, inner_rid, inner_payload = std::move(inner_payload), send_exit_ack](transport::TcpConnection::Ptr dst_conn) mutable {
                                            if (!dst_conn || !dst_conn->is_open()) {
                                                spdlog::warn("Exit relay failed to reach final destination {}", dst_id.to_short_hex());
                                                send_exit_ack(false, dst_id);
                                                return;
                                            }
                                            auto inner_frame = make_frame(static_cast<MessageType>(inner_type), inner_rid);
                                            inner_frame.payload = std::move(inner_payload);

                                            auto timer = std::make_shared<asio::steady_timer>(
                                                io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));
                                            {
                                                std::lock_guard lock(pending_mutex_);
                                                pending_requests_[inner_rid] = [timer, send_exit_ack, dst_id](const transport::Frame& resp_frame) {
                                                    timer->cancel();
                                                    app::AppAck aack;
                                                    bool ok = (resp_frame.type == MessageType::APP_ACK &&
                                                               app::deserialize_app_ack(resp_frame.payload, aack) &&
                                                               aack.ok);
                                                    send_exit_ack(ok, ok ? NodeID{} : dst_id);
                                                };
                                            }
                                            timer->async_wait([this, inner_rid, send_exit_ack, dst_id](const std::error_code& ec) {
                                                if (!ec) {
                                                    {
                                                        std::lock_guard lock(pending_mutex_);
                                                        pending_requests_.erase(inner_rid);
                                                    }
                                                    send_exit_ack(false, dst_id);
                                                }
                                            });
                                            dst_conn->send(inner_frame);
                                        });
                                };

                                if (auto direct_dst = get_connection_to(dst_id)) {
                                    deliver_to_dst(PeerAddress{direct_dst->remote_ip(), direct_dst->remote_port()});
                                } else if (auto rt_dst = routing_table_->find(dst_id)) {
                                    deliver_to_dst(rt_dst->address);
                                } else if (!hint_addr.host.empty() && hint_addr.port > 0) {
                                    deliver_to_dst(hint_addr);
                                } else {
                                    async_find_value(dht::node_record_key(dst_id),
                                        [this, dst_id, deliver_to_dst, send_exit_ack](std::optional<dht::NodeRecord> rec, const dht::LookupMetrics&) mutable {
                                            if (rec && !rec->addresses.empty()) {
                                                deliver_to_dst(rec->addresses.front());
                                            } else {
                                                async_lookup(dst_id, [dst_id, deliver_to_dst, send_exit_ack](const std::vector<PeerInfo>& closest, const dht::LookupMetrics&) mutable {
                                                    for (const auto& p : closest) {
                                                        if (p.node_id == dst_id) {
                                                            deliver_to_dst(p.address);
                                                            return;
                                                        }
                                                    }
                                                    send_exit_ack(false, dst_id);
                                                });
                                            }
                                        });
                                }
                            } catch (...) {
                                send_exit_ack(false, dst_id);
                            }
                        } else {
                            // Local terminal endpoint
                            send_exit_ack(true, NodeID{});
                        }
                    }
                }
            } else {
                spdlog::warn("Malformed TUNNEL_DATA from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::TUNNEL_ACK: {
            tunnel::TunnelAckMsg ack;
            if (tunnel::deserialize_tunnel_ack(frame.payload, ack)) {
                auto rstate = tunnel_manager_->get_relay_circuit(ack.circuit_id);
                if (rstate && !rstate->prev_hop_node_id.is_zero()) {
                    // Intermediate relay: propagate TUNNEL_ACK backward along prev_hop
                    auto prev_conn = get_connection_to(rstate->prev_hop_node_id);
                    if (prev_conn && prev_conn->is_open()) {
                        auto fwd = make_frame(MessageType::TUNNEL_ACK, frame.request_id);
                        fwd.payload = frame.payload;
                        prev_conn->send(fwd);
                    }
                } else {
                    // Initiator received end-to-end tunnel ACK / failure notice
                    std::string key = ack.circuit_id.to_hex() + ":" + std::to_string(ack.sequence_number);
                    PendingTunnelDelivery delivery;
                    bool found = false;
                    {
                        std::lock_guard lock(tunnel_deliveries_mutex_);
                        auto it = pending_tunnel_deliveries_.find(key);
                        if (it != pending_tunnel_deliveries_.end()) {
                            delivery = std::move(it->second);
                            pending_tunnel_deliveries_.erase(it);
                            found = true;
                        }
                    }
                    if (found) {
                        if (delivery.timer) delivery.timer->cancel();
                        if (ack.success) {
                            for (const auto& hid : delivery.circuit_hops) {
                                tunnel_manager_->profiler()->record_result(hid, true);
                            }
                            app::AppAck aack;
                            aack.msg_id = delivery.app_msg.msg_id;
                            aack.sender_id = delivery.app_msg.recipient_id;
                            aack.ok = true;
                            message_service_->handle_app_ack(aack);
                        } else {
                            // Re-insert briefly or directly handle failure recovery
                            {
                                std::lock_guard lock(tunnel_deliveries_mutex_);
                                pending_tunnel_deliveries_[key] = std::move(delivery);
                            }
                            handle_tunnel_delivery_failure(
                                ack.circuit_id, ack.sequence_number,
                                ack.failed_hop_id, "Relay reported tunnel delivery failure");
                        }
                    }
                }
            }
            break;
        }

        case MessageType::TUNNEL_CLOSE: {
            tunnel::TunnelCloseMsg close_msg;
            if (tunnel::deserialize_tunnel_close(frame.payload, close_msg)) {
                tunnel_manager_->close_tunnel(close_msg.circuit_id);
            }
            break;
        }

        // ─── Application Services (Stage 6) ────────────────────────
        case MessageType::APP_MESSAGE: {
            app::AppMessage msg;
            if (app::deserialize_app_message(frame.payload, msg)) {
                spdlog::info("APP_MESSAGE from {}: {} bytes", msg.sender_id.to_short_hex(), msg.text.size());
                auto ack = message_service_->handle_app_message(msg);
                auto ack_bytes = app::serialize_app_ack(ack);
                auto ack_frame = make_frame(MessageType::APP_ACK, frame.request_id);
                ack_frame.flags |= FrameFlags::IS_RESPONSE;
                ack_frame.payload = std::move(ack_bytes);
                conn->send(ack_frame);
            } else {
                spdlog::warn("Malformed APP_MESSAGE from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::APP_ACK: {
            app::AppAck ack;
            if (app::deserialize_app_ack(frame.payload, ack)) {
                spdlog::debug("APP_ACK from {}: ok={}", ack.sender_id.to_short_hex(), ack.ok);
                message_service_->handle_app_ack(ack);
            } else {
                spdlog::warn("Malformed APP_ACK from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::APP_FILE_META: {
            app::FileMeta meta;
            if (app::deserialize_file_meta(frame.payload, meta)) {
                spdlog::info("APP_FILE_META from {}: file='{}', size={} B, chunks={}",
                             meta.sender_id.to_short_hex(), meta.filename, meta.file_size, meta.total_chunks);
                file_transfer_manager_->handle_file_meta(meta);
            } else {
                spdlog::warn("Malformed APP_FILE_META from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::APP_FILE_BLOCK: {
            app::FileBlock block;
            if (app::deserialize_file_block(frame.payload, block)) {
                auto ack_opt = file_transfer_manager_->handle_file_block(
                    block,
                    [this, conn](const NodeID& target, const app::FileComplete& comp) {
                        auto comp_bytes = app::serialize_file_complete(comp);
                        auto comp_frame = make_frame(MessageType::APP_FILE_COMPLETE, RequestID::generate());
                        comp_frame.payload = std::move(comp_bytes);
                        conn->send(comp_frame);
                    });

                if (ack_opt) {
                    auto ack_bytes = app::serialize_file_ack(*ack_opt);
                    auto ack_frame = make_frame(MessageType::APP_FILE_ACK, frame.request_id);
                    ack_frame.flags |= FrameFlags::IS_RESPONSE;
                    ack_frame.payload = std::move(ack_bytes);
                    conn->send(ack_frame);
                }
            } else {
                spdlog::warn("Malformed APP_FILE_BLOCK from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::APP_FILE_ACK: {
            app::FileAck ack;
            if (app::deserialize_file_ack(frame.payload, ack)) {
                file_transfer_manager_->handle_file_ack(
                    ack,
                    [this, conn](const NodeID& target, const app::FileBlock& blk) {
                        auto blk_bytes = app::serialize_file_block(blk);
                        auto blk_frame = make_frame(MessageType::APP_FILE_BLOCK, RequestID::generate());
                        blk_frame.payload = std::move(blk_bytes);
                        conn->send(blk_frame);
                    });
            } else {
                spdlog::warn("Malformed APP_FILE_ACK from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::APP_FILE_COMPLETE: {
            app::FileComplete comp;
            if (app::deserialize_file_complete(frame.payload, comp)) {
                file_transfer_manager_->handle_file_complete(comp);
            } else {
                spdlog::warn("Malformed APP_FILE_COMPLETE from {}", conn->remote_endpoint_str());
            }
            break;
        }

        case MessageType::ERROR: {
            if (!frame.payload.empty()) {
                try {
                    auto j = nlohmann::json::from_cbor(frame.payload);
                    spdlog::warn("ERROR from {}: {}",
                                 conn->remote_endpoint_str(),
                                 j.value("error", "unknown"));
                } catch (...) {
                    spdlog::warn("ERROR from {} (unparseable payload)",
                                 conn->remote_endpoint_str());
                }
            }
            break;
        }

        default:
            spdlog::debug("Unhandled message type {} from {}",
                          message_type_name(frame.type),
                          conn->remote_endpoint_str());
            break;
    }

    if (pending_cb) {
        pending_cb(frame);
    }
}

void Node::on_disconnect(transport::TcpConnection::Ptr conn,
                          const std::string& reason) {
    auto peer_id_opt = conn->peer_id();
    auto peer_str = peer_id_opt
        ? peer_id_opt->to_short_hex()
        : conn->remote_endpoint_str();

    spdlog::info("Disconnected from {}: {}", peer_str, reason);

    // Notify any pending handshake waiters on this connection
    std::vector<HandshakeWaiter> failed_waiters;
    {
        std::lock_guard lock(handshakes_mutex_);
        auto it = pending_handshakes_.find(conn.get());
        if (it != pending_handshakes_.end()) {
            failed_waiters = std::move(it->second);
            pending_handshakes_.erase(it);
        }
    }
    for (auto& w : failed_waiters) {
        if (w.callback) w.callback(false);
    }

    // Remove from connections list
    {
        std::lock_guard lock(conns_mutex_);
        connections_.erase(
            std::remove(connections_.begin(), connections_.end(), conn),
            connections_.end());
    }

    // Fail over any in-flight tunnel deliveries whose entry hop disconnected
    if (peer_id_opt) {
        std::vector<std::pair<tunnel::CircuitID, uint64_t>> affected;
        {
            std::lock_guard lock(tunnel_deliveries_mutex_);
            for (const auto& [k, del] : pending_tunnel_deliveries_) {
                if (del.entry_hop_id == *peer_id_opt) {
                    affected.emplace_back(del.circuit_id, del.sequence_number);
                }
            }
        }
        for (const auto& [cid, seq] : affected) {
            handle_tunnel_delivery_failure(cid, seq, *peer_id_opt, "Entry relay disconnected");
        }
    }
}

std::vector<PeerInfo> Node::find_closest_nodes(const NodeID& target, std::size_t count) const {
    if (!routing_table_) return {};
    return routing_table_->find_closest(target, count);
}

void Node::send_find_node(transport::TcpConnection::Ptr conn, const NodeID& target) {
    if (!conn) return;

    dht::FindNodeRequest req{
        .target = target,
        .sender = PeerInfo{
            .node_id = node_id(),
            .address = PeerAddress{
                .host = advertised_host(),
                .port = config_.node.listen_port
            }
        }
    };

    auto cbor_payload = dht::serialize_find_node_request(req);
    auto rid = RequestID::generate();
    auto frame = make_frame(transport::MessageType::FIND_NODE_REQUEST, rid);
    frame.payload = std::move(cbor_payload);
    conn->send(frame);
    spdlog::debug("Sent FIND_NODE_REQUEST to {} for target {}",
                  conn->remote_endpoint_str(),
                  target.to_short_hex());
}

transport::TcpConnection::Ptr Node::get_connection_to(const NodeID& id) {
    std::lock_guard lock(conns_mutex_);
    for (const auto& conn : connections_) {
        if (conn->peer_id() && *conn->peer_id() == id && conn->is_open()) {
            return conn;
        }
    }
    return nullptr;
}

void Node::async_lookup(const NodeID& target,
                        std::function<void(const std::vector<PeerInfo>&, const dht::LookupMetrics&)> callback) {
    auto session = std::make_shared<dht::LookupSession>(
        target, node_id(), config_.dht.alpha, config_.dht.k_bucket_size);

    // Initial candidates from local routing table
    auto initial_candidates = routing_table_->find_closest(target, config_.dht.alpha * 2);
    session->add_candidates(initial_candidates);

    // Recursive step function (break self-capture cycle cleanly on completion)
    auto finished = std::make_shared<bool>(false);
    auto step_func = std::make_shared<std::function<void()>>();
    *step_func = [this, session, callback, step_func, finished]() {
        if (*finished) return;

        if (session->is_complete()) {
            *finished = true;
            auto cb = callback;
            auto closest = session->get_closest(config_.dht.k_bucket_size);
            auto metrics = session->metrics();
            *step_func = nullptr;
            if (cb) {
                cb(closest, metrics);
            }
            return;
        }

        auto queries = session->pick_next_queries();
        if (queries.empty()) {
            if (session->in_flight_count() == 0 && !*finished) {
                *finished = true;
                auto cb = callback;
                auto closest = session->get_closest(config_.dht.k_bucket_size);
                auto metrics = session->metrics();
                *step_func = nullptr;
                if (cb) {
                    cb(closest, metrics);
                }
            }
            return;
        }

        for (const auto& peer : queries) {
            auto send_lookup_query = [this, session, step_func](const PeerInfo& target_peer,
                                                                 transport::TcpConnection::Ptr c) {
                dht::FindNodeRequest req{
                    .target = session->target(),
                    .sender = PeerInfo{
                        .node_id = node_id(),
                        .address = PeerAddress{
                            .host = advertised_host(),
                            .port = config_.node.listen_port
                        }
                    }
                };

                auto payload = dht::serialize_find_node_request(req);
                auto rid = RequestID::generate();
                auto req_frame = make_frame(transport::MessageType::FIND_NODE_REQUEST, rid);
                req_frame.payload = std::move(payload);

                auto timer = std::make_shared<asio::steady_timer>(
                    io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));
                auto peer_id = target_peer.node_id;

                {
                    std::lock_guard lock(pending_mutex_);
                    pending_requests_[rid] = [session, peer_id, this, timer = timer, step_func](const transport::Frame& resp_frame) {
                        timer->cancel();
                        dht::FindNodeResponse resp;
                        if (dht::deserialize_find_node_response(resp_frame.payload, resp)) {
                            // E2-2: Pass candidates to lookup session; contacts are added to
                            // routing_table_ only after direct PING/PONG key-ownership verification
                            session->on_response(peer_id, resp.closest_nodes);
                        } else {
                            session->on_failure(peer_id);
                        }
                        (*step_func)();
                    };
                }

                timer->async_wait([session, peer_id, rid, this, step_func](const std::error_code& ec) {
                    if (!ec) {
                        {
                            std::lock_guard lock(pending_mutex_);
                            pending_requests_.erase(rid);
                        }
                        session->on_failure(peer_id);
                        (*step_func)();
                    }
                });

                c->send(req_frame);
            };

            auto conn = get_connection_to(peer.node_id);
            if (conn) {
                send_lookup_query(peer, conn);
            } else {
                // E1-3 & E2-2: Async connect, then verify key ownership via signed PING/PONG before querying
                transport::TcpConnection::async_connect(
                    io_, peer.address.host, peer.address.port,
                    std::chrono::milliseconds(config_.transport.connect_timeout_ms),
                    [this, peer, session, step_func, send_lookup_query](transport::TcpConnection::Ptr new_conn) {
                        if (!new_conn) {
                            session->on_failure(peer.node_id);
                            (*step_func)();
                            return;
                        }
                        register_connection(new_conn);
                        send_ping(new_conn, peer.node_id, [this, peer, new_conn, session, step_func, send_lookup_query](bool ping_ok) {
                            if (!ping_ok) {
                                session->on_failure(peer.node_id);
                                (*step_func)();
                                return;
                            }
                            send_lookup_query(peer, new_conn);
                        });
                    });
            }
        }
    };

    // Kick off first lookup step
    (*step_func)();
}

std::string Node::export_routing_table_json() const {
    if (!routing_table_) return "{}";
    return routing_table_->to_json();
}

void Node::add_contact(const PeerInfo& peer) {
    if (!routing_table_) return;
    if (tunnel_manager_) {
        tunnel_manager_->profiler()->register_relay(peer.node_id, peer.address);
    }
    bool added = routing_table_->add_or_update(peer);
    if (!added) {
        // Bucket is full! (E2-4)
        // Probe the least recently seen contact in this bucket
        auto lru = routing_table_->least_recently_seen_in_bucket(peer.node_id);
        if (lru && lru->node_id != peer.node_id) {
            probe_lru_contact(*lru);
        }
    }
}

void Node::probe_lru_contact(const PeerInfo& lru) {
    spdlog::debug("Probing LRU contact {} in full bucket", lru.node_id.to_short_hex());
    auto do_probe = [this, lru_id = lru.node_id](transport::TcpConnection::Ptr c) {
        if (!c) {
            spdlog::info("LRU contact {} unreachable, evicting from bucket", lru_id.to_short_hex());
            routing_table_->remove(lru_id);
            return;
        }
        send_ping(c, lru_id, [this, lru_id](bool success) {
            if (success) {
                spdlog::debug("LRU contact {} responded to probe, keeping as MRU", lru_id.to_short_hex());
                routing_table_->touch(lru_id);
            } else {
                spdlog::info("LRU contact {} failed probe, evicting from bucket", lru_id.to_short_hex());
                routing_table_->remove(lru_id);
            }
        });
    };

    auto conn = get_connection_to(lru.node_id);
    if (conn) {
        do_probe(conn);
    } else {
        transport::TcpConnection::async_connect(
            io_, lru.address.host, lru.address.port,
            std::chrono::milliseconds(config_.transport.connect_timeout_ms),
            [this, do_probe](transport::TcpConnection::Ptr new_conn) {
                if (new_conn) {
                    register_connection(new_conn);
                }
                do_probe(new_conn);
            });
    }
}

dht::NodeRecord Node::create_self_record(const std::string& alias) {
    if (!keypair_) {
        throw std::runtime_error("Cannot create record before node start (no keypair)");
    }
    uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    dht::NodeRecord rec;
    rec.node_id = node_id();
    rec.identity_public_key = keypair_->public_key();
    rec.addresses = {
        PeerAddress{
            .host = advertised_host(),
            .port = config_.node.listen_port
        }
    };
    rec.sequence_number = ++record_seq_;
    save_record_seq();
    rec.issued_at = now;
    rec.expires_at = now + config_.dht.record_ttl_sec;
    rec.alias = alias;
    rec.sign(*keypair_);

    if (!alias.empty()) {
        node_alias_ = alias;
    }

    return rec;
}

void Node::publish_record(const NodeID& key,
                          const dht::NodeRecord& record,
                          std::function<void(bool success, std::size_t acks)> callback) {
    uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    auto v_err = record.validate(now);
    if (v_err != dht::RecordValidationError::None) {
        spdlog::warn("Refusing to publish invalid record: {}",
                     dht::record_validation_error_name(v_err));
        if (callback) callback(false, 0);
        return;
    }

    spdlog::info("E3-7: PUBLISH start key={}, seq={}, ttl={}s",
                 key.to_short_hex(), record.sequence_number,
                 record.expires_at > now ? (record.expires_at - now) : 0);

    // Find R closest nodes across the DHT (E3-4)
    async_lookup(key, [this, key, record, callback, now](const std::vector<PeerInfo>& closest,
                                                         const dht::LookupMetrics&) {
        std::size_t R = static_cast<std::size_t>(std::max(1, config_.dht.replication));

        // Build candidate set = closest from DHT + self, sorted strictly by XOR distance to key
        std::vector<PeerInfo> candidates = closest;
        bool has_self = false;
        for (const auto& p : candidates) {
            if (p.node_id == node_id()) {
                has_self = true;
                break;
            }
        }
        if (!has_self) {
            candidates.push_back(PeerInfo{
                .node_id = node_id(),
                .address = PeerAddress{advertised_host(), config_.node.listen_port}
            });
        }

        std::sort(candidates.begin(), candidates.end(), [&key](const PeerInfo& a, const PeerInfo& b) {
            return a.node_id.xor_distance(key) < b.node_id.xor_distance(key);
        });
        if (candidates.size() > R) {
            candidates.resize(R);
        }

        bool local_is_keeper = false;
        std::vector<PeerInfo> remote_keepers;
        for (const auto& p : candidates) {
            if (p.node_id == node_id()) {
                local_is_keeper = true;
            } else {
                remote_keepers.push_back(p);
            }
        }

        auto acks = std::make_shared<std::size_t>(0);
        if (local_is_keeper) {
            auto put_err = record_store_->put(
                key, record, now, static_cast<std::size_t>(config_.dht.max_record_size));
            if (put_err == dht::RecordValidationError::None) {
                (*acks)++;
            }
        }

        std::size_t total_keepers = candidates.size();
        auto remaining = std::make_shared<std::size_t>(remote_keepers.size());
        auto finished = std::make_shared<bool>(false);
        std::size_t required_quorum = std::min<std::size_t>(2, total_keepers);

        spdlog::info("Publishing record for key {} to {} closest keepers (local_keeper={}, total={}, quorum={})",
                     key.to_short_hex(), remote_keepers.size(), local_is_keeper, total_keepers, required_quorum);

        if (remote_keepers.empty()) {
            if (callback) callback(*acks >= required_quorum, *acks);
            return;
        }

        auto send_store_to_keeper = [this, key, record, acks, remaining, finished, required_quorum, callback]
            (const PeerInfo& target, transport::TcpConnection::Ptr conn) {
            dht::StoreRequest req{
                .key = key,
                .record = record,
                .sender = PeerInfo{
                    .node_id = node_id(),
                    .address = PeerAddress{
                        .host = advertised_host(),
                        .port = config_.node.listen_port
                    }
                }
            };

            auto payload = dht::serialize_store_request(req);
            auto rid = RequestID::generate();
            auto req_frame = make_frame(transport::MessageType::STORE_REQUEST, rid);
            req_frame.payload = std::move(payload);

            auto timer = std::make_shared<asio::steady_timer>(
                io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));
            auto peer_id = target.node_id;

            {
                std::lock_guard lock(pending_mutex_);
                pending_requests_[rid] = [this, timer, acks, remaining, finished, required_quorum, callback, peer_id]
                    (const transport::Frame& resp_frame) {
                    timer->cancel();
                    dht::StoreResponse resp;
                    if (dht::deserialize_store_response(resp_frame.payload, resp) && resp.success) {
                        (*acks)++;
                        spdlog::info("Keeper {} confirmed STORE", peer_id.to_short_hex());
                    } else {
                        spdlog::warn("Keeper {} failed STORE: {}", peer_id.to_short_hex(), resp.message);
                    }

                    (*remaining)--;
                    if (*remaining == 0 && !*finished) {
                        *finished = true;
                        bool ok = (*acks >= required_quorum);
                        if (callback) callback(ok, *acks);
                    }
                };
            }

            timer->async_wait([this, rid, remaining, finished, acks, required_quorum, callback, peer_id]
                (const std::error_code& ec) {
                if (!ec) {
                    {
                        std::lock_guard lock(pending_mutex_);
                        pending_requests_.erase(rid);
                    }
                    spdlog::warn("Keeper {} timed out on STORE", peer_id.to_short_hex());
                    (*remaining)--;
                    if (*remaining == 0 && !*finished) {
                        *finished = true;
                        bool ok = (*acks >= required_quorum);
                        if (callback) callback(ok, *acks);
                    }
                }
            });

            conn->send(req_frame);
        };

        for (const auto& target : remote_keepers) {
            auto conn = get_connection_to(target.node_id);
            if (conn) {
                send_store_to_keeper(target, conn);
            } else {
                transport::TcpConnection::async_connect(
                    io_, target.address.host, target.address.port,
                    std::chrono::milliseconds(config_.transport.connect_timeout_ms),
                    [this, target, remaining, finished, acks, required_quorum, callback, send_store_to_keeper]
                    (transport::TcpConnection::Ptr new_conn) {
                        if (!new_conn) {
                            spdlog::warn("Failed to connect to keeper candidate {}", target.node_id.to_short_hex());
                            (*remaining)--;
                            if (*remaining == 0 && !*finished) {
                                *finished = true;
                                bool ok = (*acks >= required_quorum);
                                if (callback) callback(ok, *acks);
                            }
                            return;
                        }
                        register_connection(new_conn);
                        send_ping(new_conn, target.node_id, [target, new_conn, remaining, finished, acks, required_quorum, callback, send_store_to_keeper](bool ping_ok) {
                            if (!ping_ok) {
                                spdlog::warn("Keeper {} failed PING verification", target.node_id.to_short_hex());
                                (*remaining)--;
                                if (*remaining == 0 && !*finished) {
                                    *finished = true;
                                    bool ok = (*acks >= required_quorum);
                                    if (callback) callback(ok, *acks);
                                }
                                return;
                            }
                            send_store_to_keeper(target, new_conn);
                        });
                    });
            }
        }
    });
}

void Node::publish_self_record(const std::string& alias,
                               std::function<void(bool success, std::size_t acks)> callback) {
    has_published_self_ = true;
    auto rec = create_self_record(alias);
    auto node_key = dht::node_record_key(rec.node_id);

    publish_record(node_key, rec, [this, alias, rec, callback](bool ok1, std::size_t acks1) {
        if (!ok1 || alias.empty()) {
            if (callback) callback(ok1, acks1);
            return;
        }

        auto alias_key = dht::alias_record_key(alias);
        publish_record(alias_key, rec, [callback, acks1](bool ok2, std::size_t acks2) {
            if (callback) callback(ok2, std::min(acks1, acks2));
        });
    });
}

void Node::async_find_value(const NodeID& key,
                            std::function<void(std::optional<dht::NodeRecord>, const dht::LookupMetrics&)> callback) {
    uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());

    // 1. Check local storage
    auto local_rec = record_store_->get(key, now);
    if (local_rec) {
        spdlog::info("FIND_VALUE for key {} resolved from local storage", key.to_short_hex());
        if (callback) {
            dht::LookupMetrics m;
            m.target = key;
            m.success = true;
            callback(local_rec, m);
        }
        return;
    }

    // 2. Perform iterative FIND_VALUE across the network
    auto session = std::make_shared<dht::LookupSession>(
        key, node_id(), config_.dht.alpha, config_.dht.k_bucket_size);

    auto initial = routing_table_->find_closest(key, config_.dht.alpha * 2);
    session->add_candidates(initial);

    auto found_record = std::make_shared<std::optional<dht::NodeRecord>>(std::nullopt);
    auto finished = std::make_shared<bool>(false);

    auto step_func = std::make_shared<std::function<void()>>();
    *step_func = [this, session, key, found_record, finished, callback, step_func]() {
        if (*finished) return;

        if (session->is_complete()) {
            *finished = true;
            session->metrics().success = found_record->has_value();
            auto res = *found_record;
            auto metrics = session->metrics();
            auto cb = callback;
            *step_func = nullptr;
            if (cb) {
                cb(res, metrics);
            }
            return;
        }

        auto queries = session->pick_next_queries();
        if (queries.empty()) {
            if (session->in_flight_count() == 0 && !*finished) {
                *finished = true;
                session->metrics().success = found_record->has_value();
                auto res = *found_record;
                auto metrics = session->metrics();
                auto cb = callback;
                *step_func = nullptr;
                if (cb) {
                    cb(res, metrics);
                }
            }
            return;
        }

        for (const auto& peer : queries) {
            auto send_fv_query = [this, key, session, found_record, finished, callback, step_func]
                (const PeerInfo& target_peer, transport::TcpConnection::Ptr c) {
                dht::FindValueRequest req{
                    .key = key,
                    .sender = PeerInfo{
                        .node_id = node_id(),
                        .address = PeerAddress{
                            .host = advertised_host(),
                            .port = config_.node.listen_port
                        }
                    }
                };

                auto payload = dht::serialize_find_value_request(req);
                auto rid = RequestID::generate();
                auto req_frame = make_frame(transport::MessageType::FIND_VALUE_REQUEST, rid);
                req_frame.payload = std::move(payload);

                auto timer = std::make_shared<asio::steady_timer>(
                    io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));
                auto peer_id = target_peer.node_id;

                {
                    std::lock_guard lock(pending_mutex_);
                    pending_requests_[rid] = [this, timer, session, key, peer_id, found_record, finished, callback, step_func]
                        (const transport::Frame& resp_frame) {
                        timer->cancel();
                        dht::FindValueResponse resp;
                        if (dht::deserialize_find_value_response(resp_frame.payload, resp)) {
                            if (resp.has_value && resp.record.has_value()) {
                                uint64_t cur_time = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                    std::chrono::system_clock::now().time_since_epoch()).count());
                                // Validate key binding, conflict rules, signature, size & anti-rollback via RecordStore
                                auto put_err = record_store_->put(
                                    key, *resp.record, cur_time,
                                    static_cast<std::size_t>(config_.dht.max_record_size));
                                if (put_err == dht::RecordValidationError::None) {
                                    cache_peer_pubkey(resp.record->node_id, resp.record->identity_public_key);
                                    if (!found_record->has_value() ||
                                        resp.record->sequence_number > (*found_record)->sequence_number) {
                                        *found_record = resp.record;
                                    }
                                    spdlog::info("FIND_VALUE: Verified record (seq={}) from keeper {}",
                                                 resp.record->sequence_number, peer_id.to_short_hex());
                                    session->on_response(peer_id, resp.closest_nodes);
                                } else if (put_err == dht::RecordValidationError::RollbackDetected) {
                                    // Valid same-owner record older than our already-verified record: retain highest valid seq
                                    auto latest = record_store_->get(key, cur_time);
                                    if (latest &&
                                        (!found_record->has_value() ||
                                         latest->sequence_number > (*found_record)->sequence_number)) {
                                        *found_record = latest;
                                    }
                                    session->on_response(peer_id, resp.closest_nodes);
                                } else {
                                    spdlog::warn("FIND_VALUE: Rejected invalid/conflicting record from {}: {}",
                                                 peer_id.to_short_hex(),
                                                 dht::record_validation_error_name(put_err));
                                    session->on_failure(peer_id);
                                }
                            } else {
                                // Value not found at this node; process closer contacts as lookup candidates (E2-2)
                                session->on_response(peer_id, resp.closest_nodes);
                            }
                        } else {
                            session->on_failure(peer_id);
                        }
                        (*step_func)();
                    };
                }

                timer->async_wait([this, session, peer_id, rid, step_func](const std::error_code& ec) {
                    if (!ec) {
                        {
                            std::lock_guard lock(pending_mutex_);
                            pending_requests_.erase(rid);
                        }
                        session->on_failure(peer_id);
                        (*step_func)();
                    }
                });

                c->send(req_frame);
            };

            auto conn = get_connection_to(peer.node_id);
            if (conn) {
                send_fv_query(peer, conn);
            } else {
                transport::TcpConnection::async_connect(
                    io_, peer.address.host, peer.address.port,
                    std::chrono::milliseconds(config_.transport.connect_timeout_ms),
                    [this, peer, session, step_func, send_fv_query](transport::TcpConnection::Ptr new_conn) {
                        if (!new_conn) {
                            session->on_failure(peer.node_id);
                            (*step_func)();
                            return;
                        }
                        register_connection(new_conn);
                        send_ping(new_conn, peer.node_id, [peer, new_conn, session, step_func, send_fv_query](bool ping_ok) {
                            if (!ping_ok) {
                                session->on_failure(peer.node_id);
                                (*step_func)();
                                return;
                            }
                            send_fv_query(peer, new_conn);
                        });
                    });
            }
        }
    };

    (*step_func)();
}

void Node::async_resolve_alias(std::string_view alias,
                               std::function<void(std::optional<dht::NodeRecord>, const dht::LookupMetrics&)> callback) {
    auto key = dht::alias_record_key(alias);
    async_find_value(key, std::move(callback));
}

void Node::schedule_purge() {
    purge_timer_ = std::make_shared<asio::steady_timer>(io_, std::chrono::seconds(15));
    purge_timer_->async_wait([this](const std::error_code& ec) {
        if (!ec && record_store_) {
            uint64_t now = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count());
            auto purged = record_store_->purge_expired(now);
            if (purged > 0) {
                spdlog::info("E3-7: Purged {} expired record(s) from DHT storage", purged);
            }
            schedule_purge();
        }
    });
}

void Node::schedule_republish() {
    int interval = config_.dht.republish_interval_sec > 0 ? config_.dht.republish_interval_sec : 80;
    republish_timer_ = std::make_shared<asio::steady_timer>(io_, std::chrono::seconds(interval));
    republish_timer_->async_wait([this](const std::error_code& ec) {
        if (!ec && keypair_) {
            if (has_published_self_) {
                spdlog::info("E3-7: Routine republish of self-record (alias='{}')", node_alias_);
                publish_self_record(node_alias_, [](bool ok, std::size_t acks) {
                    spdlog::info("E3-7: Self-record republish complete: success={}, acks={}", ok, acks);
                });
            }
            schedule_republish();
        }
    });
}

void Node::schedule_refresh() {
    int interval = config_.dht.refresh_interval_sec;
    if (interval <= 0) return;

    refresh_timer_ = std::make_shared<asio::steady_timer>(io_, std::chrono::seconds(interval));
    refresh_timer_->async_wait([this](const std::error_code& ec) {
        if (!ec && keypair_) {
            if (routing_table_ && routing_table_->total_contacts() > 0) {
                spdlog::debug("DHT bucket refresh lookup for NodeID {}", node_id().to_short_hex());
                async_lookup(NodeID::random(), [](const std::vector<PeerInfo>&, const dht::LookupMetrics&) {});
            }
            schedule_refresh();
        }
    });
}

void Node::schedule_keepalive() {
    int interval_ms = config_.transport.keepalive_interval_ms;
    if (interval_ms <= 0) return;

    keepalive_timer_ = std::make_shared<asio::steady_timer>(io_, std::chrono::milliseconds(interval_ms));
    keepalive_timer_->async_wait([this](const std::error_code& ec) {
        if (!ec && keypair_) {
            ping_all();
            schedule_keepalive();
        }
    });
}

void Node::schedule_bootstrap_retry() {
    bootstrap_retry_timer_ = std::make_shared<asio::steady_timer>(io_, std::chrono::milliseconds(1000));
    bootstrap_retry_timer_->async_wait([this](const std::error_code& ec) {
        if (!ec && keypair_ && routing_table_) {
            if (!has_bootstrapped_) {
                spdlog::info("Bootstrap retry: upstream seed not yet verified, reconnecting to bootstrap peers...");
                for (const auto& peer_str : config_.bootstrap.peers) {
                    auto colon = peer_str.rfind(':');
                    if (colon == std::string::npos) continue;
                    auto host = peer_str.substr(0, colon);
                    auto port = static_cast<uint16_t>(std::stoi(peer_str.substr(colon + 1)));
                    transport::TcpConnection::async_connect(
                        io_, host, port,
                        std::chrono::milliseconds(config_.transport.connect_timeout_ms),
                        [this](transport::TcpConnection::Ptr conn) {
                            if (!conn) return;
                            register_connection(conn);
                            send_ping(conn, std::nullopt, [this, conn](bool ok) {
                                if (ok) {
                                    has_bootstrapped_ = true;
                                    initiate_handshake(conn, [this](bool /*ake_ok*/) {
                                        async_lookup(node_id(), [](const std::vector<PeerInfo>&, const dht::LookupMetrics&) {});
                                    });
                                }
                            });
                        });
                }
                schedule_bootstrap_retry();
            }
        }
    });
}

void Node::initiate_handshake(transport::TcpConnection::Ptr conn,
                              std::function<void(bool success)> callback,
                              std::optional<NodeID> expected_peer_id) {
    if (!conn || !conn->is_open()) {
        if (callback) callback(false);
        return;
    }

    auto conn_ptr = conn.get();
    {
        std::lock_guard lock(handshakes_mutex_);
        if (conn->secure_session() && conn->secure_session()->is_active()) {
            bool ok = true;
            if (expected_peer_id && conn->secure_session()->peer_node_id() != *expected_peer_id) {
                spdlog::warn("Active AKE peer NodeID {} mismatches expected {}",
                             conn->secure_session()->peer_node_id().to_short_hex(),
                             expected_peer_id->to_short_hex());
                ok = false;
            }
            if (callback) callback(ok);
            return;
        }

        auto& waiters = pending_handshakes_[conn_ptr];
        bool already_in_flight = !waiters.empty();
        waiters.push_back(HandshakeWaiter{expected_peer_id, std::move(callback)});
        if (already_in_flight) {
            return;
        }
    }

    auto notify_waiters = [this, conn_ptr](bool success, const std::optional<NodeID>& actual_id = std::nullopt) {
        std::vector<HandshakeWaiter> waiters;
        {
            std::lock_guard lock(handshakes_mutex_);
            auto it = pending_handshakes_.find(conn_ptr);
            if (it != pending_handshakes_.end()) {
                waiters = std::move(it->second);
                pending_handshakes_.erase(it);
            }
        }
        for (auto& w : waiters) {
            bool w_ok = success;
            if (w_ok && w.expected_peer_id && actual_id && *actual_id != *w.expected_peer_id) {
                w_ok = false;
            }
            if (w.callback) w.callback(w_ok);
        }
    };

    auto session = std::make_shared<security::SecureSession>();
    conn->set_secure_session(session);

    auto init = session->initiate_handshake(*keypair_);
    auto payload = security::serialize_handshake_init(init);

    auto rid = RequestID::generate();
    auto req_frame = make_frame(transport::MessageType::HANDSHAKE_INIT, rid);
    req_frame.payload = std::move(payload);

    auto timer = std::make_shared<asio::steady_timer>(
        io_, std::chrono::milliseconds(config_.transport.io_timeout_ms));

    {
        std::lock_guard lock(pending_mutex_);
        pending_requests_[rid] = [this, conn, conn_ptr, session, timer, notify_waiters]
            (const transport::Frame& resp_frame) {
            timer->cancel();
            if (resp_frame.type != transport::MessageType::HANDSHAKE_RESPONSE) {
                conn->close("Unexpected frame type in AKE");
                notify_waiters(false);
                return;
            }

            security::HandshakeResponse resp;
            if (!security::deserialize_handshake_response(resp_frame.payload, resp)) {
                spdlog::warn("Failed to deserialize HANDSHAKE_RESPONSE from {}", conn->remote_endpoint_str());
                conn->close("Malformed HANDSHAKE_RESPONSE");
                notify_waiters(false);
                return;
            }

            // Check expected peer identity BEFORE completing handshake
            if (conn->peer_id() && resp.node_id != *conn->peer_id()) {
                spdlog::warn("AKE responder NodeID {} mismatches PING-verified NodeID {}",
                             resp.node_id.to_short_hex(), conn->peer_id()->to_short_hex());
                conn->close("AKE NodeID mismatch with connection peer");
                notify_waiters(false);
                return;
            }
            {
                std::lock_guard lock(handshakes_mutex_);
                auto it = pending_handshakes_.find(conn_ptr);
                if (it != pending_handshakes_.end()) {
                    for (const auto& w : it->second) {
                        if (w.expected_peer_id && resp.node_id != *w.expected_peer_id) {
                            spdlog::warn("AKE responder NodeID {} mismatches expected NodeID {}",
                                         resp.node_id.to_short_hex(), w.expected_peer_id->to_short_hex());
                            conn->close("AKE responder NodeID mismatch");
                            // Release lock via notify outside scope: defer below
                            goto expected_mismatch;
                        }
                    }
                }
            }

            if (false) {
            expected_mismatch:
                notify_waiters(false);
                return;
            }

            auto comp = session->process_handshake_response(resp, *keypair_);
            if (!comp) {
                spdlog::warn("Failed to process HANDSHAKE_RESPONSE from {}", conn->remote_endpoint_str());
                conn->close("AKE HANDSHAKE_RESPONSE validation failed");
                notify_waiters(false);
                return;
            }

            conn->set_peer_id(session->peer_node_id());
            cache_peer_pubkey(session->peer_node_id(), resp.identity_public_key);

            // Send HANDSHAKE_COMPLETE
            auto comp_frame = make_frame(transport::MessageType::HANDSHAKE_COMPLETE, RequestID::generate());
            comp_frame.payload = security::serialize_handshake_complete(*comp);
            conn->send(comp_frame);

            spdlog::info("AKE handshake successfully completed with peer {}", session->peer_node_id().to_short_hex());
            notify_waiters(true, session->peer_node_id());
        };
    }

    timer->async_wait([this, rid, conn, notify_waiters](const std::error_code& ec) {
        if (!ec) {
            {
                std::lock_guard lock(pending_mutex_);
                pending_requests_.erase(rid);
            }
            conn->close("AKE handshake timed out");
            notify_waiters(false);
        }
    });

    conn->send(req_frame);
}

void Node::build_tunnel(const NodeID& destination,
                        std::size_t hop_count,
                        tunnel::TunnelBuildCallback callback,
                        const std::vector<NodeID>& extra_excluded)
{
    // Gather candidates from routing table + registered profiler relays
    auto candidates = routing_table_->find_closest(destination, 30);

    // Select hops using RelayProfiler (enforcing subnet diversity and excluding self + destination + excluded relays)
    std::vector<NodeID> excluded = {node_id(), destination};
    excluded.insert(excluded.end(), extra_excluded.begin(), extra_excluded.end());

    auto selected_hops = tunnel_manager_->profiler()->select_hops(candidates, hop_count, excluded);

    if (selected_hops.size() < hop_count) {
        spdlog::warn("Insufficient diverse hops available (found {}, needed {}) for tunnel to {}",
                     selected_hops.size(), hop_count, destination.to_short_hex());
        if (callback) callback(false, nullptr);
        return;
    }

    auto first_hop_id = selected_hops[0].node_id;
    tunnel_manager_->async_build_tunnel(
        selected_hops,
        destination,
        [this, first_hop_id, hop_count](const PeerAddress& target, const tunnel::TunnelBuildMsg& msg) {
            auto cid = msg.circuit_id;
            int build_timeout = std::max(4000, config_.transport.connect_timeout_ms + config_.transport.io_timeout_ms);
            auto btimer = std::make_shared<asio::steady_timer>(io_, std::chrono::milliseconds(build_timeout));
            {
                std::lock_guard lock(build_timers_mutex_);
                build_timers_[cid] = btimer;
            }
            btimer->async_wait([this, cid](const std::error_code& ec) {
                if (!ec) {
                    {
                        std::lock_guard lock(build_timers_mutex_);
                        build_timers_.erase(cid);
                    }
                    tunnel_manager_->fail_pending_build(cid, "Multi-hop TUNNEL_BUILD timed out");
                }
            });

            ensure_secure_connection(first_hop_id, target,
                [this, cid, first_hop_id, msg](transport::TcpConnection::Ptr conn) {
                    if (!conn || !conn->is_open()) {
                        spdlog::warn("TUNNEL_BUILD failed: cannot establish secure connection to entry hop {}",
                                     first_hop_id.to_short_hex());
                        tunnel_manager_->profiler()->record_result(first_hop_id, false);
                        {
                            std::lock_guard lock(build_timers_mutex_);
                            auto it = build_timers_.find(cid);
                            if (it != build_timers_.end()) {
                                it->second->cancel();
                                build_timers_.erase(it);
                            }
                        }
                        tunnel_manager_->fail_pending_build(cid, "Entry relay unreachable");
                        return;
                    }
                    auto frame = make_frame(transport::MessageType::TUNNEL_BUILD, RequestID::generate());
                    frame.payload = tunnel::serialize_tunnel_build(msg);
                    conn->send(frame);
                });
        },
        std::move(callback));
}

bool Node::send_tunnel_data(const tunnel::CircuitID& circuit_id, ByteSpan payload) {
    auto t = tunnel_manager_->pool()->get_tunnel(circuit_id);
    if (!t || t->state() != tunnel::TunnelState::ACTIVE) {
        return false;
    }

    // Use a single atomic sequence number for both Onion AEAD nonce derivation and wire header
    auto [seq, onion] = t->wrap_payload_with_seq(payload);
    tunnel::TunnelDataMsg data_msg;
    data_msg.circuit_id = circuit_id;
    data_msg.sequence_number = seq;
    data_msg.onion_payload = std::move(onion);

    auto entry_hop = t->entry_hop();
    auto conn = get_connection_to(entry_hop.node_id);
    if (conn && conn->is_open() && conn->secure_session() && conn->secure_session()->is_active()) {
        auto frame = make_frame(transport::MessageType::TUNNEL_DATA, RequestID::generate());
        frame.payload = tunnel::serialize_tunnel_data(data_msg);
        return conn->send(frame);
    }

    spdlog::warn("Cannot send TUNNEL_DATA: no active AKE connection to entry hop {}",
                 entry_hop.node_id.to_short_hex());
    return false;
}

// ─── Application Layer Methods (Stage 6) ────────────────────────────────────

void Node::send_e2e_app_message_over_tunnel(const std::shared_ptr<tunnel::Tunnel>& tunnel,
                                            const app::AppMessage& msg,
                                            const std::optional<PeerAddress>& dst_hint,
                                            std::vector<NodeID> excluded_relays,
                                            int retries_left) {
    if (!tunnel || tunnel->state() != tunnel::TunnelState::ACTIVE) {
        handle_tunnel_delivery_failure(tunnel ? tunnel->circuit_id() : tunnel::CircuitID{}, 0,
                                       NodeID{}, "No active tunnel");
        return;
    }

    nlohmann::json env = nlohmann::json::object();
    env["type"] = static_cast<uint8_t>(transport::MessageType::APP_MESSAGE);
    env["rid"] = nlohmann::json::binary_t({msg.msg_id.data.begin(), msg.msg_id.data.end()});
    auto serialized_app = app::serialize_app_message(msg);
    env["payload"] = nlohmann::json::binary_t(serialized_app);
    if (dst_hint && !dst_hint->host.empty() && dst_hint->port > 0) {
        env["dst_h"] = dst_hint->host;
        env["dst_p"] = dst_hint->port;
    }
    Bytes env_bytes = nlohmann::json::to_cbor(env);

    auto cid = tunnel->circuit_id();
    auto entry_hop = tunnel->entry_hop();
    auto conn = get_connection_to(entry_hop.node_id);
    if (!conn || !conn->is_open() || !conn->secure_session() || !conn->secure_session()->is_active()) {
        spdlog::warn("Entry relay {} connection unavailable on tunnel {}, triggering failover",
                     entry_hop.node_id.to_short_hex(), cid.to_short_hex());
        tunnel->increment_failures();
        tunnel->set_state(tunnel::TunnelState::FAILED);
        tunnel_manager_->pool()->remove_tunnel(cid);
        tunnel_manager_->profiler()->record_result(entry_hop.node_id, false);
        if (retries_left > 0) {
            if (std::find(excluded_relays.begin(), excluded_relays.end(), entry_hop.node_id) == excluded_relays.end()) {
                excluded_relays.push_back(entry_hop.node_id);
            }
            deliver_app_message(msg, tunnel->hop_count(), true, excluded_relays, retries_left - 1, dst_hint);
        } else {
            app::AppAck fail_ack;
            fail_ack.msg_id = msg.msg_id;
            fail_ack.sender_id = msg.recipient_id;
            fail_ack.ok = false;
            fail_ack.error_msg = "Tunnel entry relay failed and retries exhausted";
            message_service_->handle_app_ack(fail_ack);
        }
        return;
    }

    auto [seq, onion] = tunnel->wrap_payload_with_seq(env_bytes);
    tunnel::TunnelDataMsg data_msg;
    data_msg.circuit_id = cid;
    data_msg.sequence_number = seq;
    data_msg.onion_payload = std::move(onion);

    std::string del_key = cid.to_hex() + ":" + std::to_string(seq);
    int timeout_ms = std::max(3500, config_.transport.connect_timeout_ms + 2000);
    auto dtimer = std::make_shared<asio::steady_timer>(io_, std::chrono::milliseconds(timeout_ms));

    {
        PendingTunnelDelivery del;
        del.circuit_id = cid;
        del.sequence_number = seq;
        del.app_msg = msg;
        del.dst_hint = dst_hint;
        for (const auto& h : tunnel->hops()) {
            del.circuit_hops.push_back(h.node_id);
        }
        del.entry_hop_id = entry_hop.node_id;
        del.excluded_relays = excluded_relays;
        del.retries_left = retries_left;
        del.timer = dtimer;

        std::lock_guard lock(tunnel_deliveries_mutex_);
        pending_tunnel_deliveries_[del_key] = std::move(del);
    }

    dtimer->async_wait([this, cid, seq](const std::error_code& ec) {
        if (!ec) {
            handle_tunnel_delivery_failure(cid, seq, NodeID{}, "TUNNEL_ACK timeout (suspected relay failure)");
        }
    });

    auto frame = make_frame(transport::MessageType::TUNNEL_DATA, RequestID::generate());
    frame.payload = tunnel::serialize_tunnel_data(data_msg);
    if (!conn->send(frame)) {
        handle_tunnel_delivery_failure(cid, seq, entry_hop.node_id, "Failed to send TUNNEL_DATA to entry relay");
    } else {
        spdlog::info("Sent E2E APP_MESSAGE {} through {}-hop tunnel {} (entry={})",
                     msg.msg_id.to_hex().substr(0, 8), tunnel->hop_count(),
                     cid.to_short_hex(), entry_hop.node_id.to_short_hex());
    }
}

void Node::handle_tunnel_delivery_failure(const tunnel::CircuitID& cid,
                                          uint64_t seq,
                                          const NodeID& suspected_failed_hop,
                                          const std::string& reason) {
    PendingTunnelDelivery del;
    std::string del_key = cid.to_hex() + ":" + std::to_string(seq);
    {
        std::lock_guard lock(tunnel_deliveries_mutex_);
        auto it = pending_tunnel_deliveries_.find(del_key);
        if (it == pending_tunnel_deliveries_.end()) {
            return;
        }
        del = std::move(it->second);
        pending_tunnel_deliveries_.erase(it);
    }

    if (del.timer) {
        del.timer->cancel();
    }

    spdlog::warn("Tunnel delivery failure on circuit {} (seq={}): {} — failing over (retries_left={})",
                 cid.to_short_hex(), seq, reason, del.retries_left);

    if (auto t = tunnel_manager_->pool()->get_tunnel(cid)) {
        t->increment_failures();
        t->set_state(tunnel::TunnelState::FAILED);
    }
    tunnel_manager_->pool()->remove_tunnel(cid);

    if (!suspected_failed_hop.is_zero() && suspected_failed_hop != del.app_msg.recipient_id) {
        tunnel_manager_->profiler()->record_result(suspected_failed_hop, false);
        if (std::find(del.excluded_relays.begin(), del.excluded_relays.end(), suspected_failed_hop) == del.excluded_relays.end()) {
            del.excluded_relays.push_back(suspected_failed_hop);
        }
    } else {
        // Specific failing intermediate relay unknown (timeout): exclude all relays in broken circuit
        for (const auto& hid : del.circuit_hops) {
            tunnel_manager_->profiler()->record_result(hid, false);
            if (std::find(del.excluded_relays.begin(), del.excluded_relays.end(), hid) == del.excluded_relays.end()) {
                del.excluded_relays.push_back(hid);
            }
        }
    }

    if (del.retries_left > 0) {
        std::size_t hops = del.circuit_hops.size() >= 3 ? del.circuit_hops.size() : 3;
        deliver_app_message(del.app_msg, hops, true, del.excluded_relays, del.retries_left - 1, del.dst_hint);
    } else {
        app::AppAck fail_ack;
        fail_ack.msg_id = del.app_msg.msg_id;
        fail_ack.sender_id = del.app_msg.recipient_id;
        fail_ack.ok = false;
        fail_ack.error_msg = reason;
        message_service_->handle_app_ack(fail_ack);
    }
}

void Node::deliver_app_message(const app::AppMessage& msg,
                               std::size_t hop_count,
                               bool force_tunnel,
                               const std::vector<NodeID>& excluded_relays,
                               int retries_left,
                               std::optional<PeerAddress> dst_hint) {
    // Fill dst_hint if known locally
    if (!dst_hint) {
        if (auto c = get_connection_to(msg.recipient_id)) {
            dst_hint = PeerAddress{c->remote_ip(), c->remote_port()};
        } else if (auto rt = routing_table_->find(msg.recipient_id)) {
            dst_hint = rt->address;
        }
    }

    // Try picking an active tunnel whose hops do not intersect excluded_relays
    auto active_tunnels = tunnel_manager_->pool()->all_tunnels();
    std::shared_ptr<tunnel::Tunnel> usable_tunnel;
    for (const auto& t : active_tunnels) {
        if (t->destination_id() != msg.recipient_id || t->state() != tunnel::TunnelState::ACTIVE || t->is_expired()) {
            continue;
        }
        bool has_excluded = false;
        for (const auto& h : t->hops()) {
            if (std::find(excluded_relays.begin(), excluded_relays.end(), h.node_id) != excluded_relays.end()) {
                has_excluded = true;
                break;
            }
        }
        if (!has_excluded) {
            usable_tunnel = t;
            break;
        }
    }

    if (usable_tunnel) {
        send_e2e_app_message_over_tunnel(usable_tunnel, msg, dst_hint, excluded_relays, retries_left);
        return;
    }

    // Check if >= hop_count diverse relays are available to build a multi-hop tunnel
    auto candidates = routing_table_->find_closest(msg.recipient_id, 30);
    std::vector<NodeID> build_excl = {node_id(), msg.recipient_id};
    build_excl.insert(build_excl.end(), excluded_relays.begin(), excluded_relays.end());
    auto test_hops = tunnel_manager_->profiler()->select_hops(candidates, hop_count, build_excl);

    if (force_tunnel || test_hops.size() >= hop_count) {
        if (test_hops.size() < hop_count) {
            spdlog::warn("Cannot build {}-hop tunnel to {}: insufficient diverse relays (found {})",
                         hop_count, msg.recipient_id.to_short_hex(), test_hops.size());
            app::AppAck fail_ack;
            fail_ack.msg_id = msg.msg_id;
            fail_ack.sender_id = msg.recipient_id;
            fail_ack.ok = false;
            fail_ack.error_msg = "Insufficient diverse relays for tunnel";
            message_service_->handle_app_ack(fail_ack);
            return;
        }

        build_tunnel(msg.recipient_id, hop_count,
            [this, msg, hop_count, force_tunnel, excluded_relays, retries_left, dst_hint, test_hops]
            (bool build_ok, std::shared_ptr<tunnel::Tunnel> new_tunnel) mutable {
                if (build_ok && new_tunnel) {
                    send_e2e_app_message_over_tunnel(new_tunnel, msg, dst_hint, excluded_relays, retries_left);
                } else if (retries_left > 0) {
                    // Exclude entry/first hop from previous build attempt if it failed and retry
                    auto next_excluded = excluded_relays;
                    if (!test_hops.empty()) {
                        next_excluded.push_back(test_hops.front().node_id);
                    }
                    deliver_app_message(msg, hop_count, force_tunnel, next_excluded, retries_left - 1, dst_hint);
                } else {
                    app::AppAck fail_ack;
                    fail_ack.msg_id = msg.msg_id;
                    fail_ack.sender_id = msg.recipient_id;
                    fail_ack.ok = false;
                    fail_ack.error_msg = "Tunnel build failed";
                    message_service_->handle_app_ack(fail_ack);
                }
            },
            excluded_relays);
        return;
    }

    // Fallback when network has < 3 total relays (e.g., 2-node direct test): AKE-encrypted direct link
    PeerAddress addr = dst_hint.value_or(PeerAddress{});
    ensure_secure_connection(msg.recipient_id, addr, [this, msg](transport::TcpConnection::Ptr conn) {
        if (!conn || !conn->is_open()) {
            app::AppAck fail_ack;
            fail_ack.msg_id = msg.msg_id;
            fail_ack.sender_id = msg.recipient_id;
            fail_ack.ok = false;
            fail_ack.error_msg = "No secure connection to recipient";
            message_service_->handle_app_ack(fail_ack);
            return;
        }
        auto frame = make_frame(transport::MessageType::APP_MESSAGE, msg.msg_id);
        frame.payload = app::serialize_app_message(msg);
        conn->send(frame);
    });
}

RequestID Node::send_message(const NodeID& recipient,
                             const std::string& text,
                             app::DeliveryCallback cb) {
    const std::size_t default_hops = static_cast<std::size_t>(std::max(1, config_.tunnel.min_relay_hops));
    auto pk_opt = get_peer_pubkey(recipient);
    if (pk_opt) {
        std::optional<app::AppMessage> created_msg;
        auto rid = message_service_->send_message(
            recipient, text,
            [&created_msg](const NodeID&, const app::AppMessage& msg) {
                created_msg = msg;
            },
            std::move(cb), std::nullopt, pk_opt);
        if (created_msg) {
            deliver_app_message(*created_msg, default_hops, false, {}, 2);
        }
        return rid;
    }

    // Recipient pubkey not yet cached: look up NodeRecord in DHT for E2E encryption before sending
    app::AppMessage placeholder;
    auto rid = message_service_->send_message(
        recipient, text,
        [&placeholder](const NodeID&, const app::AppMessage& m) {
            placeholder = m;
        },
        std::move(cb));

    async_find_value(dht::node_record_key(recipient),
        [this, recipient, text, placeholder, default_hops](std::optional<dht::NodeRecord> rec, const dht::LookupMetrics&) mutable {
            std::optional<PeerAddress> dst_hint;
            std::optional<std::array<uint8_t, identity::ED25519_PK_SIZE>> pk_found;
            if (rec) {
                pk_found = rec->identity_public_key;
                if (!rec->addresses.empty()) {
                    dst_hint = rec->addresses.front();
                }
            } else {
                pk_found = get_peer_pubkey(recipient);
            }

            if (pk_found) {
                auto packed = app::MessageService::encrypt_e2e_for_recipient(
                    text, node_id(), recipient, placeholder.msg_id, *pk_found);
                if (packed) {
                    placeholder.text = std::move(*packed);
                    placeholder.is_e2e_encrypted = true;
                }
                deliver_app_message(placeholder, default_hops, false, {}, 2, dst_hint);
                return;
            }

            // Still no pubkey: if recipient is reachable directly, AKE will verify & cache pubkey first
            PeerAddress addr{};
            if (auto c = get_connection_to(recipient)) {
                addr = PeerAddress{c->remote_ip(), c->remote_port()};
            } else if (auto rt = routing_table_->find(recipient)) {
                addr = rt->address;
            }
            ensure_secure_connection(recipient, addr, [this, recipient, text, placeholder, default_hops](transport::TcpConnection::Ptr conn) mutable {
                if (!conn) {
                    app::AppAck fail_ack;
                    fail_ack.msg_id = placeholder.msg_id;
                    fail_ack.sender_id = recipient;
                    fail_ack.ok = false;
                    fail_ack.error_msg = "Recipient unreachable for key lookup and E2E setup";
                    message_service_->handle_app_ack(fail_ack);
                    return;
                }
                if (auto pk = get_peer_pubkey(recipient)) {
                    auto packed = app::MessageService::encrypt_e2e_for_recipient(
                        text, node_id(), recipient, placeholder.msg_id, *pk);
                    if (packed) {
                        placeholder.text = std::move(*packed);
                        placeholder.is_e2e_encrypted = true;
                    }
                }
                deliver_app_message(placeholder, default_hops, false, {}, 2,
                                    PeerAddress{conn->remote_ip(), conn->remote_port()});
            });
        });

    return rid;
}

RequestID Node::send_message_via_tunnel(const NodeID& recipient,
                                        const std::string& text,
                                        app::DeliveryCallback cb,
                                        std::size_t hop_count) {
    if (hop_count == 0) {
        hop_count = static_cast<std::size_t>(std::max(1, config_.tunnel.min_relay_hops));
    }
    auto pk_opt = get_peer_pubkey(recipient);
    if (pk_opt) {
        std::optional<app::AppMessage> created_msg;
        auto rid = message_service_->send_message(
            recipient, text,
            [&created_msg](const NodeID&, const app::AppMessage& msg) {
                created_msg = msg;
            },
            std::move(cb), std::nullopt, pk_opt);
        if (created_msg) {
            deliver_app_message(*created_msg, hop_count, true, {}, 2);
        }
        return rid;
    }

    app::AppMessage placeholder;
    auto rid = message_service_->send_message(
        recipient, text,
        [&placeholder](const NodeID&, const app::AppMessage& m) {
            placeholder = m;
        },
        std::move(cb));

    async_find_value(dht::node_record_key(recipient),
        [this, recipient, text, placeholder, hop_count](std::optional<dht::NodeRecord> rec, const dht::LookupMetrics&) mutable {
            if (!rec) {
                app::AppAck fail_ack;
                fail_ack.msg_id = placeholder.msg_id;
                fail_ack.sender_id = recipient;
                fail_ack.ok = false;
                fail_ack.error_msg = "Recipient NodeRecord not found in DHT for tunnel E2E delivery";
                message_service_->handle_app_ack(fail_ack);
                return;
            }
            std::optional<PeerAddress> dst_hint;
            if (!rec->addresses.empty()) {
                dst_hint = rec->addresses.front();
            }
            auto packed = app::MessageService::encrypt_e2e_for_recipient(
                text, node_id(), recipient, placeholder.msg_id, rec->identity_public_key);
            if (!packed) {
                app::AppAck fail_ack;
                fail_ack.msg_id = placeholder.msg_id;
                fail_ack.sender_id = recipient;
                fail_ack.ok = false;
                fail_ack.error_msg = "E2E encryption failed";
                message_service_->handle_app_ack(fail_ack);
                return;
            }
            placeholder.text = std::move(*packed);
            placeholder.is_e2e_encrypted = true;
            deliver_app_message(placeholder, hop_count, true, {}, 2, dst_hint);
        });

    return rid;
}

bool Node::send_file(const NodeID& recipient,
                     const std::filesystem::path& filepath,
                     app::FileSenderSession::ProgressFunc progress_cb,
                     app::FileSenderSession::CompletionFunc completion_cb) {
    if (!std::filesystem::exists(filepath)) {
        spdlog::warn("Cannot send file: '{}' does not exist", filepath.string());
        return false;
    }

    auto start_on_conn = [this, recipient, filepath, progress_cb, completion_cb]
        (transport::TcpConnection::Ptr conn) mutable {
        if (!conn || !conn->is_open()) {
            spdlog::warn("Cannot send file: no active AKE connection to {}", recipient.to_short_hex());
            if (completion_cb) completion_cb(false, "No active AKE connection to recipient");
            return;
        }
        auto send_meta = [this, conn](const NodeID&, const app::FileMeta& meta) {
            auto frame = make_frame(transport::MessageType::APP_FILE_META, meta.file_id);
            frame.payload = app::serialize_file_meta(meta);
            conn->send(frame);
        };
        auto send_block = [this, conn](const NodeID&, const app::FileBlock& block) {
            auto frame = make_frame(transport::MessageType::APP_FILE_BLOCK, RequestID::generate());
            frame.payload = app::serialize_file_block(block);
            conn->send(frame);
        };
        if (!file_transfer_manager_->start_send_file(
                filepath, node_id(), recipient, send_meta, send_block,
                std::move(progress_cb), std::move(completion_cb))) {
            spdlog::warn("start_send_file failed for {}", filepath.string());
        }
    };

    auto conn = get_connection_to(recipient);
    if (conn && conn->is_open() && conn->secure_session() && conn->secure_session()->is_active()) {
        return file_transfer_manager_->start_send_file(
            filepath, node_id(), recipient,
            [this, conn](const NodeID&, const app::FileMeta& meta) {
                auto frame = make_frame(transport::MessageType::APP_FILE_META, meta.file_id);
                frame.payload = app::serialize_file_meta(meta);
                conn->send(frame);
            },
            [this, conn](const NodeID&, const app::FileBlock& block) {
                auto frame = make_frame(transport::MessageType::APP_FILE_BLOCK, RequestID::generate());
                frame.payload = app::serialize_file_block(block);
                conn->send(frame);
            },
            std::move(progress_cb), std::move(completion_cb));
    }

    PeerAddress addr{};
    if (conn) {
        addr = PeerAddress{conn->remote_ip(), conn->remote_port()};
    } else if (auto rt = routing_table_->find(recipient)) {
        addr = rt->address;
    }

    if (!addr.host.empty() && addr.port > 0) {
        ensure_secure_connection(recipient, addr, std::move(start_on_conn));
        return true;
    }

    async_find_value(dht::node_record_key(recipient),
        [this, recipient, start_on_conn](std::optional<dht::NodeRecord> rec, const dht::LookupMetrics&) mutable {
            if (!rec || rec->addresses.empty()) {
                start_on_conn(nullptr);
                return;
            }
            ensure_secure_connection(recipient, rec->addresses.front(), std::move(start_on_conn));
        });
    return true;
}

} // namespace p2p
