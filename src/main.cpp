/// @file main.cpp
/// @brief P2P overlay node entry point.
///
/// Usage:
///   p2p_node [options]
///
/// Options:
///   --config <path>      Path to TOML config (default: config/default.toml)
///   --port <port>        Listen port override
///   --data-dir <dir>     Data directory override
///   --bootstrap <peers>  Comma-separated bootstrap peers (host:port,...)
///   --log-level <level>  Log level: trace,debug,info,warn,error
///
/// Examples:
///   p2p_node --port 9001 --bootstrap "127.0.0.1:9000"
///   p2p_node --config my_config.toml --log-level debug

#include "node.hpp"
#include "config/config.hpp"

#include <nlohmann/json.hpp>
#include <spdlog/spdlog.h>
#include <spdlog/sinks/stdout_color_sinks.h>
#include <sodium.h>

#include <csignal>
#include <iostream>
#include <fstream>
#include <filesystem>
#include <mutex>
#include <thread>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace {

// Global node pointer for signal handling
p2p::Node* g_node = nullptr;

void signal_handler(int sig) {
    spdlog::info("Received signal {}, shutting down...", sig);
    if (g_node) {
        g_node->stop();
    }
}

/// Parse comma-separated peer list.
std::vector<std::string> parse_peers(const std::string& peers_str) {
    std::vector<std::string> peers;
    std::string current;
    for (char c : peers_str) {
        if (c == ',') {
            if (!current.empty()) {
                peers.push_back(current);
                current.clear();
            }
        } else if (c != ' ') {
            current += c;
        }
    }
    if (!current.empty()) {
        peers.push_back(current);
    }
    return peers;
}

void setup_logging(const std::string& level) {
    auto console = spdlog::get("console");
    if (!console) {
        console = spdlog::stdout_color_mt("console");
        spdlog::set_default_logger(console);
    }

    if      (level == "trace")    spdlog::set_level(spdlog::level::trace);
    else if (level == "debug")    spdlog::set_level(spdlog::level::debug);
    else if (level == "info")     spdlog::set_level(spdlog::level::info);
    else if (level == "warn")     spdlog::set_level(spdlog::level::warn);
    else if (level == "error")    spdlog::set_level(spdlog::level::err);
    else if (level == "critical") spdlog::set_level(spdlog::level::critical);
    else                          spdlog::set_level(spdlog::level::info);

    spdlog::set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] [%t] %v");
}

std::mutex g_recv_msgs_mutex;
std::vector<nlohmann::json> g_recv_msgs;

void start_control_server(p2p::Node& node,
                          std::shared_ptr<asio::ip::tcp::acceptor> acceptor) {
    acceptor->async_accept([&node, acceptor](std::error_code ec, asio::ip::tcp::socket sock) {
        if (ec) {
            if (ec != asio::error::operation_aborted) {
                spdlog::warn("Control accept error: {}", ec.message());
            }
            return;
        }

        auto s = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        auto buf = std::make_shared<asio::streambuf>();
        asio::async_read_until(*s, *buf, '\n', [&node, s, buf](std::error_code rec_ec, std::size_t) {
            if (rec_ec) return;

            std::istream is(buf.get());
            std::string line;
            std::getline(is, line);

            auto reply = [s](const std::string& json_str) {
                auto out = std::make_shared<std::string>(json_str + "\n");
                asio::async_write(*s, asio::buffer(*out), [s, out](std::error_code, std::size_t) {});
            };

            try {
                auto req = nlohmann::json::parse(line);
                std::string cmd = req.value("cmd", "");

                if (cmd == "info") {
                    nlohmann::json resp;
                    resp["node_id"] = node.node_id().to_hex();
                    resp["short_id"] = node.node_id().to_short_hex();
                    resp["total_contacts"] = node.routing_table().total_contacts();
                    resp["connections"] = node.connection_count();
                    resp["records"] = node.record_store().size();
                    resp["listen_port"] = node.listen_port();
                    reply(resp.dump());
                } else if (cmd == "routing_table") {
                    reply(node.export_routing_table_json());
                } else if (cmd == "connect") {
                    std::string host = req.value("host", "127.0.0.1");
                    uint16_t port = req.value("port", static_cast<uint16_t>(9000));
                    node.connect_to_peer(host, port);
                    reply(nlohmann::json({{"ok", true}}).dump());
                } else if (cmd == "lookup") {
                    p2p::NodeID target;
                    if (!p2p::NodeID::from_hex(req.value("target", ""), target)) {
                        reply(nlohmann::json({{"error", "invalid target hex"}}).dump());
                    } else {
                        bool known_before = node.routing_table().find(target).has_value();
                        node.async_lookup(target, [reply, target, known_before](
                            const std::vector<p2p::PeerInfo>& closest,
                            const p2p::dht::LookupMetrics& metrics) {
                            nlohmann::json resp;
                            resp["target"] = target.to_hex();
                            resp["in_routing_table_before"] = known_before;
                            resp["iterations"] = metrics.iterations;
                            resp["total_rpcs"] = metrics.total_rpcs;
                            resp["duration_ms"] = metrics.duration.count();
                            resp["success"] = metrics.success;

                            nlohmann::json q_arr = nlohmann::json::array();
                            for (const auto& q : metrics.queried_nodes) {
                                q_arr.push_back(q.to_hex());
                            }
                            resp["queried_nodes"] = q_arr;

                            nlohmann::json c_arr = nlohmann::json::array();
                            bool found_exact = false;
                            for (const auto& p : closest) {
                                if (p.node_id == target) found_exact = true;
                                c_arr.push_back({
                                    {"node_id", p.node_id.to_hex()},
                                    {"host", p.address.host},
                                    {"port", p.address.port}
                                });
                            }
                            resp["closest"] = c_arr;
                            resp["found_exact"] = found_exact;
                            reply(resp.dump());
                        });
                    }
                } else if (cmd == "publish") {
                    std::string alias = req.value("alias", "");
                    auto rec = node.create_self_record(alias);
                    auto nkey = p2p::dht::node_record_key(rec.node_id);
                    auto akey = alias.empty() ? p2p::NodeID{} : p2p::dht::alias_record_key(alias);
                    node.publish_self_record(alias, [reply, nkey, akey, alias](bool ok, std::size_t acks) {
                        nlohmann::json resp;
                        resp["success"] = ok;
                        resp["acks"] = acks;
                        resp["node_key"] = nkey.to_hex();
                        resp["alias_key"] = alias.empty() ? "" : akey.to_hex();
                        reply(resp.dump());
                    });
                } else if (cmd == "resolve_alias") {
                    std::string alias = req.value("alias", "");
                    node.async_resolve_alias(alias, [reply](
                        std::optional<p2p::dht::NodeRecord> rec,
                        const p2p::dht::LookupMetrics& metrics) {
                        nlohmann::json resp;
                        resp["found"] = rec.has_value();
                        resp["iterations"] = metrics.iterations;
                        resp["total_rpcs"] = metrics.total_rpcs;
                        resp["duration_ms"] = metrics.duration.count();
                        if (rec) {
                            resp["node_id"] = rec->node_id.to_hex();
                            resp["alias"] = rec->alias;
                            resp["sequence_number"] = rec->sequence_number;
                        }
                        reply(resp.dump());
                    });
                } else if (cmd == "find_value") {
                    p2p::NodeID key;
                    if (!p2p::NodeID::from_hex(req.value("key", ""), key)) {
                        reply(nlohmann::json({{"error", "invalid key hex"}}).dump());
                    } else {
                        node.async_find_value(key, [reply](
                            std::optional<p2p::dht::NodeRecord> rec,
                            const p2p::dht::LookupMetrics& metrics) {
                            nlohmann::json resp;
                            resp["found"] = rec.has_value();
                            resp["iterations"] = metrics.iterations;
                            resp["total_rpcs"] = metrics.total_rpcs;
                            resp["duration_ms"] = metrics.duration.count();
                            if (rec) {
                                resp["node_id"] = rec->node_id.to_hex();
                                resp["alias"] = rec->alias;
                                resp["sequence_number"] = rec->sequence_number;
                            }
                            reply(resp.dump());
                        });
                    }
                } else if (cmd == "send_message") {
                    p2p::NodeID dst;
                    std::string to_hex = req.value("to", "");
                    std::string text = req.value("text", "");
                    bool via_tunnel = req.value("via_tunnel", true);
                    std::size_t hops = req.value("hops", static_cast<std::size_t>(0));
                    if (!p2p::NodeID::from_hex(to_hex, dst)) {
                        reply(nlohmann::json({{"ok", false}, {"error", "invalid destination hex"}}).dump());
                    } else {
                        auto cb = [reply](bool ok, const std::string& err) {
                            reply(nlohmann::json({{"ok", ok}, {"error", err}}).dump());
                        };
                        if (via_tunnel) {
                            node.send_message_via_tunnel(dst, text, cb, hops);
                        } else {
                            node.send_message(dst, text, cb);
                        }
                    }
                } else if (cmd == "messages") {
                    std::lock_guard<std::mutex> lock(g_recv_msgs_mutex);
                    nlohmann::json resp;
                    resp["count"] = g_recv_msgs.size();
                    resp["messages"] = g_recv_msgs;
                    reply(resp.dump());
                } else if (cmd == "tunnels") {
                    auto ts = node.tunnel_manager().pool()->all_tunnels();
                    nlohmann::json arr = nlohmann::json::array();
                    for (const auto& t : ts) {
                        nlohmann::json hops = nlohmann::json::array();
                        for (const auto& h : t->hops()) {
                            hops.push_back({
                                {"node_id", h.node_id.to_hex()},
                                {"host", h.address.host},
                                {"port", h.address.port}
                            });
                        }
                        arr.push_back({
                            {"circuit_id", t->circuit_id().to_hex()},
                            {"destination", t->destination_id().to_hex()},
                            {"hops", hops},
                            {"active", t->state() == p2p::tunnel::TunnelState::ACTIVE}
                        });
                    }
                    reply(nlohmann::json({{"tunnels", arr}}).dump());
                } else {
                    reply(nlohmann::json({{"error", "unknown cmd"}}).dump());
                }
            } catch (const std::exception& e) {
                reply(nlohmann::json({{"error", e.what()}}).dump());
            }
        });

        start_control_server(node, acceptor);
    });
}

} // anonymous namespace

int main(int argc, char* argv[]) {
    // ─── Parse command-line arguments ────────────────────────────
    std::string config_path    = "config/default.toml";
    std::string listen_address;
    std::string advertise_address;
    uint16_t    listen_port    = 0;
    uint16_t    control_port   = 0;
    std::string data_dir;
    std::string bootstrap_str;
    std::string log_level      = "info";
    std::string dump_routing_path;
    int duration_sec           = 0;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if ((arg == "--config" || arg == "-c") && i + 1 < argc) {
            config_path = argv[++i];
        } else if ((arg == "--port" || arg == "-p") && i + 1 < argc) {
            listen_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if ((arg == "--address" || arg == "-a") && i + 1 < argc) {
            listen_address = argv[++i];
        } else if (arg == "--advertise" && i + 1 < argc) {
            advertise_address = argv[++i];
        } else if ((arg == "--data-dir" || arg == "-d") && i + 1 < argc) {
            data_dir = argv[++i];
        } else if ((arg == "--bootstrap" || arg == "-b") && i + 1 < argc) {
            bootstrap_str = argv[++i];
        } else if ((arg == "--log-level" || arg == "-l") && i + 1 < argc) {
            log_level = argv[++i];
        } else if (arg == "--dump-routing" && i + 1 < argc) {
            dump_routing_path = argv[++i];
        } else if (arg == "--control-port" && i + 1 < argc) {
            control_port = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--duration" && i + 1 < argc) {
            duration_sec = std::stoi(argv[++i]);
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "P2P Overlay Node v0.1.0\n"
                      << "Usage: p2p_node [options]\n"
                      << "  --config, -c <path>      Config file (default: config/default.toml)\n"
                      << "  --port, -p <port>        Listen port\n"
                      << "  --address, -a <addr>     Listen address\n"
                      << "  --data-dir, -d <dir>     Data directory\n"
                      << "  --bootstrap, -b <peers>  Bootstrap peers (host:port,...)\n"
                      << "  --log-level, -l <level>  Log level (trace/debug/info/warn/error)\n"
                      << "  --dump-routing <path>    Dump routing table JSON to path on exit\n"
                      << "  --duration <seconds>     Auto-terminate after duration\n"
                      << "  --help, -h               Show this help\n";
            return 0;
        }
    }

    // ─── Setup ───────────────────────────────────────────────────
    setup_logging(log_level);

    if (sodium_init() < 0) {
        spdlog::critical("Failed to initialize libsodium");
        return 1;
    }

    // ─── Load config ─────────────────────────────────────────────
    auto bootstrap_peers = bootstrap_str.empty()
        ? std::vector<std::string>{}
        : parse_peers(bootstrap_str);

    auto config = p2p::config::load_config(
        config_path, listen_address, listen_port, data_dir, bootstrap_peers);

    if (!advertise_address.empty()) {
        config.node.advertise_address = advertise_address;
    }

    // Apply log level from config if not overridden
    if (log_level == "info" && !config.logging.level.empty()) {
        setup_logging(config.logging.level);
    }

    // ─── Create and run node ─────────────────────────────────────
    try {
        p2p::Node node(std::move(config));
        g_node = &node;

        // Install signal handlers for graceful shutdown
        std::signal(SIGINT, signal_handler);
        std::signal(SIGTERM, signal_handler);

        node.start();

        node.message_service().set_on_message([](const p2p::app::AppMessage& msg) {
            std::lock_guard<std::mutex> lock(g_recv_msgs_mutex);
            g_recv_msgs.push_back({
                {"msg_id", msg.msg_id.to_hex()},
                {"sender_id", msg.sender_id.to_hex()},
                {"text", msg.text},
                {"timestamp", msg.timestamp}
            });
            spdlog::info("Control log: delivered APP_MESSAGE from {} ({} bytes)",
                         msg.sender_id.to_short_hex(), msg.text.size());
        });

        std::shared_ptr<asio::ip::tcp::acceptor> ctrl_acceptor;
        if (control_port > 0) {
            asio::ip::tcp::endpoint ep(asio::ip::tcp::v4(), control_port);
            ctrl_acceptor = std::make_shared<asio::ip::tcp::acceptor>(node.io_context(), ep);
            start_control_server(node, ctrl_acceptor);
            spdlog::info("Control JSON server listening on port {}", control_port);
        }

        std::thread killer;
        if (duration_sec > 0) {
            killer = std::thread([&node, duration_sec]() {
                std::this_thread::sleep_for(std::chrono::seconds(duration_sec));
                spdlog::info("Duration timer expired ({} s), stopping node...", duration_sec);
                node.stop();
            });
        }

        node.run();

        if (killer.joinable()) {
            killer.join();
        }

        if (!dump_routing_path.empty()) {
            if (dump_routing_path == "-") {
                std::cout << "\n--- ROUTING_TABLE_JSON_START ---\n"
                          << node.export_routing_table_json()
                          << "\n--- ROUTING_TABLE_JSON_END ---\n" << std::flush;
            } else {
                try {
                    auto p = std::filesystem::path(dump_routing_path);
                    if (p.has_parent_path()) {
                        std::filesystem::create_directories(p.parent_path());
                    }
                    std::ofstream f(dump_routing_path);
                    if (f.is_open()) {
                        f << node.export_routing_table_json();
                        spdlog::info("Exported routing table to {}", dump_routing_path);
                    }
                } catch (const std::exception& e) {
                    spdlog::error("Failed to dump routing table to {}: {}", dump_routing_path, e.what());
                }
            }
        }

        g_node = nullptr;
        spdlog::info("Node shut down cleanly");
        return 0;

    } catch (const std::exception& e) {
        spdlog::critical("Fatal error: {}", e.what());
        return 1;
    }
}
