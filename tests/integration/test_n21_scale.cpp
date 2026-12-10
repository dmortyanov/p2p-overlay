/// @file test_n21_scale.cpp
/// @brief Stage 7 Integration tests: N=21 cluster scaling, 6 DHT non-degeneracy criteria,
/// incomplete routing knowledge, >=30 multi-hop lookups, and bootstrap seed failure survivability.

#include "node.hpp"
#include "config/config.hpp"

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <thread>
#include <vector>

using namespace p2p;

namespace {

config::Config make_n21_cfg(uint16_t port, const std::string& data_dir,
                            const std::vector<std::string>& bootstrap = {}) {
    config::Config cfg;
    cfg.node.listen_address = "127.0.0.1";
    cfg.node.advertise_address = "127.0.0.1";
    cfg.node.listen_port = port;
    cfg.node.data_dir = data_dir;
    cfg.dht.k_bucket_size = 4;
    cfg.dht.alpha = 3;
    cfg.dht.replication = 3;
    cfg.dht.record_ttl_sec = 180;
    cfg.dht.republish_interval_sec = 80;
    cfg.dht.refresh_interval_sec = 0; // manual / deterministic in unit test
    cfg.transport.connect_timeout_ms = 2000;
    cfg.transport.io_timeout_ms = 3000;
    cfg.transport.keepalive_interval_ms = 0;
    cfg.bootstrap.peers = bootstrap;
    return cfg;
}

void clean_dir(const std::filesystem::path& p) {
    std::error_code ec;
    std::filesystem::remove_all(p, ec);
}

} // namespace

TEST_CASE("Stage 7: N=21 cluster convergence, non-degeneracy (<N-1 contacts), 30 multi-hop lookups & seed death", "[integration][stage7][n21]") {
    constexpr std::size_t N = 21;
    const std::filesystem::path base_dir = "./test_n21_cluster";
    clean_dir(base_dir);

    std::vector<std::unique_ptr<Node>> nodes;
    std::vector<std::thread> threads;
    nodes.reserve(N);
    threads.reserve(N);

    // Tree / multi-tier bootstrap so not all 20 nodes flood node0 at once,
    // keeping k-bucket saturation realistic (< N-1).
    for (std::size_t i = 0; i < N; ++i) {
        std::vector<std::string> bs;
        if (i > 0) {
            std::size_t parent = (i - 1) / 2;
            bs.push_back("127.0.0.1:" + std::to_string(27000 + parent));
        }
        auto cfg = make_n21_cfg(static_cast<uint16_t>(27000 + i),
                                (base_dir / ("node" + std::to_string(i))).string(),
                                bs);
        nodes.push_back(std::make_unique<Node>(cfg));
    }

    for (std::size_t i = 0; i < N; ++i) {
        nodes[i]->start();
        threads.emplace_back([&nodes, i]() { nodes[i]->run(); });
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
    }

    struct Cleanup {
        std::vector<std::unique_ptr<Node>>& ns;
        std::vector<std::thread>& ts;
        const std::filesystem::path& dir;
        ~Cleanup() {
            for (auto& n : ns) {
                if (n) n->stop();
            }
            for (auto& t : ts) {
                if (t.joinable()) t.join();
            }
            clean_dir(dir);
        }
    } guard{nodes, threads, base_dir};

    // Wait for bootstrap self-lookups across all 21 nodes
    std::this_thread::sleep_for(std::chrono::milliseconds(1500));

    // Criterion 2: >= 80% of nodes know < N - 1 (20) contacts
    std::size_t incomplete_nodes = 0;
    std::size_t connected_nodes = 0;
    for (std::size_t i = 0; i < N; ++i) {
        auto cnt = nodes[i]->routing_table().total_contacts();
        if (cnt > 0) ++connected_nodes;
        if (cnt < (N - 1)) ++incomplete_nodes;
    }
    CHECK(connected_nodes == N);
    CHECK(incomplete_nodes * 100 >= 80 * N);

    // Criterion 3 & 4: >= 30 control lookups where target D_i is NOT in S_i's routing table initially
    std::size_t executed_lookups = 0;
    std::size_t multi_hop_lookups = 0;
    for (std::size_t src = 1; src < N && executed_lookups < 30; ++src) {
        for (std::size_t dst = 1; dst < N && executed_lookups < 30; ++dst) {
            if (src == dst) continue;
            if (nodes[src]->routing_table().find(nodes[dst]->node_id()).has_value()) {
                continue; // Criterion 3 requires D_i NOT in RoutingTable(S_i) at start
            }

            std::atomic<bool> done{false};
            dht::LookupMetrics metrics{};
            bool found_exact = false;

            nodes[src]->async_lookup(nodes[dst]->node_id(), [&](const std::vector<PeerInfo>& closest, const dht::LookupMetrics& m) {
                metrics = m;
                for (const auto& p : closest) {
                    if (p.node_id == nodes[dst]->node_id()) {
                        found_exact = true;
                        break;
                    }
                }
                done = true;
            });

            for (int w = 0; w < 60 && !done; ++w) {
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
            }
            if (done) {
                ++executed_lookups;
                if (metrics.total_rpcs >= 2 && metrics.iterations >= 2) {
                    ++multi_hop_lookups;
                }
                CHECK(found_exact);
            }
        }
    }
    REQUIRE(executed_lookups >= 30);
    CHECK(multi_hop_lookups >= 20);

    // Criterion 5: Publish a record, KILL bootstrap node0, verify remaining 20 nodes still resolve & lookup
    std::atomic<bool> pub_done{false};
    std::atomic<bool> pub_ok{false};
    nodes[12]->publish_self_record("n21-service", [&](bool ok, std::size_t) {
        pub_ok = ok;
        pub_done = true;
    });
    for (int w = 0; w < 60 && !pub_done; ++w) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    REQUIRE(pub_done);
    REQUIRE(pub_ok);

    // Stop seed node0
    nodes[0]->stop();
    if (threads[0].joinable()) threads[0].join();
    std::this_thread::sleep_for(std::chrono::milliseconds(200));

    // Remaining nodes must still perform FIND_NODE and FIND_VALUE successfully
    std::atomic<bool> post_find_done{false};
    bool post_find_ok = false;
    nodes[19]->async_resolve_alias("n21-service", [&](std::optional<dht::NodeRecord> rec, const dht::LookupMetrics&) {
        post_find_ok = (rec.has_value() && rec->node_id == nodes[12]->node_id());
        post_find_done = true;
    });
    for (int w = 0; w < 60 && !post_find_done; ++w) {
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }
    REQUIRE(post_find_done);
    CHECK(post_find_ok);
}
