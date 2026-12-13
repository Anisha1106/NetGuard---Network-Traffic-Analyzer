#include "netguard/pipeline/processing_pipeline.hpp"
#include "netguard/parser/packet_parser.hpp"
#include "netguard/parser/headers.hpp"
#include "netguard/ids/port_scan_detector.hpp"
#include "netguard/ids/traffic_spike_detector.hpp"
#include "netguard/ids/anomaly_detector.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <vector>

using namespace netguard;

namespace {

RawPacket make_benchmark_tcp_packet(uint64_t packet_id, uint64_t timestamp_us, uint32_t src_ip_host,
                                    uint16_t src_port, uint32_t dst_ip_host, uint16_t dst_port) {
    RawPacket raw;
    raw.packet_id = packet_id;
    raw.timestamp_us = timestamp_us;
    raw.captured_len = 64;
    raw.original_len = 64;
    raw.payload.resize(64, 0);

    // Ethernet II + IPv4 (20 bytes) + TCP (20 bytes) + 10 bytes payload
    raw.payload[12] = 0x08;
    raw.payload[13] = 0x00;
    raw.payload[14] = 0x45;
    uint16_t ip_len = htons(50);
    std::memcpy(raw.payload.data() + 16, &ip_len, sizeof(ip_len));
    raw.payload[22] = 64;   // TTL
    raw.payload[23] = 0x06; // TCP

    uint32_t src_net = htonl(src_ip_host);
    uint32_t dst_net = htonl(dst_ip_host);
    std::memcpy(raw.payload.data() + 26, &src_net, sizeof(src_net));
    std::memcpy(raw.payload.data() + 30, &dst_net, sizeof(dst_net));

    uint16_t sp_net = htons(src_port);
    uint16_t dp_net = htons(dst_port);
    std::memcpy(raw.payload.data() + 34, &sp_net, sizeof(sp_net));
    std::memcpy(raw.payload.data() + 36, &dp_net, sizeof(dp_net));
    raw.payload[46] = 0x50; // Data offset = 5 (20 bytes)
    raw.payload[47] = 0x10; // ACK flag (normal valid traffic, avoids Null-scan flood)

    return raw;
}

} // namespace

int main() {
    std::cout << "=========================================================\n";
    std::cout << "         NETGUARD C++ PERFORMANCE BENCHMARKS             \n";
    std::cout << "=========================================================\n\n";

    // Benchmark 1: Packet Parser Throughput (Valid Ethernet + IPv4 + TCP)
    {
        const size_t PARSE_COUNT = 1000000;
        RawPacket raw = make_benchmark_tcp_packet(1, 1000000, 0xC0A8010A, 50000, 0x0A000001, 443);

        auto t1 = std::chrono::high_resolution_clock::now();
        size_t valid_cnt = 0;
        for (size_t i = 0; i < PARSE_COUNT; ++i) {
            auto pkt = PacketParser::parse(raw);
            if (pkt.is_valid) {
                ++valid_cnt;
            }
        }
        auto t2 = std::chrono::high_resolution_clock::now();
        std::chrono::duration<double> dur = t2 - t1;

        double pkts_per_sec = PARSE_COUNT / dur.count();
        double ns_per_pkt = (dur.count() * 1e9) / PARSE_COUNT;

        std::cout << " [1] Packet Parsing Benchmark:\n";
        std::cout << "     - Total Packets Parsed: " << PARSE_COUNT << " (valid: " << valid_cnt
                  << ")\n";
        std::cout << "     - Duration:             " << std::fixed << std::setprecision(4)
                  << dur.count() << " sec\n";
        std::cout << "     - Throughput:           " << std::setprecision(2) << (pkts_per_sec / 1e6)
                  << " Million Packets/sec\n";
        std::cout << "     - Latency per Packet:   " << std::setprecision(2) << ns_per_pkt
                  << " ns/packet\n\n";
    }

    // Benchmark 2: Multithreaded Pipeline Throughput (Valid Multi-Flow Traffic)
    // Pre-build a small ring of valid packets across 64 source IPs x 16 ports (1024 flows)
    // to avoid counting packet construction inside the hot benchmark loop.
    constexpr size_t TEMPLATE_COUNT = 1024;
    std::vector<RawPacket> templates;
    templates.reserve(TEMPLATE_COUNT);
    for (size_t i = 0; i < TEMPLATE_COUNT; ++i) {
        uint32_t src_ip = 0x0A000001u + static_cast<uint32_t>(i % 64);
        uint16_t src_port = static_cast<uint16_t>(30000 + (i % 16));
        uint16_t dst_port =
            static_cast<uint16_t>(8000 + ((i / 64) % 4)); // < port_scan_threshold_ports (10)
        templates.push_back(
            make_benchmark_tcp_packet(i, 1000000, src_ip, src_port, 0xC0A80101u, dst_port));
    }

    for (size_t num_threads : {1, 2, 4, 8}) {
        const size_t PKT_COUNT = 500000;
        RuleConfig cfg;
        ProcessingPipeline pipeline(10000, cfg);
        pipeline.add_detector(std::make_shared<PortScanDetector>(cfg));
        pipeline.add_detector(std::make_shared<TrafficSpikeDetector>(cfg));
        pipeline.add_detector(std::make_shared<AnomalyDetector>(cfg));

        pipeline.start_workers(num_threads);

        constexpr size_t BATCH_SIZE = 64;
        std::vector<RawPacket> batch;
        batch.reserve(BATCH_SIZE);

        auto t1 = std::chrono::high_resolution_clock::now();
        for (size_t i = 0; i < PKT_COUNT; ++i) {
            RawPacket raw = templates[i & (TEMPLATE_COUNT - 1)];
            raw.packet_id = i;
            raw.timestamp_us = 1000000 + i * 10;
            batch.push_back(std::move(raw));
            if (batch.size() >= BATCH_SIZE) {
                pipeline.push_packets(batch);
                batch.clear();
            }
        }
        if (!batch.empty()) {
            pipeline.push_packets(batch);
        }

        pipeline.stop_and_wait();
        auto t2 = std::chrono::high_resolution_clock::now();
        std::chrono::duration<double> dur = t2 - t1;

        auto stats = pipeline.get_stats();
        double mpps = (PKT_COUNT / dur.count()) / 1e6;

        std::cout << " [2] Pipeline Benchmark (" << num_threads << " Worker Threads):\n";
        std::cout << "     - Packets:     " << PKT_COUNT << " (valid: " << stats.valid_packets
                  << ", alerts: " << stats.total_alerts << ")\n";
        std::cout << "     - Time:        " << std::setprecision(4) << dur.count() << " sec\n";
        std::cout << "     - Throughput:  " << std::setprecision(2) << mpps << " MPPS\n\n";
    }

    std::cout << "=========================================================\n";
    return 0;
}
