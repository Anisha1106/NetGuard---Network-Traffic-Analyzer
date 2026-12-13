#include <gtest/gtest.h>
#include "netguard/pipeline/processing_pipeline.hpp"
#include "netguard/ids/anomaly_detector.hpp"
#include "netguard/ids/port_scan_detector.hpp"
#include "netguard/ids/traffic_spike_detector.hpp"
#include "netguard/ids/connection_spike_detector.hpp"
#include "netguard/parser/headers.hpp"
#include "netguard/reporting/json_reporter.hpp"
#include "netguard/reporting/csv_reporter.hpp"
#include <arpa/inet.h>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <unordered_map>
#include <unordered_set>

using namespace netguard;

namespace {

std::vector<uint8_t> build_tcp_frame(const char* src_ip, uint16_t src_port, const char* dst_ip,
                                     uint16_t dst_port, uint8_t tcp_flags) {
    std::vector<uint8_t> buf(
        sizeof(RawEthernetHeader) + sizeof(RawIPv4Header) + sizeof(RawTCPHeader), 0);

    RawEthernetHeader eth{};
    eth.ethertype = htons(static_cast<uint16_t>(EtherType::IPv4));
    std::memcpy(buf.data(), &eth, sizeof(eth));

    RawIPv4Header ip{};
    ip.ver_ihl = 0x45;
    ip.total_length = htons(sizeof(RawIPv4Header) + sizeof(RawTCPHeader));
    ip.ttl = 64;
    ip.protocol = static_cast<uint8_t>(Protocol::TCP);
    inet_pton(AF_INET, src_ip, &ip.src_ip);
    inet_pton(AF_INET, dst_ip, &ip.dst_ip);
    std::memcpy(buf.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));

    RawTCPHeader tcp{};
    tcp.src_port = htons(src_port);
    tcp.dst_port = htons(dst_port);
    tcp.data_offset_reserved = 0x50;
    tcp.flags = tcp_flags;
    std::memcpy(buf.data() + sizeof(RawEthernetHeader) + sizeof(RawIPv4Header), &tcp, sizeof(tcp));
    return buf;
}

RawPacket make_ipv4_tcp_raw(uint64_t id, uint64_t ts_us, const char* src_ip, uint16_t src_port,
                            const char* dst_ip, uint16_t dst_port, uint8_t tcp_flags) {
    RawPacket raw;
    raw.packet_id = id;
    raw.timestamp_us = ts_us;
    raw.payload = build_tcp_frame(src_ip, src_port, dst_ip, dst_port, tcp_flags);
    raw.captured_len = static_cast<uint32_t>(raw.payload.size());
    raw.original_len = raw.captured_len;
    return raw;
}

void write_pcap_record(std::ofstream& out, const std::vector<uint8_t>& frame, uint32_t ts_sec,
                       uint32_t ts_usec) {
    RawPCAPRecordHeader rec{};
    rec.ts_sec = ts_sec;
    rec.ts_usec = ts_usec;
    rec.incl_len = static_cast<uint32_t>(frame.size());
    rec.orig_len = static_cast<uint32_t>(frame.size());
    out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
    out.write(reinterpret_cast<const char*>(frame.data()),
              static_cast<std::streamsize>(frame.size()));
}

std::string read_file_str(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

struct ScopedTempCleanup {
    std::vector<std::string> paths;
    ~ScopedTempCleanup() {
        std::error_code ec;
        for (const auto& p : paths) {
            std::filesystem::remove(p, ec);
        }
    }
};

} // namespace

TEST(PipelineTest, MultithreadedBehavioralDetectionAndReporting) {
    const auto tmp = std::filesystem::temp_directory_path();
    const std::string pcap_path = (tmp / "netguard_pipeline_behavior.pcap").string();
    const std::string json_path = (tmp / "netguard_pipeline_behavior.json").string();
    const std::string csv_path = (tmp / "netguard_pipeline_behavior.csv").string();
    ScopedTempCleanup cleanup{{pcap_path, json_path, csv_path}};

    // Construct a deterministic PCAP with known traffic patterns:
    // - 3 normal ACK packets (no alerts)
    // - 5 TCP ACK packets from 10.0.0.10 to ports 100..104 -> 1 PORT_SCAN (threshold=5)
    // - 10 TCP SYN packets from 10.0.0.20 to 192.168.1.1:443 -> 1 BRUTE_FORCE_ATTEMPT
    // (threshold=10)
    // - 1 TCP Xmas packet from 10.0.0.30 -> 1 XMAS_SCAN
    // - 1 TCP Null packet from 10.0.0.40 -> 1 NULL_SCAN
    // - 1 TCP ACK packet to port 31337 from 10.0.0.50 -> 1 SUSPICIOUS_PORT
    // - 2 truncated frames (10 bytes) -> 2 MALFORMED_PACKET
    // Total = 23 packets (21 valid, 2 malformed), 7 alerts total.
    {
        std::ofstream out(pcap_path, std::ios::binary);
        RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));

        uint32_t sec = 1700000000;
        uint32_t usec = 1000;
        for (int i = 0; i < 3; ++i) {
            write_pcap_record(out,
                              build_tcp_frame("192.168.1.10", 50000 + i, "93.184.216.34", 80, 0x10),
                              sec, usec += 1000);
        }
        for (uint16_t p = 100; p < 105; ++p) {
            write_pcap_record(out, build_tcp_frame("10.0.0.10", 40000, "192.168.1.1", p, 0x10), sec,
                              usec += 1000);
        }
        for (int i = 0; i < 10; ++i) {
            write_pcap_record(out,
                              build_tcp_frame("10.0.0.20", static_cast<uint16_t>(30000 + i),
                                              "192.168.1.1", 443, 0x02),
                              sec, usec += 1000);
        }
        write_pcap_record(out, build_tcp_frame("10.0.0.30", 41000, "192.168.1.1", 80, 0x29), sec,
                          usec += 1000);
        write_pcap_record(out, build_tcp_frame("10.0.0.40", 42000, "192.168.1.1", 80, 0x00), sec,
                          usec += 1000);
        write_pcap_record(out, build_tcp_frame("10.0.0.50", 43000, "192.168.1.1", 31337, 0x10), sec,
                          usec += 1000);
        write_pcap_record(out, std::vector<uint8_t>(10, 0xFF), sec, usec += 1000);
        write_pcap_record(out, std::vector<uint8_t>(10, 0xEE), sec, usec += 1000);
    }

    RuleConfig cfg = RuleConfig::load_default();
    cfg.port_scan_threshold_ports = 5;
    cfg.connection_spike_syn_per_sec = 10;

    ProcessingPipeline pipeline(64, cfg);
    pipeline.add_detector(std::make_shared<PortScanDetector>(cfg));
    pipeline.add_detector(std::make_shared<TrafficSpikeDetector>(cfg));
    pipeline.add_detector(std::make_shared<ConnectionSpikeDetector>(cfg));
    pipeline.add_detector(std::make_shared<AnomalyDetector>(cfg));

    ASSERT_TRUE(pipeline.process_pcap(pcap_path, 4));

    auto stats = pipeline.get_stats();
    EXPECT_EQ(stats.total_packets, 23U);
    EXPECT_EQ(stats.valid_packets, 21U);
    EXPECT_EQ(stats.malformed_packets, 2U);
    EXPECT_EQ(stats.total_alerts, 7U);
    EXPECT_GT(stats.elapsed_seconds, 0.0);

    auto alerts = pipeline.get_alerts();
    ASSERT_EQ(alerts.size(), 7U);

    std::unordered_set<uint64_t> ids;
    std::unordered_map<AlertType, int> type_counts;
    for (const auto& a : alerts) {
        EXPECT_TRUE(ids.insert(a.alert_id).second);
        type_counts[a.type]++;
    }
    EXPECT_EQ(ids.size(), 7U);
    EXPECT_EQ(type_counts[AlertType::PORT_SCAN], 1);
    EXPECT_EQ(type_counts[AlertType::BRUTE_FORCE_ATTEMPT], 1);
    EXPECT_EQ(type_counts[AlertType::XMAS_SCAN], 1);
    EXPECT_EQ(type_counts[AlertType::NULL_SCAN], 1);
    EXPECT_EQ(type_counts[AlertType::SUSPICIOUS_PORT], 1);
    EXPECT_EQ(type_counts[AlertType::MALFORMED_PACKET], 2);

    auto flows = pipeline.get_flow_tracker().get_top_talkers(50);
    ASSERT_TRUE(JSONReporter::write_to_file(json_path, stats, alerts, flows));
    ASSERT_TRUE(CSVReporter::export_alerts(csv_path, alerts));

    std::string json_text = read_file_str(json_path);
    EXPECT_NE(json_text.find("\"total_packets\": 23"), std::string::npos);
    EXPECT_NE(json_text.find("\"malformed_packets\": 2"), std::string::npos);
    EXPECT_NE(json_text.find("\"PORT_SCAN\""), std::string::npos);
    EXPECT_NE(json_text.find("\"BRUTE_FORCE_ATTEMPT\""), std::string::npos);

    std::string csv_text = read_file_str(csv_path);
    EXPECT_NE(csv_text.find("XMAS_SCAN"), std::string::npos);
    EXPECT_NE(csv_text.find("NULL_SCAN"), std::string::npos);
}

TEST(PipelineTest, PeriodicPacketTimeCleanupRemovesExpiredState) {
    RuleConfig cfg;
    cfg.port_scan_threshold_ports = 10;
    cfg.port_scan_window_us = 2000000;        // 2s
    cfg.traffic_spike_window_us = 1000000;    // 1s
    cfg.connection_spike_window_us = 1000000; // 1s
    cfg.cleanup_interval_us = 5000000;        // 5s
    cfg.flow_idle_timeout_us = 10000000;      // 10s

    ProcessingPipeline pipeline(500, cfg);
    EXPECT_FALSE(pipeline.configure_cleanup(0, 1000));
    EXPECT_FALSE(pipeline.configure_cleanup(1000, 0));

    auto port_scan = std::make_shared<PortScanDetector>(cfg);
    auto traffic_spike = std::make_shared<TrafficSpikeDetector>(cfg);
    auto conn_spike = std::make_shared<ConnectionSpikeDetector>(cfg);
    pipeline.add_detector(port_scan);
    pipeline.add_detector(traffic_spike);
    pipeline.add_detector(conn_spike);

    pipeline.start_workers(2);

    for (int i = 0; i < 10; ++i) {
        pipeline.push_packet(make_ipv4_tcp_raw(i + 1, 1000000ULL + i * 100000ULL, "10.0.1.10",
                                               static_cast<uint16_t>(40000 + i), "192.168.1.1", 80,
                                               0x02));
    }

    for (int i = 0; i < 5; ++i) {
        pipeline.push_packet(make_ipv4_tcp_raw(100 + i, 25000000ULL + i * 2000000ULL, "10.0.2.20",
                                               static_cast<uint16_t>(50000 + i), "192.168.1.2", 443,
                                               0x02));
    }

    pipeline.stop_and_wait();

    EXPECT_EQ(pipeline.get_flow_tracker().active_flow_count(), 5U);
    EXPECT_EQ(port_scan->tracked_source_count(), 1U);
    EXPECT_EQ(traffic_spike->tracked_source_count(), 1U);
    EXPECT_EQ(conn_spike->tracked_source_count(), 1U);
}

#ifdef NETGUARD_CLI_PATH
TEST(CLIEndToEndTest, ExecutesBinaryAndProducesValidJSONAndCSV) {
    const auto tmp = std::filesystem::temp_directory_path();
    const std::string pcap_path = (tmp / "netguard_cli_e2e.pcap").string();
    const std::string rules_path = (tmp / "netguard_cli_e2e_rules.json").string();
    const std::string json_path = (tmp / "netguard_cli_e2e_report.json").string();
    const std::string csv_path = (tmp / "netguard_cli_e2e_alerts.csv").string();
    ScopedTempCleanup cleanup{{pcap_path, rules_path, json_path, csv_path}};

    {
        std::ofstream out(pcap_path, std::ios::binary);
        RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));

        uint32_t sec = 1700000000;
        uint32_t usec = 1000;
        for (uint16_t p = 200; p < 205; ++p) {
            write_pcap_record(out, build_tcp_frame("10.1.1.5", 45000, "192.168.1.1", p, 0x10), sec,
                              usec += 1000);
        }
        write_pcap_record(out, build_tcp_frame("10.1.1.6", 46000, "192.168.1.1", 80, 0x29), sec,
                          usec += 1000);
    }

    {
        RuleConfig cfg = RuleConfig::load_default();
        cfg.port_scan_threshold_ports = 5;
        ASSERT_TRUE(cfg.save_to_file(rules_path));
    }

    const std::string cmd = "\"" + std::string(NETGUARD_CLI_PATH) + "\" --pcap \"" + pcap_path +
                            "\" --rules \"" + rules_path + "\" --json \"" + json_path +
                            "\" --csv \"" + csv_path + "\" --threads 2 >/dev/null 2>&1";
    int status = std::system(cmd.c_str());
    ASSERT_NE(status, -1);
    ASSERT_TRUE(WIFEXITED(status));
    EXPECT_EQ(WEXITSTATUS(status), 0);

    ASSERT_TRUE(std::filesystem::exists(json_path));
    ASSERT_TRUE(std::filesystem::exists(csv_path));

    const std::string json = read_file_str(json_path);
    EXPECT_FALSE(json.empty());
    EXPECT_EQ(json.front(), '{');
    EXPECT_NE(json.find("\"total_packets\": 6"), std::string::npos);
    EXPECT_NE(json.find("\"valid_packets\": 6"), std::string::npos);
    EXPECT_NE(json.find("\"malformed_packets\": 0"), std::string::npos);
    EXPECT_NE(json.find("\"total_alerts\": 2"), std::string::npos);
    EXPECT_NE(json.find("\"PORT_SCAN\""), std::string::npos);
    EXPECT_NE(json.find("\"XMAS_SCAN\""), std::string::npos);

    // Invalid CLI thread count should exit non-zero
    const std::string bad_cmd = "\"" + std::string(NETGUARD_CLI_PATH) + "\" --pcap \"" + pcap_path +
                                "\" --threads 0 >/dev/null 2>&1";
    int bad_status = std::system(bad_cmd.c_str());
    ASSERT_NE(bad_status, -1);
    ASSERT_TRUE(WIFEXITED(bad_status));
    EXPECT_NE(WEXITSTATUS(bad_status), 0);
}
#endif
