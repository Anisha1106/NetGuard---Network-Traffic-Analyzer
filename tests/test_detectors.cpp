#include <gtest/gtest.h>
#include "netguard/ids/port_scan_detector.hpp"
#include "netguard/ids/traffic_spike_detector.hpp"
#include "netguard/ids/anomaly_detector.hpp"
#include "netguard/ids/connection_spike_detector.hpp"
#include <mutex>
#include <thread>
#include <unordered_set>

using namespace netguard;

TEST(DetectorTest, PortScanDetectorTrigger) {
    RuleConfig cfg;
    cfg.enable_port_scan_detection = true;
    cfg.port_scan_threshold_ports = 5;
    cfg.port_scan_window_us = 5000000;

    PortScanDetector detector(cfg);
    std::vector<Alert> alerts;

    uint64_t ts = 1000000;
    for (uint16_t port = 10; port < 15; ++port) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = "192.168.1.100";
        pkt.dst_ip = "192.168.1.1";
        pkt.src_port = 40000;
        pkt.dst_port = port;
        pkt.protocol = Protocol::TCP;
        pkt.timestamp_us = (ts += 1000);

        detector.inspect(pkt, alerts);
    }

    EXPECT_GE(alerts.size(), 1);
    EXPECT_EQ(alerts[0].type, AlertType::PORT_SCAN);
    EXPECT_EQ(alerts[0].src_ip, "192.168.1.100");
}

TEST(DetectorTest, XmasAndNullScanDetector) {
    RuleConfig cfg;
    cfg.enable_anomaly_detection = true;
    cfg.detect_xmas_scans = true;
    cfg.detect_null_scans = true;

    AnomalyDetector detector(cfg);
    std::vector<Alert> alerts;

    // Xmas packet
    ParsedPacket xmas_pkt;
    xmas_pkt.is_valid = true;
    xmas_pkt.src_ip = "10.0.0.5";
    xmas_pkt.dst_ip = "10.0.0.1";
    xmas_pkt.protocol = Protocol::TCP;
    xmas_pkt.tcp_flags.fin = true;
    xmas_pkt.tcp_flags.psh = true;
    xmas_pkt.tcp_flags.urg = true;

    detector.inspect(xmas_pkt, alerts);
    ASSERT_EQ(alerts.size(), 1);
    EXPECT_EQ(alerts[0].type, AlertType::XMAS_SCAN);

    // Null packet
    alerts.clear();
    ParsedPacket null_pkt;
    null_pkt.is_valid = true;
    null_pkt.src_ip = "10.0.0.6";
    null_pkt.dst_ip = "10.0.0.1";
    null_pkt.protocol = Protocol::TCP;

    detector.inspect(null_pkt, alerts);
    ASSERT_EQ(alerts.size(), 1);
    EXPECT_EQ(alerts[0].type, AlertType::NULL_SCAN);
}

TEST(DetectorTest, ConcurrentUniqueAlertIDsAcrossDetectors) {
    RuleConfig cfg;
    cfg.port_scan_threshold_ports = 2;
    cfg.connection_spike_syn_per_sec = 2;
    cfg.traffic_spike_bytes_per_sec = 100;

    auto id_gen = std::make_shared<AlertIdGenerator>();
    PortScanDetector port_scan(cfg, id_gen);
    ConnectionSpikeDetector conn_spike(cfg, id_gen);
    TrafficSpikeDetector traffic_spike(cfg, id_gen);
    AnomalyDetector anomaly(cfg, id_gen);

    std::vector<IDetector*> detectors = {&port_scan, &conn_spike, &traffic_spike, &anomaly};

    std::mutex out_mutex;
    std::vector<Alert> all_alerts;

    constexpr int kThreads = 4;
    constexpr int kIterations = 100;
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&, t]() {
            std::vector<Alert> local_alerts;
            for (int i = 0; i < kIterations; ++i) {
                ParsedPacket pkt;
                pkt.is_valid = true;
                pkt.src_ip = "10.0." + std::to_string(t) + "." + std::to_string(i % 5);
                pkt.dst_ip = "192.168.1.1";
                pkt.src_port = static_cast<uint16_t>(30000 + i);
                pkt.dst_port = 31337; // triggers AnomalyDetector suspicious port
                pkt.protocol = Protocol::TCP;
                pkt.tcp_flags.syn = true;
                pkt.ip_total_len = 200; // triggers TrafficSpikeDetector
                pkt.timestamp_us = static_cast<uint64_t>(1000000 + i * 1000);

                for (auto* d : detectors) {
                    d->inspect(pkt, local_alerts);
                }
            }
            std::lock_guard lock(out_mutex);
            all_alerts.insert(all_alerts.end(), local_alerts.begin(), local_alerts.end());
        });
    }

    for (auto& th : threads) {
        th.join();
    }

    ASSERT_FALSE(all_alerts.empty());
    std::unordered_set<uint64_t> seen_ids;
    for (const auto& a : all_alerts) {
        EXPECT_GT(a.alert_id, 0ULL);
        EXPECT_TRUE(seen_ids.insert(a.alert_id).second) << "Duplicate alert_id: " << a.alert_id;
    }
    EXPECT_EQ(seen_ids.size(), all_alerts.size());
}

TEST(DetectorTest, TimestampUnderflowAndCooldownBoundaries) {
    RuleConfig cfg;
    cfg.enable_connection_spike_detection = true;
    cfg.connection_spike_syn_per_sec = 3;
    cfg.connection_spike_window_us = 1000000; // 1s

    ConnectionSpikeDetector detector(cfg);
    std::vector<Alert> alerts;

    auto make_syn = [](uint64_t ts) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = "10.0.0.66";
        pkt.dst_ip = "192.168.1.1";
        pkt.src_port = 40000;
        pkt.dst_port = 443;
        pkt.protocol = Protocol::TCP;
        pkt.tcp_flags.syn = true;
        pkt.timestamp_us = ts;
        return pkt;
    };

    // 1. Increasing timestamps trigger initial alert at t = 2,000,000
    detector.inspect(make_syn(1800000), alerts);
    detector.inspect(make_syn(1900000), alerts);
    detector.inspect(make_syn(2000000), alerts);
    ASSERT_EQ(alerts.size(), 1);

    // 2. Equal timestamp should remain suppressed (cooldown)
    detector.inspect(make_syn(2000000), alerts);
    EXPECT_EQ(alerts.size(), 1);

    // 3. Decreasing (out-of-order) timestamps must NOT underflow or trigger duplicate alert
    detector.inspect(make_syn(1950000), alerts);
    detector.inspect(make_syn(1500000), alerts);
    detector.inspect(make_syn(0), alerts);
    EXPECT_EQ(alerts.size(), 1);

    // 4. Exact cooldown boundary (2,000,000 + 1,000,000 = 3,000,000) still suppressed
    detector.inspect(make_syn(2500000), alerts);
    detector.inspect(make_syn(2800000), alerts);
    detector.inspect(make_syn(3000000), alerts);
    EXPECT_EQ(alerts.size(), 1);

    // 5. Repeated packets just past cooldown (3,000,001 - 2,000,000 > 1,000,000) fire new alert
    detector.inspect(make_syn(3000001), alerts);
    EXPECT_EQ(alerts.size(), 2);
}

TEST(DetectorTest, TrafficSpikeTimestampOrdering) {
    RuleConfig cfg;
    cfg.enable_traffic_spike_detection = true;
    cfg.traffic_spike_bytes_per_sec = 1000;
    cfg.traffic_spike_window_us = 1000000;

    TrafficSpikeDetector detector(cfg);
    std::vector<Alert> alerts;

    auto make_pkt = [](uint64_t ts, uint16_t len) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = "172.16.0.10";
        pkt.dst_ip = "172.16.0.1";
        pkt.protocol = Protocol::UDP;
        pkt.ip_total_len = len;
        pkt.timestamp_us = ts;
        return pkt;
    };

    detector.inspect(make_pkt(5000000, 600), alerts);
    detector.inspect(make_pkt(5100000, 600), alerts);
    ASSERT_EQ(alerts.size(), 1);

    // Decreasing timestamp must not underflow
    detector.inspect(make_pkt(5050000, 600), alerts);
    EXPECT_EQ(alerts.size(), 1);

    // Past cooldown with enough bytes in active window
    detector.inspect(make_pkt(6100001, 600), alerts);
    detector.inspect(make_pkt(6100002, 600), alerts);
    EXPECT_EQ(alerts.size(), 2);
}

TEST(DetectorTest, PortScanSlidingWindowSemantics) {
    RuleConfig cfg;
    cfg.enable_port_scan_detection = true;
    cfg.port_scan_threshold_ports = 4;
    cfg.port_scan_window_us = 5000000; // 5s

    auto make_pkt = [](const std::string& src, const std::string& dst, uint16_t port, uint64_t ts) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = src;
        pkt.dst_ip = dst;
        pkt.src_port = 40000;
        pkt.dst_port = port;
        pkt.protocol = Protocol::TCP;
        pkt.timestamp_us = ts;
        return pkt;
    };

    // 1. Repeated destination ports / duplicate events do NOT trigger
    {
        PortScanDetector detector(cfg);
        std::vector<Alert> alerts;
        for (int i = 0; i < 10; ++i) {
            detector.inspect(make_pkt("192.168.1.50", "10.0.0.1", 80, 1000000 + i * 1000), alerts);
        }
        EXPECT_TRUE(alerts.empty());
    }

    // 2. Multiple destination IPs with same port (horizontal scan) triggers at threshold 4
    {
        PortScanDetector detector(cfg);
        std::vector<Alert> alerts;
        detector.inspect(make_pkt("192.168.1.51", "10.0.0.1", 22, 1000000), alerts);
        detector.inspect(make_pkt("192.168.1.51", "10.0.0.2", 22, 1001000), alerts);
        detector.inspect(make_pkt("192.168.1.51", "10.0.0.3", 22, 1002000), alerts);
        EXPECT_TRUE(alerts.empty());
        detector.inspect(make_pkt("192.168.1.51", "10.0.0.4", 22, 1003000), alerts);
        ASSERT_EQ(alerts.size(), 1);
        EXPECT_EQ(alerts[0].type, AlertType::PORT_SCAN);
        EXPECT_DOUBLE_EQ(alerts[0].metric_value, 4.0);
    }

    // 3. Window expiration: 3 ports at t=1s expire before 3 ports at t=7s (window 5s) -> no alert
    {
        PortScanDetector detector(cfg);
        std::vector<Alert> alerts;
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 100, 1000000), alerts);
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 101, 1001000), alerts);
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 102, 1002000), alerts);
        // At t = 7,000,000, window_start = 2,000,000 so all 3 earlier events expire
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 200, 7000000), alerts);
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 201, 7001000), alerts);
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 202, 7002000), alerts);
        EXPECT_TRUE(alerts.empty());
        // Adding a 4th distinct port within the new window triggers
        detector.inspect(make_pkt("192.168.1.52", "10.0.0.1", 203, 7003000), alerts);
        ASSERT_EQ(alerts.size(), 1);
    }

    // 4. Alert suppression and out-of-order timestamps
    {
        PortScanDetector detector(cfg);
        std::vector<Alert> alerts;
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 1, 1000000), alerts);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 2, 1001000), alerts);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 3, 1002000), alerts);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 4, 1003000), alerts);
        ASSERT_EQ(alerts.size(), 1);

        // Out-of-order earlier timestamp & within cooldown must remain suppressed
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 5, 1002500), alerts);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 6, 6003000),
                         alerts); // exact boundary
        EXPECT_EQ(alerts.size(), 1);

        // Past cooldown (6,003,001 - 1,003,000 > 5,000,000): earlier ports 1-5 have expired,
        // so only ports 6, 7, 8 are active (3 < 4), then port 9 reaches threshold 4.
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 7, 6003001), alerts);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 8, 6003002), alerts);
        EXPECT_EQ(alerts.size(), 1);
        detector.inspect(make_pkt("192.168.1.53", "10.0.0.1", 9, 6003003), alerts);
        EXPECT_EQ(alerts.size(), 2);
    }
}

TEST(DetectorTest, NormalTrafficBoundariesAndPeriodicExpiration) {
    RuleConfig cfg = RuleConfig::load_default();
    cfg.port_scan_threshold_ports = 5;
    cfg.port_scan_window_us = 2000000;
    cfg.traffic_spike_bytes_per_sec = 1000;
    cfg.traffic_spike_window_us = 1000000;
    cfg.connection_spike_syn_per_sec = 4;
    cfg.connection_spike_window_us = 1000000;

    PortScanDetector port_scan(cfg);
    TrafficSpikeDetector traffic_spike(cfg);
    ConnectionSpikeDetector conn_spike(cfg);
    AnomalyDetector anomaly(cfg);
    std::vector<Alert> alerts;

    // Below threshold - 1 across all detectors produces 0 alerts on normal traffic
    for (uint16_t i = 0; i < 3; ++i) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = "192.168.1.20";
        pkt.dst_ip = "93.184.216.34";
        pkt.src_port = static_cast<uint16_t>(50000 + i);
        pkt.dst_port = static_cast<uint16_t>(8000 + i);
        pkt.protocol = Protocol::TCP;
        pkt.tcp_flags.syn = true;
        pkt.ip_total_len = 300; // 3 * 300 = 900 < 1000
        pkt.timestamp_us = 1000000 + i * 1000;

        port_scan.inspect(pkt, alerts);
        traffic_spike.inspect(pkt, alerts);
        conn_spike.inspect(pkt, alerts);
        anomaly.inspect(pkt, alerts);
    }
    EXPECT_TRUE(alerts.empty());
    EXPECT_EQ(port_scan.tracked_source_count(), 1U);
    EXPECT_EQ(traffic_spike.tracked_source_count(), 1U);
    EXPECT_EQ(conn_spike.tracked_source_count(), 1U);

    // Periodic check past all windows clears tracked state
    port_scan.periodic_check(10000000, alerts);
    traffic_spike.periodic_check(10000000, alerts);
    conn_spike.periodic_check(10000000, alerts);
    EXPECT_EQ(port_scan.tracked_source_count(), 0U);
    EXPECT_EQ(traffic_spike.tracked_source_count(), 0U);
    EXPECT_EQ(conn_spike.tracked_source_count(), 0U);
}

TEST(DetectorTest, SynAckIgnoredByConnectionSpikeAndDnsAnomalyDetection) {
    // 1. SYN-ACK responses should not trigger ConnectionSpikeDetector (SYN-only flood check)
    RuleConfig cfg = RuleConfig::load_default();
    cfg.connection_spike_syn_per_sec = 3;
    cfg.connection_spike_window_us = 1000000;

    ConnectionSpikeDetector conn_spike(cfg);
    std::vector<Alert> alerts;

    for (int i = 0; i < 10; ++i) {
        ParsedPacket pkt;
        pkt.is_valid = true;
        pkt.src_ip = "192.168.1.1";
        pkt.dst_ip = "10.0.0.5";
        pkt.src_port = 443;
        pkt.dst_port = static_cast<uint16_t>(40000 + i);
        pkt.protocol = Protocol::TCP;
        pkt.tcp_flags.syn = true;
        pkt.tcp_flags.ack = true; // SYN-ACK, not SYN-only
        pkt.timestamp_us = 1000000 + i * 1000;
        conn_spike.inspect(pkt, alerts);
    }
    EXPECT_TRUE(alerts.empty());

    // 2. AnomalyDetector: normal UDP/53 (48 bytes) passes, truncated (<12) and oversized (>512)
    // trigger DNS_ANOMALY
    AnomalyDetector anomaly(cfg);
    ParsedPacket normal_dns;
    normal_dns.is_valid = true;
    normal_dns.src_ip = "192.168.1.10";
    normal_dns.dst_ip = "8.8.8.8";
    normal_dns.src_port = 53000;
    normal_dns.dst_port = 53;
    normal_dns.protocol = Protocol::UDP;
    normal_dns.payload_len = 48;
    anomaly.inspect(normal_dns, alerts);
    EXPECT_TRUE(alerts.empty());

    ParsedPacket tiny_dns = normal_dns;
    tiny_dns.payload_len = 4;
    anomaly.inspect(tiny_dns, alerts);
    ASSERT_EQ(alerts.size(), 1U);
    EXPECT_EQ(alerts[0].type, AlertType::DNS_ANOMALY);

    ParsedPacket large_dns = normal_dns;
    large_dns.payload_len = 900;
    anomaly.inspect(large_dns, alerts);
    ASSERT_EQ(alerts.size(), 2U);
    EXPECT_EQ(alerts[1].type, AlertType::DNS_ANOMALY);
}
