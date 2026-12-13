#include <gtest/gtest.h>
#include "netguard/pipeline/flow_tracker.hpp"
#include <thread>
#include <vector>

using namespace netguard;

TEST(FlowTrackerTest, TrackFlowMetrics) {
    FlowTracker tracker;

    ParsedPacket pkt1;
    pkt1.is_valid = true;
    pkt1.ethertype = EtherType::IPv4;
    pkt1.src_ip = "192.168.1.5";
    pkt1.dst_ip = "8.8.8.8";
    pkt1.src_port = 54321;
    pkt1.dst_port = 53;
    pkt1.protocol = Protocol::UDP;
    pkt1.timestamp_us = 1000000;
    pkt1.payload_len = 64;

    tracker.update_flow(pkt1);

    EXPECT_EQ(tracker.active_flow_count(), 1);

    ParsedPacket pkt2 = pkt1;
    pkt2.timestamp_us = 2000000;
    pkt2.payload_len = 128;

    tracker.update_flow(pkt2);

    EXPECT_EQ(tracker.active_flow_count(), 1);

    auto flows = tracker.get_active_flows();
    ASSERT_EQ(flows.size(), 1);
    EXPECT_EQ(flows[0].packet_count, 2);
    EXPECT_EQ(flows[0].byte_count, 192);
    EXPECT_DOUBLE_EQ(flows[0].duration_seconds(), 1.0);
}

TEST(FlowTrackerTest, IdleFlowCleanup) {
    FlowTracker tracker;

    ParsedPacket pkt;
    pkt.is_valid = true;
    pkt.ethertype = EtherType::IPv4;
    pkt.src_ip = "10.0.0.1";
    pkt.dst_ip = "10.0.0.2";
    pkt.src_port = 100;
    pkt.dst_port = 200;
    pkt.protocol = Protocol::TCP;
    pkt.timestamp_us = 1000000; // 1s

    tracker.update_flow(pkt);
    EXPECT_EQ(tracker.active_flow_count(), 1);

    // Cleanup idle flows after 10s (timeout 5s)
    size_t removed = tracker.cleanup_idle_flows(10000000, 5000000);
    EXPECT_EQ(removed, 1);
    EXPECT_EQ(tracker.active_flow_count(), 0);
}

TEST(FlowTrackerTest, BinaryFlowKeyEqualityHashingAndBidirectionalNormalization) {
    ParsedPacket fwd;
    fwd.is_valid = true;
    fwd.ethertype = EtherType::IPv4;
    fwd.src_ip = "192.168.1.10";
    fwd.dst_ip = "10.0.0.1";
    fwd.src_port = 50000;
    fwd.dst_port = 80;
    fwd.protocol = Protocol::TCP;
    fwd.ip_total_len = 120;
    fwd.timestamp_us = 1000000;

    ParsedPacket rev;
    rev.is_valid = true;
    rev.ethertype = EtherType::IPv4;
    rev.src_ip = "10.0.0.1";
    rev.dst_ip = "192.168.1.10";
    rev.src_port = 80;
    rev.dst_port = 50000;
    rev.protocol = Protocol::TCP;
    rev.ip_total_len = 480;
    rev.timestamp_us = 1500000;

    bool is_fwd_a = false;
    bool is_fwd_b = true;
    FlowKey key_a = FlowKey::from_packet(fwd, &is_fwd_a);
    FlowKey key_b = FlowKey::from_packet(rev, &is_fwd_b);

    EXPECT_EQ(key_a, key_b);
    EXPECT_EQ(FlowKeyHash{}(key_a), FlowKeyHash{}(key_b));
    EXPECT_NE(is_fwd_a, is_fwd_b);

    // IPv6 representation canonicalization (leading zeros normalize to identical binary key)
    ParsedPacket v6_a;
    v6_a.is_valid = true;
    v6_a.is_ipv6 = true;
    v6_a.src_ip = "2001:0db8:0000:0000::1";
    v6_a.dst_ip = "2001:db8::2";
    v6_a.src_port = 1234;
    v6_a.dst_port = 443;
    v6_a.protocol = Protocol::TCP;

    ParsedPacket v6_b = v6_a;
    v6_b.src_ip = "2001:db8::1";
    EXPECT_EQ(FlowKey::from_packet(v6_a), FlowKey::from_packet(v6_b));
    EXPECT_EQ(FlowKeyHash{}(FlowKey::from_packet(v6_a)), FlowKeyHash{}(FlowKey::from_packet(v6_b)));

    // Bidirectional tracker accumulates into one flow with directional counters
    FlowTracker tracker;
    tracker.update_flow(fwd);
    tracker.update_flow(rev);

    ASSERT_EQ(tracker.active_flow_count(), 1);
    auto flows = tracker.get_active_flows();
    ASSERT_EQ(flows.size(), 1);
    EXPECT_EQ(flows[0].packet_count, 2);
    EXPECT_EQ(flows[0].byte_count, 600);
    EXPECT_EQ(flows[0].key.protocol, Protocol::TCP);
    // 10.0.0.1:80 < 192.168.1.10:50000 so rev (10.0.0.1:80 -> 192.168.1.10:50000) is forward
    EXPECT_EQ(flows[0].forward_packets, 1);
    EXPECT_EQ(flows[0].forward_bytes, 480);
    EXPECT_EQ(flows[0].reverse_packets, 1);
    EXPECT_EQ(flows[0].reverse_bytes, 120);
}

TEST(FlowTrackerTest, ConcurrentShardedUpdatesAndCleanup) {
    FlowTracker tracker;
    constexpr int kThreads = 4;
    constexpr int kPktsPerThread = 500;

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t) {
        threads.emplace_back([&tracker, t]() {
            for (int i = 0; i < kPktsPerThread; ++i) {
                ParsedPacket pkt;
                pkt.is_valid = true;
                pkt.ethertype = EtherType::IPv4;
                pkt.src_ip = "10.0." + std::to_string(t) + "." + std::to_string((i % 25) + 1);
                pkt.dst_ip = "192.168.1.1";
                pkt.src_port = static_cast<uint16_t>(30000 + (i % 25));
                pkt.dst_port = 80;
                pkt.protocol = Protocol::TCP;
                pkt.ip_total_len = 100;
                pkt.timestamp_us = static_cast<uint64_t>(1000000 + i * 1000);
                tracker.update_flow(pkt);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    EXPECT_EQ(tracker.active_flow_count(), static_cast<size_t>(kThreads * 25));
    uint64_t total_pkts = 0;
    for (const auto& f : tracker.get_active_flows()) {
        total_pkts += f.packet_count;
    }
    EXPECT_EQ(total_pkts, static_cast<uint64_t>(kThreads * kPktsPerThread));

    size_t removed = tracker.cleanup_idle_flows(100000000ULL, 10000000ULL);
    EXPECT_EQ(removed, static_cast<size_t>(kThreads * 25));
    EXPECT_EQ(tracker.active_flow_count(), 0U);
}
