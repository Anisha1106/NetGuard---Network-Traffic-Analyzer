#include <gtest/gtest.h>
#include "netguard/parser/packet_parser.hpp"
#include "netguard/parser/headers.hpp"
#include <arpa/inet.h>
#include <cstring>
#include <random>
#include <vector>

using namespace netguard;

namespace {

void append_be16(std::vector<uint8_t>& buf, uint16_t val) {
    uint16_t net = htons(val);
    const auto* p = reinterpret_cast<const uint8_t*>(&net);
    buf.insert(buf.end(), p, p + 2);
}

std::vector<uint8_t> build_eth_header(uint16_t ethertype) {
    std::vector<uint8_t> out(sizeof(RawEthernetHeader), 0);
    RawEthernetHeader eth{};
    eth.dst_mac[0] = 0x66;
    eth.dst_mac[5] = 0xBB;
    eth.src_mac[0] = 0x00;
    eth.src_mac[5] = 0x55;
    eth.ethertype = htons(ethertype);
    std::memcpy(out.data(), &eth, sizeof(eth));
    return out;
}

} // namespace

TEST(PacketParserTest, ParseIPv4TCP) {
    std::vector<uint8_t> frame(sizeof(RawEthernetHeader) + sizeof(RawIPv4Header) +
                               sizeof(RawTCPHeader) + 5);

    RawEthernetHeader eth{};
    eth.ethertype = htons(static_cast<uint16_t>(EtherType::IPv4));
    std::memcpy(frame.data(), &eth, sizeof(eth));

    RawIPv4Header ip{};
    ip.ver_ihl = 0x45;
    ip.total_length = htons(sizeof(RawIPv4Header) + sizeof(RawTCPHeader) + 5);
    ip.protocol = static_cast<uint8_t>(Protocol::TCP);
    ip.ttl = 64;
    inet_pton(AF_INET, "192.168.1.10", &ip.src_ip);
    inet_pton(AF_INET, "10.0.0.1", &ip.dst_ip);
    std::memcpy(frame.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));

    RawTCPHeader tcp{};
    tcp.src_port = htons(12345);
    tcp.dst_port = htons(80);
    tcp.data_offset_reserved = 0x50; // 20 bytes
    tcp.flags = 0x02;                // SYN flag
    std::memcpy(frame.data() + sizeof(RawEthernetHeader) + sizeof(RawIPv4Header), &tcp,
                sizeof(tcp));

    std::memcpy(frame.data() + sizeof(RawEthernetHeader) + sizeof(RawIPv4Header) +
                    sizeof(RawTCPHeader),
                "HELLO", 5);

    ParsedPacket pkt = PacketParser::parse(frame, 1, 1000);

    EXPECT_TRUE(pkt.is_valid);
    EXPECT_EQ(pkt.src_ip, "192.168.1.10");
    EXPECT_EQ(pkt.dst_ip, "10.0.0.1");
    EXPECT_EQ(pkt.src_port, 12345);
    EXPECT_EQ(pkt.dst_port, 80);
    EXPECT_EQ(pkt.protocol, Protocol::TCP);
    EXPECT_TRUE(pkt.tcp_flags.syn);
    EXPECT_FALSE(pkt.tcp_flags.ack);
    EXPECT_EQ(pkt.payload_len, 5);
}

TEST(PacketParserTest, ParseIPv4UDPAndEthernetPadding) {
    std::vector<uint8_t> frame = build_eth_header(static_cast<uint16_t>(EtherType::IPv4));

    RawIPv4Header ip{};
    ip.ver_ihl = 0x45;
    ip.total_length = htons(sizeof(RawIPv4Header) + sizeof(RawUDPHeader) + 4);
    ip.protocol = static_cast<uint8_t>(Protocol::UDP);
    ip.ttl = 64;
    inet_pton(AF_INET, "192.168.0.1", &ip.src_ip);
    inet_pton(AF_INET, "8.8.8.8", &ip.dst_ip);
    frame.resize(frame.size() + sizeof(ip));
    std::memcpy(frame.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));

    RawUDPHeader udp{};
    udp.src_port = htons(54321);
    udp.dst_port = htons(53);
    udp.length = htons(sizeof(RawUDPHeader) + 4);
    size_t udp_off = frame.size();
    frame.resize(udp_off + sizeof(udp));
    std::memcpy(frame.data() + udp_off, &udp, sizeof(udp));

    frame.insert(frame.end(), {'D', 'N', 'S', '!'});
    // Append 14 bytes of Ethernet trailer padding; parser should trim via ip_total_len / udp_len.
    frame.insert(frame.end(), 14, 0x00);

    ParsedPacket pkt = PacketParser::parse(frame, 10, 2000);
    EXPECT_TRUE(pkt.is_valid);
    EXPECT_EQ(pkt.protocol, Protocol::UDP);
    EXPECT_EQ(pkt.src_port, 54321);
    EXPECT_EQ(pkt.dst_port, 53);
    EXPECT_EQ(pkt.payload_len, 4);
}

TEST(PacketParserTest, ParseIPv6TCPWithExtensionHeaders) {
    std::vector<uint8_t> frame = build_eth_header(static_cast<uint16_t>(EtherType::IPv6));

    // Hop-by-Hop (8 bytes, next=Routing 43) + Routing (8 bytes, next=TCP 6) + TCP (20 bytes) + 3
    // bytes payload
    const uint16_t ipv6_payload_len = 8 + 8 + sizeof(RawTCPHeader) + 3;
    RawIPv6Header ip6{};
    ip6.v_tc_fl = htonl(0x60000000U);
    ip6.payload_length = htons(ipv6_payload_len);
    ip6.next_header = static_cast<uint8_t>(Protocol::HOPOPT);
    ip6.hop_limit = 64;
    inet_pton(AF_INET6, "2001:db8::1", ip6.src_ip);
    inet_pton(AF_INET6, "2001:db8::2", ip6.dst_ip);

    size_t ip6_off = frame.size();
    frame.resize(ip6_off + sizeof(ip6));
    std::memcpy(frame.data() + ip6_off, &ip6, sizeof(ip6));

    // Hop-by-Hop ext header (len=0 => 8 bytes)
    frame.push_back(static_cast<uint8_t>(Protocol::IPv6_Route));
    frame.push_back(0);
    frame.insert(frame.end(), 6, 0);

    // Routing ext header (len=0 => 8 bytes)
    frame.push_back(static_cast<uint8_t>(Protocol::TCP));
    frame.push_back(0);
    frame.insert(frame.end(), 6, 0);

    RawTCPHeader tcp{};
    tcp.src_port = htons(5555);
    tcp.dst_port = htons(443);
    tcp.data_offset_reserved = 0x50;
    tcp.flags = 0x12; // SYN+ACK
    size_t tcp_off = frame.size();
    frame.resize(tcp_off + sizeof(tcp));
    std::memcpy(frame.data() + tcp_off, &tcp, sizeof(tcp));
    frame.insert(frame.end(), {'A', 'B', 'C'});

    ParsedPacket pkt = PacketParser::parse(frame, 11, 3000);
    EXPECT_TRUE(pkt.is_valid);
    EXPECT_TRUE(pkt.is_ipv6);
    EXPECT_EQ(pkt.src_ip, "2001:db8::1");
    EXPECT_EQ(pkt.dst_ip, "2001:db8::2");
    EXPECT_EQ(pkt.protocol, Protocol::TCP);
    EXPECT_EQ(pkt.src_port, 5555);
    EXPECT_EQ(pkt.dst_port, 443);
    EXPECT_TRUE(pkt.tcp_flags.syn);
    EXPECT_TRUE(pkt.tcp_flags.ack);
    EXPECT_EQ(pkt.payload_len, 3);
}

TEST(PacketParserTest, StackedVLANTagsAndLimit) {
    // 2 stacked tags: 802.1ad (0x88A8) -> 802.1Q (0x8100) -> ARP (0x0806)
    std::vector<uint8_t> frame = build_eth_header(static_cast<uint16_t>(EtherType::VLAN_QINQ));
    append_be16(frame, 0x0064); // outer TCI
    append_be16(frame, static_cast<uint16_t>(EtherType::VLAN));
    append_be16(frame, 0x00C8); // inner TCI
    append_be16(frame, static_cast<uint16_t>(EtherType::ARP));
    frame.insert(frame.end(), 28, 0xAA); // ARP payload

    ParsedPacket pkt = PacketParser::parse(frame, 12, 4000);
    EXPECT_TRUE(pkt.is_valid);
    EXPECT_EQ(pkt.ethertype, EtherType::ARP);
    EXPECT_EQ(pkt.payload_len, 28);

    // Excessive stacked VLAN tags (>8) must fail cleanly
    std::vector<uint8_t> excessive = build_eth_header(static_cast<uint16_t>(EtherType::VLAN));
    for (int i = 0; i < 10; ++i) {
        append_be16(excessive, 0x0001);
        append_be16(excessive, static_cast<uint16_t>(EtherType::VLAN));
    }
    ParsedPacket bad = PacketParser::parse(excessive, 13, 4000);
    EXPECT_FALSE(bad.is_valid);
}

TEST(PacketParserTest, IPv4NonInitialFragmentSkipsTransportParsing) {
    std::vector<uint8_t> frame = build_eth_header(static_cast<uint16_t>(EtherType::IPv4));

    RawIPv4Header ip{};
    ip.ver_ihl = 0x45;
    ip.total_length = htons(sizeof(RawIPv4Header) +
                            8); // Only 8 bytes of fragmented payload (shorter than TCP header)
    ip.flags_fragment = htons(0x0003); // Fragment offset = 3 * 8 = 24 bytes
    ip.protocol = static_cast<uint8_t>(Protocol::TCP);
    inet_pton(AF_INET, "10.0.0.1", &ip.src_ip);
    inet_pton(AF_INET, "10.0.0.2", &ip.dst_ip);
    frame.resize(frame.size() + sizeof(ip));
    std::memcpy(frame.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));
    frame.insert(frame.end(), 8, 0x55);

    ParsedPacket pkt = PacketParser::parse(frame, 14, 5000);
    EXPECT_TRUE(pkt.is_valid);
    EXPECT_TRUE(pkt.is_fragment);
    EXPECT_EQ(pkt.fragment_offset, 24);
    EXPECT_EQ(pkt.protocol, Protocol::TCP);
    EXPECT_EQ(pkt.src_port, 0);
    EXPECT_EQ(pkt.dst_port, 0);
    EXPECT_EQ(pkt.payload_len, 8);
}

TEST(PacketParserTest, InvalidLengthsEmptyUnsupportedAndTruncated) {
    // Empty buffer
    EXPECT_FALSE(PacketParser::parse(std::span<const uint8_t>{}, 1, 0).is_valid);

    // Truncated Ethernet header
    std::vector<uint8_t> short_frame = {0x00, 0x11, 0x22};
    ParsedPacket trunc_eth = PacketParser::parse(short_frame, 2, 0);
    EXPECT_FALSE(trunc_eth.is_valid);
    EXPECT_FALSE(trunc_eth.error_message.empty());

    // Unsupported link-layer type
    std::vector<uint8_t> eth_only = build_eth_header(static_cast<uint16_t>(EtherType::ARP));
    ParsedPacket bad_link = PacketParser::parse(eth_only, 3, 0, 101);
    EXPECT_FALSE(bad_link.is_valid);

    // Unsupported EtherType / protocol stays valid L2 frame with payload bounds
    std::vector<uint8_t> custom_l2 = build_eth_header(0x88CC); // LLDP
    custom_l2.insert(custom_l2.end(), 12, 0x01);
    ParsedPacket lldp = PacketParser::parse(custom_l2, 4, 0);
    EXPECT_TRUE(lldp.is_valid);
    EXPECT_EQ(lldp.payload_len, 12);

    // Invalid IPv4 total_length (> buffer)
    std::vector<uint8_t> bad_ip_len = build_eth_header(static_cast<uint16_t>(EtherType::IPv4));
    RawIPv4Header ip{};
    ip.ver_ihl = 0x45;
    ip.total_length = htons(500);
    bad_ip_len.resize(bad_ip_len.size() + sizeof(ip));
    std::memcpy(bad_ip_len.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));
    EXPECT_FALSE(PacketParser::parse(bad_ip_len, 5, 0).is_valid);

    // Invalid UDP length (< 8)
    std::vector<uint8_t> bad_udp = build_eth_header(static_cast<uint16_t>(EtherType::IPv4));
    ip.total_length = htons(sizeof(RawIPv4Header) + sizeof(RawUDPHeader));
    ip.protocol = static_cast<uint8_t>(Protocol::UDP);
    bad_udp.resize(bad_udp.size() + sizeof(ip));
    std::memcpy(bad_udp.data() + sizeof(RawEthernetHeader), &ip, sizeof(ip));
    RawUDPHeader udp{};
    udp.length = htons(4); // invalid < 8
    size_t uoff = bad_udp.size();
    bad_udp.resize(uoff + sizeof(udp));
    std::memcpy(bad_udp.data() + uoff, &udp, sizeof(udp));
    EXPECT_FALSE(PacketParser::parse(bad_udp, 6, 0).is_valid);
}

TEST(PacketParserTest, DeterministicRandomizedBufferFuzzing) {
    std::mt19937 rng(0x4E455447U); // Deterministic seed "NETG"
    std::uniform_int_distribution<size_t> len_dist(0, 160);
    std::uniform_int_distribution<uint16_t> byte_dist(0, 255);

    std::vector<uint8_t> buf;
    buf.reserve(160);

    constexpr size_t kIterations = 250000;
    size_t valid_count = 0;
    for (size_t i = 0; i < kIterations; ++i) {
        size_t len = len_dist(rng);
        buf.resize(len);
        for (size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<uint8_t>(byte_dist(rng));
        }
        // Periodically bias EtherType bytes to exercise IPv4/IPv6/VLAN paths deeply.
        if (len >= 14 && (i % 4 == 0)) {
            buf[12] = 0x08;
            buf[13] = 0x00;
        } else if (len >= 14 && (i % 4 == 1)) {
            buf[12] = 0x86;
            buf[13] = 0xDD;
        } else if (len >= 14 && (i % 4 == 2)) {
            buf[12] = 0x81;
            buf[13] = 0x00;
        }

        ParsedPacket pkt = PacketParser::parse(buf, i + 1, i * 10);
        if (pkt.is_valid) {
            ++valid_count;
            EXPECT_LE(pkt.payload_offset, len);
            EXPECT_LE(pkt.payload_len, len - pkt.payload_offset);
        } else {
            EXPECT_FALSE(pkt.error_message.empty());
        }
    }
    EXPECT_GT(kIterations - valid_count, 0U);
}