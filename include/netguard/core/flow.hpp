#pragma once

#include "netguard/core/packet.hpp"
#include "netguard/core/types.hpp"
#include <algorithm>
#include <array>
#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <tuple>

namespace netguard {

inline void hash_combine(std::size_t& seed, std::size_t value) noexcept {
    seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
}

inline std::array<uint8_t, 16> parse_ip_bytes(const std::string& ip_str, bool& is_ipv6) noexcept {
    std::array<uint8_t, 16> bytes{};
    uint32_t v4 = 0;
    if (inet_pton(AF_INET, ip_str.c_str(), &v4) == 1) {
        std::memcpy(bytes.data(), &v4, 4);
        is_ipv6 = false;
        return bytes;
    }
    if (inet_pton(AF_INET6, ip_str.c_str(), bytes.data()) == 1) {
        is_ipv6 = true;
        return bytes;
    }
    is_ipv6 = false;
    return bytes;
}

inline std::string format_ip_bytes(const std::array<uint8_t, 16>& bytes, bool is_ipv6) {
    if (is_ipv6) {
        char buf[INET6_ADDRSTRLEN]{0};
        if (inet_ntop(AF_INET6, bytes.data(), buf, INET6_ADDRSTRLEN) != nullptr) {
            return std::string(buf);
        }
        return {};
    }
    char buf[INET_ADDRSTRLEN]{0};
    if (inet_ntop(AF_INET, bytes.data(), buf, INET_ADDRSTRLEN) != nullptr) {
        return std::string(buf);
    }
    return {};
}

/**
 * Bidirectional normalized 5-tuple flow key using fixed-size binary IP storage.
 *
 * Canonical ordering: endpoint A (src_ip_bytes, src_port) <= endpoint B (dst_ip_bytes, dst_port)
 * so both directions of a conversation map to a single FlowKey without heap allocations.
 */
struct FlowKey {
    std::array<uint8_t, 16> src_ip_bytes{};
    std::array<uint8_t, 16> dst_ip_bytes{};
    uint16_t src_port{0};
    uint16_t dst_port{0};
    Protocol protocol{Protocol::UNKNOWN};
    bool is_ipv6{false};

    static FlowKey from_packet(const ParsedPacket& pkt, bool* is_forward = nullptr) {
        std::array<uint8_t, 16> a_ip{};
        std::array<uint8_t, 16> b_ip{};
        bool a_v6 = pkt.is_ipv6;
        bool b_v6 = pkt.is_ipv6;

        if (pkt.has_binary_ips) {
            a_ip = pkt.src_ip_bytes;
            b_ip = pkt.dst_ip_bytes;
        } else {
            a_ip = parse_ip_bytes(pkt.src_ip, a_v6);
            b_ip = parse_ip_bytes(pkt.dst_ip, b_v6);
        }

        const bool v6 = a_v6 || b_v6;
        const auto ep_a = std::tie(a_ip, pkt.src_port);
        const auto ep_b = std::tie(b_ip, pkt.dst_port);

        FlowKey key;
        key.protocol = pkt.protocol;
        key.is_ipv6 = v6;
        if (ep_a <= ep_b) {
            key.src_ip_bytes = a_ip;
            key.dst_ip_bytes = b_ip;
            key.src_port = pkt.src_port;
            key.dst_port = pkt.dst_port;
            if (is_forward)
                *is_forward = true;
        } else {
            key.src_ip_bytes = b_ip;
            key.dst_ip_bytes = a_ip;
            key.src_port = pkt.dst_port;
            key.dst_port = pkt.src_port;
            if (is_forward)
                *is_forward = false;
        }
        return key;
    }

    std::string src_ip_str() const { return format_ip_bytes(src_ip_bytes, is_ipv6); }

    std::string dst_ip_str() const { return format_ip_bytes(dst_ip_bytes, is_ipv6); }

    bool operator==(const FlowKey& other) const noexcept {
        return is_ipv6 == other.is_ipv6 && protocol == other.protocol &&
               src_port == other.src_port && dst_port == other.dst_port &&
               src_ip_bytes == other.src_ip_bytes && dst_ip_bytes == other.dst_ip_bytes;
    }

    std::string to_string() const {
        return src_ip_str() + ":" + std::to_string(src_port) + " <-> " + dst_ip_str() + ":" +
               std::to_string(dst_port) + " [" + std::string(protocol_to_string(protocol)) + "]";
    }
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept {
        std::size_t seed = 0;
        const size_t addr_words =
            k.is_ipv6 ? 2 : 1; // 1x64-bit for IPv4 (4 bytes padded), 2x64-bit for IPv6
        uint64_t w0 = 0;
        uint64_t w1 = 0;
        std::memcpy(&w0, k.src_ip_bytes.data(), sizeof(uint64_t));
        hash_combine(seed, std::hash<uint64_t>{}(w0));
        if (addr_words == 2) {
            std::memcpy(&w1, k.src_ip_bytes.data() + 8, sizeof(uint64_t));
            hash_combine(seed, std::hash<uint64_t>{}(w1));
        }
        std::memcpy(&w0, k.dst_ip_bytes.data(), sizeof(uint64_t));
        hash_combine(seed, std::hash<uint64_t>{}(w0));
        if (addr_words == 2) {
            std::memcpy(&w1, k.dst_ip_bytes.data() + 8, sizeof(uint64_t));
            hash_combine(seed, std::hash<uint64_t>{}(w1));
        }
        const uint32_t ports = (static_cast<uint32_t>(k.src_port) << 16) | k.dst_port;
        hash_combine(seed, std::hash<uint32_t>{}(ports));
        hash_combine(seed, std::hash<uint16_t>{}((static_cast<uint16_t>(k.is_ipv6) << 8) |
                                                 static_cast<uint8_t>(k.protocol)));
        return seed;
    }
};

struct FlowMetrics {
    FlowKey key;
    uint64_t packet_count{0};
    uint64_t byte_count{0};
    uint64_t forward_packets{0};
    uint64_t forward_bytes{0};
    uint64_t reverse_packets{0};
    uint64_t reverse_bytes{0};
    uint64_t first_seen_us{0};
    uint64_t last_seen_us{0};
    uint32_t syn_count{0};
    uint32_t fin_count{0};
    uint32_t rst_count{0};

    void update(const ParsedPacket& pkt, bool is_forward = true) {
        if (packet_count == 0) {
            first_seen_us = pkt.timestamp_us;
            last_seen_us = pkt.timestamp_us;
        } else {
            first_seen_us = std::min(first_seen_us, pkt.timestamp_us);
            last_seen_us = std::max(last_seen_us, pkt.timestamp_us);
        }

        const uint64_t bytes = pkt.ip_total_len > 0 ? pkt.ip_total_len : pkt.payload_len;
        packet_count++;
        byte_count += bytes;

        if (is_forward) {
            forward_packets++;
            forward_bytes += bytes;
        } else {
            reverse_packets++;
            reverse_bytes += bytes;
        }

        if (pkt.protocol == Protocol::TCP) {
            if (pkt.tcp_flags.syn)
                syn_count++;
            if (pkt.tcp_flags.fin)
                fin_count++;
            if (pkt.tcp_flags.rst)
                rst_count++;
        }
    }

    double duration_seconds() const {
        if (last_seen_us <= first_seen_us)
            return 0.0;
        return (last_seen_us - first_seen_us) / 1000000.0;
    }

    double packets_per_second() const {
        double dur = duration_seconds();
        return dur > 0.0 ? packet_count / dur : packet_count;
    }

    double bytes_per_second() const {
        double dur = duration_seconds();
        return dur > 0.0 ? byte_count / dur : byte_count;
    }
};

} // namespace netguard