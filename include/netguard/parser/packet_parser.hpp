#pragma once

#include "netguard/core/packet.hpp"
#include <span>

namespace netguard {

class PacketParser {
public:
    static constexpr uint32_t kLinkTypeEthernet = 1; // DLT_EN10MB

    static ParsedPacket parse(const RawPacket& raw);
    static ParsedPacket parse(std::span<const uint8_t> bytes, uint64_t packet_id = 0,
                              uint64_t timestamp_us = 0, uint32_t link_type = kLinkTypeEthernet);

private:
    static bool parse_ethernet(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset);
    static bool parse_ipv4(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                           size_t& ip_end);
    static bool parse_ipv6(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                           size_t& ip_end);
    static bool parse_tcp(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                          size_t ip_end);
    static bool parse_udp(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                          size_t ip_end);
};

} // namespace netguard