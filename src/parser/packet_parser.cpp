#include "netguard/parser/packet_parser.hpp"
#include "netguard/parser/headers.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cstring>

namespace netguard {

namespace {

template <typename T>
bool read_struct(std::span<const uint8_t> bytes, size_t offset, T& out) noexcept {
    if (offset > bytes.size() || (bytes.size() - offset) < sizeof(T)) {
        return false;
    }
    std::memcpy(&out, bytes.data() + offset, sizeof(T));
    return true;
}

bool read_be16(std::span<const uint8_t> bytes, size_t offset, uint16_t& out) noexcept {
    uint16_t raw = 0;
    if (!read_struct(bytes, offset, raw)) {
        return false;
    }
    out = ntohs(raw);
    return true;
}

bool is_vlan_ethertype(EtherType et) noexcept {
    return et == EtherType::VLAN || et == EtherType::VLAN_QINQ;
}

bool is_ipv6_extension_header(uint8_t next_hdr) noexcept {
    return next_hdr == 0 ||  // Hop-by-Hop Options
           next_hdr == 43 || // Routing
           next_hdr == 44 || // Fragment
           next_hdr == 50 || // ESP
           next_hdr == 51 || // AH
           next_hdr == 59 || // No Next Header
           next_hdr == 60 || // Destination Options
           next_hdr == 135;  // Mobility
}

} // namespace

ParsedPacket PacketParser::parse(const RawPacket& raw) {
    return parse(std::span<const uint8_t>(raw.payload.data(), raw.payload.size()), raw.packet_id,
                 raw.timestamp_us, raw.link_type);
}

ParsedPacket PacketParser::parse(std::span<const uint8_t> bytes, uint64_t packet_id,
                                 uint64_t timestamp_us, uint32_t link_type) {
    ParsedPacket pkt;
    pkt.packet_id = packet_id;
    pkt.timestamp_us = timestamp_us;

    if (link_type != kLinkTypeEthernet) {
        pkt.is_valid = false;
        pkt.error_message = "Unsupported link-layer type: " + std::to_string(link_type);
        return pkt;
    }

    if (bytes.size() < sizeof(RawEthernetHeader)) {
        pkt.is_valid = false;
        pkt.error_message = "Frame shorter than Ethernet header";
        return pkt;
    }

    size_t offset = 0;
    if (!parse_ethernet(bytes, pkt, offset)) {
        return pkt;
    }

    size_t ip_end = bytes.size();
    if (pkt.ethertype == EtherType::IPv4) {
        if (!parse_ipv4(bytes, pkt, offset, ip_end)) {
            return pkt;
        }
    } else if (pkt.ethertype == EtherType::IPv6) {
        if (!parse_ipv6(bytes, pkt, offset, ip_end)) {
            return pkt;
        }
    } else {
        // Non-IP frame (e.g., ARP)
        pkt.payload_offset = offset;
        pkt.payload_len = (bytes.size() > offset) ? (bytes.size() - offset) : 0;
        return pkt;
    }

    // Non-initial IP fragments and encrypted/no-next-header payloads have no transport header here.
    if ((pkt.is_fragment && pkt.fragment_offset > 0) || pkt.protocol == Protocol::ESP ||
        pkt.protocol == Protocol::IPv6_NoNxt) {
        pkt.payload_offset = offset;
        pkt.payload_len = (ip_end > offset) ? (ip_end - offset) : 0;
        return pkt;
    }

    // Transport layer parsing
    if (pkt.protocol == Protocol::TCP) {
        parse_tcp(bytes, pkt, offset, ip_end);
    } else if (pkt.protocol == Protocol::UDP) {
        parse_udp(bytes, pkt, offset, ip_end);
    } else {
        pkt.payload_offset = offset;
        pkt.payload_len = (ip_end > offset) ? (ip_end - offset) : 0;
    }

    return pkt;
}

bool PacketParser::parse_ethernet(std::span<const uint8_t> bytes, ParsedPacket& pkt,
                                  size_t& offset) {
    RawEthernetHeader eth{};
    if (!read_struct(bytes, offset, eth)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated Ethernet header";
        return false;
    }

    std::memcpy(pkt.dst_mac.bytes, eth.dst_mac, 6);
    std::memcpy(pkt.src_mac.bytes, eth.src_mac, 6);
    pkt.ethertype = static_cast<EtherType>(ntohs(eth.ethertype));
    offset += sizeof(RawEthernetHeader);

    // Support single or stacked VLAN tags (802.1Q / 802.1ad Q-in-Q) with a strict bound.
    constexpr int kMaxVlanTags = 8;
    int vlan_depth = 0;
    while (is_vlan_ethertype(pkt.ethertype)) {
        if (++vlan_depth > kMaxVlanTags) {
            pkt.is_valid = false;
            pkt.error_message = "Excessive stacked VLAN tags";
            return false;
        }
        uint16_t encapsulated_proto = 0;
        if (offset > bytes.size() || (bytes.size() - offset) < 4 ||
            !read_be16(bytes, offset + 2, encapsulated_proto)) {
            pkt.is_valid = false;
            pkt.error_message = "Truncated VLAN header";
            return false;
        }
        pkt.ethertype = static_cast<EtherType>(encapsulated_proto);
        offset += 4;
    }

    return true;
}

bool PacketParser::parse_ipv4(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                              size_t& ip_end) {
    RawIPv4Header ip{};
    if (!read_struct(bytes, offset, ip)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated IPv4 header";
        return false;
    }

    if (ip.version() != 4) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid IPv4 version field";
        return false;
    }

    uint8_t ihl_bytes = ip.header_length_bytes();
    if (ihl_bytes < 20 || (bytes.size() - offset) < ihl_bytes) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid IPv4 header length (IHL)";
        return false;
    }

    uint16_t total_len = ntohs(ip.total_length);
    if (total_len < ihl_bytes || (bytes.size() - offset) < total_len) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid or truncated IPv4 total length";
        return false;
    }

    ip_end = offset + total_len;

    const uint16_t flags_frag = ntohs(ip.flags_fragment);
    const uint16_t frag_off_bytes = static_cast<uint16_t>((flags_frag & 0x1FFFU) * 8U);
    const bool more_frags = (flags_frag & 0x2000U) != 0;

    pkt.is_ipv6 = false;
    pkt.is_fragment = more_frags || (frag_off_bytes > 0);
    pkt.fragment_offset = frag_off_bytes;
    pkt.ttl = ip.ttl;
    pkt.ip_id = ntohs(ip.id);
    pkt.ip_total_len = total_len;
    pkt.protocol = static_cast<Protocol>(ip.protocol);

    char src_buf[INET_ADDRSTRLEN]{0};
    char dst_buf[INET_ADDRSTRLEN]{0};
    inet_ntop(AF_INET, &(ip.src_ip), src_buf, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip.dst_ip), dst_buf, INET_ADDRSTRLEN);

    pkt.src_ip = src_buf;
    pkt.dst_ip = dst_buf;
    pkt.src_ip_bytes.fill(0);
    pkt.dst_ip_bytes.fill(0);
    std::memcpy(pkt.src_ip_bytes.data(), &(ip.src_ip), 4);
    std::memcpy(pkt.dst_ip_bytes.data(), &(ip.dst_ip), 4);
    pkt.has_binary_ips = true;

    offset += ihl_bytes;
    return true;
}

bool PacketParser::parse_ipv6(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                              size_t& ip_end) {
    RawIPv6Header ip6{};
    if (!read_struct(bytes, offset, ip6)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated IPv6 header";
        return false;
    }

    const uint8_t version = static_cast<uint8_t>((ntohl(ip6.v_tc_fl) >> 28) & 0x0FU);
    if (version != 6) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid IPv6 version field";
        return false;
    }

    const uint16_t payload_len = ntohs(ip6.payload_length);
    const size_t after_base = offset + sizeof(RawIPv6Header);
    if ((bytes.size() - after_base) < payload_len) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated IPv6 payload";
        return false;
    }

    ip_end = after_base + payload_len;

    pkt.is_ipv6 = true;
    pkt.ttl = ip6.hop_limit;
    pkt.ip_total_len =
        static_cast<uint16_t>(std::min<size_t>(sizeof(RawIPv6Header) + payload_len, 65535U));

    char src_buf[INET6_ADDRSTRLEN]{0};
    char dst_buf[INET6_ADDRSTRLEN]{0};
    inet_ntop(AF_INET6, ip6.src_ip, src_buf, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, ip6.dst_ip, dst_buf, INET6_ADDRSTRLEN);

    pkt.src_ip = src_buf;
    pkt.dst_ip = dst_buf;
    std::memcpy(pkt.src_ip_bytes.data(), ip6.src_ip, 16);
    std::memcpy(pkt.dst_ip_bytes.data(), ip6.dst_ip, 16);
    pkt.has_binary_ips = true;

    offset = after_base;
    uint8_t next_hdr = ip6.next_header;

    constexpr int kMaxIPv6ExtHeaders = 16;
    int ext_count = 0;
    while (is_ipv6_extension_header(next_hdr)) {
        if (next_hdr == 50 || next_hdr == 59) {
            // ESP (encrypted) or No Next Header: stop traversal cleanly.
            break;
        }
        if (++ext_count > kMaxIPv6ExtHeaders) {
            pkt.is_valid = false;
            pkt.error_message = "Excessive IPv6 extension headers";
            return false;
        }

        if (next_hdr == 44) {
            // IPv6 Fragment extension header (fixed 8 bytes)
            if ((ip_end - offset) < 8) {
                pkt.is_valid = false;
                pkt.error_message = "Truncated IPv6 fragment header";
                return false;
            }
            const uint8_t following_hdr = bytes[offset];
            uint16_t frag_field = 0;
            read_be16(bytes, offset + 2, frag_field);
            const uint16_t frag_off_bytes =
                static_cast<uint16_t>(((frag_field >> 3) & 0x1FFFU) * 8U);
            const bool more_frags = (frag_field & 0x0001U) != 0;

            pkt.is_fragment = pkt.is_fragment || more_frags || (frag_off_bytes > 0);
            pkt.fragment_offset = frag_off_bytes;
            offset += 8;
            next_hdr = following_hdr;

            if (frag_off_bytes > 0) {
                // Non-initial fragment does not carry a transport header.
                break;
            }
        } else if (next_hdr == 51) {
            // Authentication Header (AH): length in 32-bit words minus 2
            if ((ip_end - offset) < 2) {
                pkt.is_valid = false;
                pkt.error_message = "Truncated IPv6 AH header";
                return false;
            }
            const uint8_t following_hdr = bytes[offset];
            const size_t ext_len = (static_cast<size_t>(bytes[offset + 1]) + 2U) * 4U;
            if (ext_len < 8 || (ip_end - offset) < ext_len) {
                pkt.is_valid = false;
                pkt.error_message = "Invalid IPv6 AH header length";
                return false;
            }
            offset += ext_len;
            next_hdr = following_hdr;
        } else {
            // Hop-by-Hop (0), Routing (43), Destination Options (60), Mobility (135)
            if ((ip_end - offset) < 2) {
                pkt.is_valid = false;
                pkt.error_message = "Truncated IPv6 extension header";
                return false;
            }
            const uint8_t following_hdr = bytes[offset];
            const size_t ext_len = (static_cast<size_t>(bytes[offset + 1]) + 1U) * 8U;
            if ((ip_end - offset) < ext_len) {
                pkt.is_valid = false;
                pkt.error_message = "Invalid IPv6 extension header length";
                return false;
            }
            offset += ext_len;
            next_hdr = following_hdr;
        }
    }

    pkt.protocol = static_cast<Protocol>(next_hdr);
    return true;
}

bool PacketParser::parse_tcp(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                             size_t ip_end) {
    if (offset > ip_end || (ip_end - offset) < sizeof(RawTCPHeader)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated TCP header";
        return false;
    }

    RawTCPHeader tcp{};
    if (!read_struct(bytes, offset, tcp)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated TCP header";
        return false;
    }

    uint8_t tcp_len = tcp.header_length_bytes();
    if (tcp_len < 20 || (ip_end - offset) < tcp_len) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid TCP data offset";
        return false;
    }

    pkt.src_port = ntohs(tcp.src_port);
    pkt.dst_port = ntohs(tcp.dst_port);
    pkt.seq_num = ntohl(tcp.seq_num);
    pkt.ack_num = ntohl(tcp.ack_num);
    pkt.window_size = ntohs(tcp.window_size);
    pkt.tcp_flags = TCPFlags::from_byte(tcp.flags);

    offset += tcp_len;
    pkt.payload_offset = offset;
    pkt.payload_len = (ip_end > offset) ? (ip_end - offset) : 0;
    return true;
}

bool PacketParser::parse_udp(std::span<const uint8_t> bytes, ParsedPacket& pkt, size_t& offset,
                             size_t ip_end) {
    if (offset > ip_end || (ip_end - offset) < sizeof(RawUDPHeader)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated UDP header";
        return false;
    }

    RawUDPHeader udp{};
    if (!read_struct(bytes, offset, udp)) {
        pkt.is_valid = false;
        pkt.error_message = "Truncated UDP header";
        return false;
    }

    const uint16_t udp_len = ntohs(udp.length);
    if (udp_len < sizeof(RawUDPHeader) || (ip_end - offset) < udp_len) {
        pkt.is_valid = false;
        pkt.error_message = "Invalid UDP length";
        return false;
    }

    pkt.src_port = ntohs(udp.src_port);
    pkt.dst_port = ntohs(udp.dst_port);

    offset += sizeof(RawUDPHeader);
    pkt.payload_offset = offset;
    pkt.payload_len = udp_len - sizeof(RawUDPHeader);
    return true;
}

} // namespace netguard