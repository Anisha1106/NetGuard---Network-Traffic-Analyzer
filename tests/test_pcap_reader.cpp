#include <gtest/gtest.h>
#include "netguard/parser/pcap_reader.hpp"
#include "netguard/parser/headers.hpp"
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <vector>

using namespace netguard;

namespace {

std::string temp_pcap_path(const std::string& name) {
    return (std::filesystem::temp_directory_path() / name).string();
}

struct ScopedFileRemover {
    std::string path;
    ~ScopedFileRemover() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

uint32_t bswap32_local(uint32_t x) {
    return ((x >> 24) & 0xffU) | ((x >> 8) & 0xff00U) | ((x << 8) & 0xff0000U) |
           ((x << 24) & 0xff000000U);
}

uint16_t bswap16_local(uint16_t x) {
    return static_cast<uint16_t>((x >> 8) | (x << 8));
}

} // namespace

TEST(PCAPReaderTest, ValidMicrosecondAndNanosecondPCAP) {
    const std::string path = temp_pcap_path("netguard_test_valid.pcap");
    ScopedFileRemover guard{path};

    {
        std::ofstream out(path, std::ios::binary);
        RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));

        std::vector<uint8_t> pkt1(20, 0xAA);
        RawPCAPRecordHeader r1{1000, 250, 20, 20};
        out.write(reinterpret_cast<const char*>(&r1), sizeof(r1));
        out.write(reinterpret_cast<const char*>(pkt1.data()), pkt1.size());

        std::vector<uint8_t> pkt2(32, 0xBB);
        RawPCAPRecordHeader r2{1001, 500, 32, 64};
        out.write(reinterpret_cast<const char*>(&r2), sizeof(r2));
        out.write(reinterpret_cast<const char*>(pkt2.data()), pkt2.size());
    }

    PCAPReader reader(path);
    ASSERT_TRUE(reader.open());
    EXPECT_TRUE(reader.is_open());
    EXPECT_FALSE(reader.is_nanosecond());
    EXPECT_EQ(reader.snaplen(), 65535U);
    EXPECT_EQ(reader.link_type(), 1U);

    auto packets = reader.read_all();
    ASSERT_EQ(packets.size(), 2U);
    EXPECT_EQ(packets[0].packet_id, 1U);
    EXPECT_EQ(packets[0].timestamp_us, 1000ULL * 1000000ULL + 250ULL);
    EXPECT_EQ(packets[0].captured_len, 20U);
    EXPECT_EQ(packets[0].original_len, 20U);
    EXPECT_EQ(packets[0].link_type, 1U);
    EXPECT_EQ(packets[1].packet_id, 2U);
    EXPECT_EQ(packets[1].captured_len, 32U);
    EXPECT_EQ(packets[1].original_len, 64U);

    // Byteswapped nanosecond magic (0x4dc3b2a1)
    {
        std::ofstream out(path, std::ios::binary);
        RawPCAPHeader hdr{};
        hdr.magic_number = 0x4dc3b2a1;
        hdr.version_major = bswap16_local(2);
        hdr.version_minor = bswap16_local(4);
        hdr.snaplen = bswap32_local(262144);
        hdr.network = bswap32_local(1);
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));

        RawPCAPRecordHeader rec{};
        rec.ts_sec = bswap32_local(42);
        rec.ts_usec = bswap32_local(123456000); // 123,456 us in ns
        rec.incl_len = bswap32_local(14);
        rec.orig_len = bswap32_local(14);
        std::vector<uint8_t> data(14, 0x11);
        out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
        out.write(reinterpret_cast<const char*>(data.data()), data.size());
    }

    ASSERT_TRUE(reader.open());
    EXPECT_TRUE(reader.is_nanosecond());
    EXPECT_EQ(reader.snaplen(), 262144U);
    RawPacket pkt;
    ASSERT_TRUE(reader.read_next_packet(pkt));
    EXPECT_EQ(pkt.timestamp_us, 42ULL * 1000000ULL + 123456ULL);
    EXPECT_FALSE(reader.read_next_packet(pkt));
}

TEST(PCAPReaderTest, EmptyPCAPHasZeroPackets) {
    const std::string path = temp_pcap_path("netguard_test_empty.pcap");
    ScopedFileRemover guard{path};

    {
        std::ofstream out(path, std::ios::binary);
        RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
        out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    }

    PCAPReader reader(path);
    ASSERT_TRUE(reader.open());
    EXPECT_TRUE(reader.read_all().empty());
}

TEST(PCAPReaderTest, InvalidMagicTruncatedHeadersAndMissingFile) {
    // Non-existent file
    PCAPReader missing("/nonexistent/path/does_not_exist_netguard.pcap");
    EXPECT_FALSE(missing.open());
    EXPECT_FALSE(missing.is_open());

    // Invalid magic
    {
        const std::string path = temp_pcap_path("netguard_test_bad_magic.pcap");
        ScopedFileRemover guard{path};
        {
            std::ofstream out(path, std::ios::binary);
            RawPCAPHeader hdr{0xDEADBEEF, 2, 4, 0, 0, 65535, 1};
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
        }
        PCAPReader reader(path);
        EXPECT_FALSE(reader.open());
    }

    // Truncated global header
    {
        const std::string path = temp_pcap_path("netguard_test_trunc_global.pcap");
        ScopedFileRemover guard{path};
        {
            std::ofstream out(path, std::ios::binary);
            const uint8_t bytes[10] = {0};
            out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
        }
        PCAPReader reader(path);
        EXPECT_FALSE(reader.open());
    }

    // Truncated packet record header
    {
        const std::string path = temp_pcap_path("netguard_test_trunc_rec_hdr.pcap");
        ScopedFileRemover guard{path};
        {
            std::ofstream out(path, std::ios::binary);
            RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
            const uint8_t partial[8] = {0};
            out.write(reinterpret_cast<const char*>(partial), sizeof(partial));
        }
        PCAPReader reader(path);
        ASSERT_TRUE(reader.open());
        RawPacket pkt;
        EXPECT_FALSE(reader.read_next_packet(pkt));
    }

    // Truncated packet payload
    {
        const std::string path = temp_pcap_path("netguard_test_trunc_payload.pcap");
        ScopedFileRemover guard{path};
        {
            std::ofstream out(path, std::ios::binary);
            RawPCAPHeader hdr{0xa1b2c3d4, 2, 4, 0, 0, 65535, 1};
            out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
            RawPCAPRecordHeader rec{1, 0, 100, 100};
            out.write(reinterpret_cast<const char*>(&rec), sizeof(rec));
            const uint8_t partial[20] = {0};
            out.write(reinterpret_cast<const char*>(partial), sizeof(partial));
        }
        PCAPReader reader(path);
        ASSERT_TRUE(reader.open());
        RawPacket pkt;
        EXPECT_FALSE(reader.read_next_packet(pkt));
    }
}
