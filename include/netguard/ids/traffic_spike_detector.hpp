#pragma once

#include "netguard/ids/detector.hpp"
#include <array>
#include <atomic>
#include <deque>
#include <shared_mutex>
#include <unordered_map>

namespace netguard {

class TrafficSpikeDetector : public IDetector {
public:
    static constexpr size_t kNumShards = 64;

    explicit TrafficSpikeDetector(const RuleConfig& config,
                                  std::shared_ptr<AlertIdGenerator> id_gen = nullptr);

    void inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) override;
    void periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) override;
    void reset() override;
    void set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) override;
    size_t tracked_source_count() const;

private:
    struct PacketEntry {
        uint64_t timestamp_us{0};
        size_t bytes{0};
    };

    struct IpTraffic {
        std::deque<PacketEntry> entries;
        uint64_t total_bytes{0};
        uint64_t max_timestamp_us{0};
        bool alert_fired{false};
        uint64_t last_alert_time_us{0};
    };

    struct alignas(64) Shard {
        std::unordered_map<std::string, IpTraffic> traffic;
        mutable std::shared_mutex mutex;
    };

    static size_t shard_index(const std::string& src_ip) noexcept {
        return std::hash<std::string>{}(src_ip) & (kNumShards - 1);
    }

    RuleConfig config_;
    std::array<Shard, kNumShards> shards_;
    std::shared_ptr<AlertIdGenerator> id_gen_;
    std::atomic<AlertIdGenerator*> id_gen_ptr_{nullptr};
};

} // namespace netguard
