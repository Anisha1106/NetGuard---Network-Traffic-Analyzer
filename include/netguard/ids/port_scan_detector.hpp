#pragma once

#include "netguard/ids/detector.hpp"
#include <array>
#include <deque>
#include <shared_mutex>
#include <string>
#include <unordered_map>

namespace netguard {

/**
 * Detects port scans per source IP over a sliding time window.
 *
 * Semantics:
 * - Tracks distinct (dst_ip, dst_port) endpoints contacted by each src_ip over
 *   TCP or UDP within [ref_time - port_scan_window_us, ref_time].
 * - Triggers PORT_SCAN when distinct (dst_ip, dst_port) targets >= port_scan_threshold_ports.
 * - Suppresses repeat alerts for the same src_ip until port_scan_window_us has elapsed
 *   past last_alert_time_us (out-of-order timestamps <= last_alert_time_us stay suppressed).
 *
 * Concurrency:
 * - State is sharded across 64 cache-line-aligned partitions keyed by src_ip hash.
 * - Each inspect() acquires only a single shard mutex; periodic_check() and reset()
 *   visit shards sequentially without ever holding multiple shard locks at once.
 *
 * Complexity (per inspect call, excluding hash collisions):
 * - Time: Amortized O(1) for monotonic timestamps (push_back + pop_front on deque,
 *   O(1) map updates). Out-of-order timestamps scan backward in the deque.
 * - Space: O(S + E) across S active source IPs and E events in active windows.
 */
class PortScanDetector : public IDetector {
public:
    static constexpr size_t kNumShards = 64;

    explicit PortScanDetector(const RuleConfig& config,
                              std::shared_ptr<AlertIdGenerator> id_gen = nullptr);

    void inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) override;
    void periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) override;
    void reset() override;
    void set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) override;
    size_t tracked_source_count() const;

private:
    struct TargetKey {
        std::string dst_ip;
        uint16_t dst_port{0};

        bool operator==(const TargetKey& other) const noexcept {
            return dst_port == other.dst_port && dst_ip == other.dst_ip;
        }
    };

    struct TargetKeyHash {
        std::size_t operator()(const TargetKey& k) const noexcept {
            std::size_t seed = std::hash<std::string>{}(k.dst_ip);
            seed ^= std::hash<uint16_t>{}(k.dst_port) + 0x9e3779b97f4a7c15ULL + (seed << 6) +
                    (seed >> 2);
            return seed;
        }
    };

    struct TargetEvent {
        TargetKey target;
        uint64_t timestamp_us{0};
    };

    struct SrcRecord {
        std::deque<TargetEvent> window;
        std::unordered_map<TargetKey, size_t, TargetKeyHash> target_counts;
        uint64_t max_timestamp_us{0};
        bool alert_fired{false};
        uint64_t last_alert_time_us{0};
    };

    struct alignas(64) Shard {
        std::unordered_map<std::string, SrcRecord> records;
        mutable std::shared_mutex mutex;
    };

    static size_t shard_index(const std::string& src_ip) noexcept {
        return std::hash<std::string>{}(src_ip) & (kNumShards - 1);
    }

    static void expire_record(SrcRecord& rec, uint64_t window_start);

    RuleConfig config_;
    std::array<Shard, kNumShards> shards_;
    std::shared_ptr<AlertIdGenerator> id_gen_;
    std::atomic<AlertIdGenerator*> id_gen_ptr_{nullptr};
};

} // namespace netguard
