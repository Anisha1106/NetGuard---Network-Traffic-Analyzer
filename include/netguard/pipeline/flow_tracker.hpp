#pragma once

#include "netguard/core/flow.hpp"
#include "netguard/core/packet.hpp"
#include <array>
#include <shared_mutex>
#include <unordered_map>
#include <vector>

namespace netguard {

/**
 * Thread-safe flow table partitioned into fixed hash-based shards.
 *
 * Lock ordering:
 * - update_flow() acquires exactly one shard mutex at a time.
 * - Cross-shard operations (active_flow_count, get_active_flows,
 *   cleanup_idle_flows, reset) iterate shards 0..kNumShards-1, locking at most
 *   one shard at a time, eliminating cross-shard deadlock risk.
 */
class FlowTracker {
public:
    static constexpr size_t kNumShards = 64;

    FlowTracker() = default;

    void update_flow(const ParsedPacket& pkt);

    size_t active_flow_count() const;
    std::vector<FlowMetrics> get_active_flows() const;
    std::vector<FlowMetrics> get_top_talkers(size_t top_n = 10) const;

    size_t cleanup_idle_flows(uint64_t current_time_us, uint64_t idle_timeout_us);
    void reset();

private:
    struct alignas(64) Shard {
        std::unordered_map<FlowKey, FlowMetrics, FlowKeyHash> flows;
        mutable std::shared_mutex mutex;
    };

    static size_t shard_index(const FlowKey& key) noexcept {
        return FlowKeyHash{}(key) & (kNumShards - 1);
    }

    std::array<Shard, kNumShards> shards_;
};

} // namespace netguard
