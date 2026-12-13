#include "netguard/pipeline/flow_tracker.hpp"
#include <algorithm>

namespace netguard {

void FlowTracker::update_flow(const ParsedPacket& pkt) {
    if (!pkt.is_valid || pkt.ethertype == EtherType::UNKNOWN) {
        return;
    }

    bool is_forward = true;
    FlowKey key = FlowKey::from_packet(pkt, &is_forward);
    Shard& shard = shards_[shard_index(key)];

    std::unique_lock lock(shard.mutex);
    auto [it, inserted] = shard.flows.try_emplace(key, FlowMetrics{key});
    (void)inserted;
    it->second.update(pkt, is_forward);
}

size_t FlowTracker::active_flow_count() const {
    size_t total = 0;
    for (const auto& shard : shards_) {
        std::shared_lock lock(shard.mutex);
        total += shard.flows.size();
    }
    return total;
}

std::vector<FlowMetrics> FlowTracker::get_active_flows() const {
    std::vector<FlowMetrics> result;
    for (const auto& shard : shards_) {
        std::shared_lock lock(shard.mutex);
        for (const auto& [key, metrics] : shard.flows) {
            result.push_back(metrics);
        }
    }
    return result;
}

std::vector<FlowMetrics> FlowTracker::get_top_talkers(size_t top_n) const {
    auto flows = get_active_flows();
    std::sort(flows.begin(), flows.end(), [](const FlowMetrics& a, const FlowMetrics& b) {
        return a.byte_count > b.byte_count;
    });
    if (flows.size() > top_n) {
        flows.resize(top_n);
    }
    return flows;
}

size_t FlowTracker::cleanup_idle_flows(uint64_t current_time_us, uint64_t idle_timeout_us) {
    size_t removed = 0;
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        for (auto it = shard.flows.begin(); it != shard.flows.end();) {
            if (current_time_us > it->second.last_seen_us &&
                (current_time_us - it->second.last_seen_us) > idle_timeout_us) {
                it = shard.flows.erase(it);
                removed++;
            } else {
                ++it;
            }
        }
    }
    return removed;
}

void FlowTracker::reset() {
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        shard.flows.clear();
    }
}

} // namespace netguard