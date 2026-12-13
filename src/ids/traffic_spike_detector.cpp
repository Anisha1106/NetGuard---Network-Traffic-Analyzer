#include "netguard/ids/traffic_spike_detector.hpp"
#include <algorithm>
#include <sstream>

namespace netguard {

TrafficSpikeDetector::TrafficSpikeDetector(const RuleConfig& config,
                                           std::shared_ptr<AlertIdGenerator> id_gen)
    : config_(config), id_gen_(id_gen ? std::move(id_gen) : AlertIdGenerator::default_instance()),
      id_gen_ptr_(id_gen_.get()) {}

void TrafficSpikeDetector::inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) {
    if (!config_.enable_traffic_spike_detection || !pkt.is_valid || pkt.src_ip.empty()) {
        return;
    }

    size_t pkt_bytes = pkt.ip_total_len > 0 ? pkt.ip_total_len : pkt.payload_len;
    Shard& shard = shards_[shard_index(pkt.src_ip)];
    std::unique_lock lock(shard.mutex);
    auto& node = shard.traffic[pkt.src_ip];

    uint64_t ref_time = std::max(node.max_timestamp_us, pkt.timestamp_us);
    node.max_timestamp_us = ref_time;
    uint64_t window_start = compute_window_start(ref_time, config_.traffic_spike_window_us);

    expire_before(node.entries, window_start,
                  [&node](const PacketEntry& pe) { node.total_bytes -= pe.bytes; });

    if (pkt.timestamp_us < window_start) {
        return;
    }

    node.total_bytes += pkt_bytes;
    insert_sorted_by_timestamp(node.entries, PacketEntry{pkt.timestamp_us, pkt_bytes});

    if (node.total_bytes >= config_.traffic_spike_bytes_per_sec) {
        if (should_fire_alert(pkt.timestamp_us, node.alert_fired, node.last_alert_time_us,
                              config_.traffic_spike_window_us)) {
            node.alert_fired = true;
            node.last_alert_time_us = pkt.timestamp_us;

            Alert alert;
            alert.alert_id = id_gen_ptr_.load(std::memory_order_acquire)->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::MEDIUM;
            alert.type = AlertType::TRAFFIC_SPIKE;
            alert.rule_name = "Traffic Volumetric Spike";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.protocol = pkt.protocol;

            std::ostringstream ss;
            ss << "Source IP " << pkt.src_ip << " generated " << node.total_bytes
               << " bytes within " << (config_.traffic_spike_window_us / 1000000.0)
               << " second window (Threshold: " << config_.traffic_spike_bytes_per_sec
               << " bytes/sec).";
            alert.description = ss.str();
            alert.metric_value = static_cast<double>(node.total_bytes);
            alert.threshold_value = static_cast<double>(config_.traffic_spike_bytes_per_sec);

            alerts.push_back(std::move(alert));
        }
    }
}

void TrafficSpikeDetector::periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) {
    (void)alerts;
    uint64_t window_start = compute_window_start(current_time_us, config_.traffic_spike_window_us);
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        for (auto it = shard.traffic.begin(); it != shard.traffic.end();) {
            auto& node = it->second;
            expire_before(node.entries, window_start,
                          [&node](const PacketEntry& pe) { node.total_bytes -= pe.bytes; });
            bool cooldown_expired =
                !node.alert_fired ||
                (current_time_us > node.last_alert_time_us &&
                 (current_time_us - node.last_alert_time_us) > config_.traffic_spike_window_us);
            if (node.entries.empty() && cooldown_expired) {
                it = shard.traffic.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void TrafficSpikeDetector::reset() {
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        shard.traffic.clear();
    }
}

void TrafficSpikeDetector::set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) {
    if (!generator)
        return;
    id_gen_ = std::move(generator);
    id_gen_ptr_.store(id_gen_.get(), std::memory_order_release);
}

size_t TrafficSpikeDetector::tracked_source_count() const {
    size_t total = 0;
    for (const auto& shard : shards_) {
        std::shared_lock lock(shard.mutex);
        total += shard.traffic.size();
    }
    return total;
}

} // namespace netguard