#include "netguard/ids/connection_spike_detector.hpp"
#include <algorithm>
#include <sstream>

namespace netguard {

ConnectionSpikeDetector::ConnectionSpikeDetector(const RuleConfig& config,
                                                 std::shared_ptr<AlertIdGenerator> id_gen)
    : config_(config), id_gen_(id_gen ? std::move(id_gen) : AlertIdGenerator::default_instance()),
      id_gen_ptr_(id_gen_.get()) {}

void ConnectionSpikeDetector::inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) {
    if (!config_.enable_connection_spike_detection || !pkt.is_valid || pkt.src_ip.empty()) {
        return;
    }

    if (pkt.protocol != Protocol::TCP || !pkt.tcp_flags.is_syn_only()) {
        return;
    }

    Shard& shard = shards_[shard_index(pkt.src_ip)];
    std::unique_lock lock(shard.mutex);
    auto& state = shard.syn_states[pkt.src_ip];

    uint64_t ref_time = std::max(state.max_timestamp_us, pkt.timestamp_us);
    state.max_timestamp_us = ref_time;
    uint64_t window_start = compute_window_start(ref_time, config_.connection_spike_window_us);

    expire_before(state.syns, window_start, [](const SynTimestamp&) {});

    if (pkt.timestamp_us < window_start) {
        return;
    }

    insert_sorted_by_timestamp(state.syns, SynTimestamp{pkt.timestamp_us});

    if (state.syns.size() >= config_.connection_spike_syn_per_sec) {
        if (should_fire_alert(pkt.timestamp_us, state.alert_fired, state.last_alert_time_us,
                              config_.connection_spike_window_us)) {
            state.alert_fired = true;
            state.last_alert_time_us = pkt.timestamp_us;

            Alert alert;
            alert.alert_id = id_gen_ptr_.load(std::memory_order_acquire)->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::HIGH;
            alert.type = AlertType::BRUTE_FORCE_ATTEMPT;
            alert.rule_name = "SYN Connection Flood / Rapid Attempts";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = pkt.protocol;

            std::ostringstream ss;
            ss << "Source IP " << pkt.src_ip << " initiated " << state.syns.size()
               << " TCP SYN packets in " << (config_.connection_spike_window_us / 1000000.0)
               << " second window (Threshold: " << config_.connection_spike_syn_per_sec << ").";
            alert.description = ss.str();
            alert.metric_value = static_cast<double>(state.syns.size());
            alert.threshold_value = static_cast<double>(config_.connection_spike_syn_per_sec);

            alerts.push_back(std::move(alert));
        }
    }
}

void ConnectionSpikeDetector::periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) {
    (void)alerts;
    uint64_t window_start =
        compute_window_start(current_time_us, config_.connection_spike_window_us);
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        for (auto it = shard.syn_states.begin(); it != shard.syn_states.end();) {
            auto& state = it->second;
            expire_before(state.syns, window_start, [](const SynTimestamp&) {});
            bool cooldown_expired =
                !state.alert_fired ||
                (current_time_us > state.last_alert_time_us &&
                 (current_time_us - state.last_alert_time_us) > config_.connection_spike_window_us);
            if (state.syns.empty() && cooldown_expired) {
                it = shard.syn_states.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void ConnectionSpikeDetector::reset() {
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        shard.syn_states.clear();
    }
}

void ConnectionSpikeDetector::set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) {
    if (!generator)
        return;
    id_gen_ = std::move(generator);
    id_gen_ptr_.store(id_gen_.get(), std::memory_order_release);
}

size_t ConnectionSpikeDetector::tracked_source_count() const {
    size_t total = 0;
    for (const auto& shard : shards_) {
        std::shared_lock lock(shard.mutex);
        total += shard.syn_states.size();
    }
    return total;
}

} // namespace netguard