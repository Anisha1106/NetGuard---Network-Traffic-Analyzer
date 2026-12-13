#include "netguard/ids/port_scan_detector.hpp"
#include <algorithm>
#include <sstream>

namespace netguard {

PortScanDetector::PortScanDetector(const RuleConfig& config,
                                   std::shared_ptr<AlertIdGenerator> id_gen)
    : config_(config), id_gen_(id_gen ? std::move(id_gen) : AlertIdGenerator::default_instance()),
      id_gen_ptr_(id_gen_.get()) {}

void PortScanDetector::expire_record(SrcRecord& rec, uint64_t window_start) {
    expire_before(rec.window, window_start, [&rec](const TargetEvent& ev) {
        auto it = rec.target_counts.find(ev.target);
        if (it != rec.target_counts.end()) {
            if (--(it->second) == 0) {
                rec.target_counts.erase(it);
            }
        }
    });
}

void PortScanDetector::inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) {
    if (!config_.enable_port_scan_detection || !pkt.is_valid || pkt.src_ip.empty()) {
        return;
    }

    if (pkt.protocol != Protocol::TCP && pkt.protocol != Protocol::UDP) {
        return;
    }

    Shard& shard = shards_[shard_index(pkt.src_ip)];
    std::unique_lock lock(shard.mutex);
    auto& rec = shard.records[pkt.src_ip];

    uint64_t ref_time = std::max(rec.max_timestamp_us, pkt.timestamp_us);
    rec.max_timestamp_us = ref_time;
    uint64_t window_start = compute_window_start(ref_time, config_.port_scan_window_us);

    expire_record(rec, window_start);

    if (pkt.timestamp_us < window_start) {
        return;
    }

    TargetKey target{pkt.dst_ip, pkt.dst_port};
    rec.target_counts[target]++;
    insert_sorted_by_timestamp(rec.window, TargetEvent{std::move(target), pkt.timestamp_us});

    size_t distinct_targets = rec.target_counts.size();
    if (distinct_targets >= config_.port_scan_threshold_ports) {
        if (should_fire_alert(pkt.timestamp_us, rec.alert_fired, rec.last_alert_time_us,
                              config_.port_scan_window_us)) {
            rec.alert_fired = true;
            rec.last_alert_time_us = pkt.timestamp_us;

            Alert alert;
            alert.alert_id = id_gen_ptr_.load(std::memory_order_acquire)->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::HIGH;
            alert.type = AlertType::PORT_SCAN;
            alert.rule_name = "Port Scan Threshold Exceeded";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = pkt.protocol;

            std::ostringstream ss;
            ss << "Source IP " << pkt.src_ip << " contacted " << distinct_targets
               << " distinct (dst_ip, dst_port) targets within "
               << (config_.port_scan_window_us / 1000000.0) << " seconds.";
            alert.description = ss.str();
            alert.metric_value = static_cast<double>(distinct_targets);
            alert.threshold_value = static_cast<double>(config_.port_scan_threshold_ports);

            alerts.push_back(std::move(alert));
        }
    }
}

void PortScanDetector::periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) {
    (void)alerts;
    uint64_t window_start = compute_window_start(current_time_us, config_.port_scan_window_us);
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        for (auto it = shard.records.begin(); it != shard.records.end();) {
            expire_record(it->second, window_start);
            bool cooldown_expired =
                !it->second.alert_fired ||
                (current_time_us > it->second.last_alert_time_us &&
                 (current_time_us - it->second.last_alert_time_us) > config_.port_scan_window_us);
            if (it->second.window.empty() && cooldown_expired) {
                it = shard.records.erase(it);
            } else {
                ++it;
            }
        }
    }
}

void PortScanDetector::reset() {
    for (auto& shard : shards_) {
        std::unique_lock lock(shard.mutex);
        shard.records.clear();
    }
}

void PortScanDetector::set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) {
    if (!generator)
        return;
    id_gen_ = std::move(generator);
    id_gen_ptr_.store(id_gen_.get(), std::memory_order_release);
}

size_t PortScanDetector::tracked_source_count() const {
    size_t total = 0;
    for (const auto& shard : shards_) {
        std::shared_lock lock(shard.mutex);
        total += shard.records.size();
    }
    return total;
}

} // namespace netguard