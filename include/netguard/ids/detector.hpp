#pragma once

#include "netguard/core/packet.hpp"
#include "netguard/core/alert.hpp"
#include "netguard/ids/rule_config.hpp"
#include <deque>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>

namespace netguard {

/**
 * Extension point for intrusion detection rules.
 *
 * Adding a new detector:
 * 1. Subclass IDetector (e.g., include/netguard/ids/dns_anomaly_detector.hpp).
 * 2. Accept `const RuleConfig&` and optional `std::shared_ptr<AlertIdGenerator>`.
 * 3. Implement inspect(), periodic_check(), reset(), and set_alert_id_generator().
 * 4. Add the .cpp source to NETGUARD_LIB_SOURCES in CMakeLists.txt and register
 *    an instance via `pipeline.add_detector(std::make_shared<YourDetector>(config))`
 *    in src/main.cpp (or your test/benchmark harness).
 */
class IDetector {
public:
    virtual ~IDetector() = default;

    virtual void inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) = 0;
    virtual void periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) = 0;
    virtual void reset() = 0;

    virtual void set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) {
        (void)generator;
    }
};

inline uint64_t compute_window_start(uint64_t ref_time_us, uint64_t window_us) noexcept {
    return (ref_time_us > window_us) ? (ref_time_us - window_us) : 0ULL;
}

inline bool should_fire_alert(uint64_t pkt_ts_us, bool alert_fired, uint64_t last_alert_ts_us,
                              uint64_t cooldown_us) noexcept {
    if (!alert_fired) {
        return true;
    }
    // Suppress equal or out-of-order (decreasing) timestamps to prevent unsigned underflow.
    if (pkt_ts_us <= last_alert_ts_us) {
        return false;
    }
    return (pkt_ts_us - last_alert_ts_us) > cooldown_us;
}

template <typename Event, typename OnExpire>
inline void expire_before(std::deque<Event>& dq, uint64_t window_start, OnExpire&& on_expire) {
    while (!dq.empty() && dq.front().timestamp_us < window_start) {
        on_expire(dq.front());
        dq.pop_front();
    }
}

template <typename Event> inline void insert_sorted_by_timestamp(std::deque<Event>& dq, Event ev) {
    if (dq.empty() || ev.timestamp_us >= dq.back().timestamp_us) {
        dq.push_back(std::move(ev));
        return;
    }
    // Out-of-order arrival from concurrent workers: scan from back to preserve timestamp order.
    auto it = dq.end();
    while (it != dq.begin() && std::prev(it)->timestamp_us > ev.timestamp_us) {
        --it;
    }
    dq.insert(it, std::move(ev));
}

} // namespace netguard
