#pragma once

#include "netguard/ids/detector.hpp"
#include <atomic>
#include <vector>

namespace netguard {

/**
 * Stateless per-packet anomaly detector (malformed frames, Xmas/Null scans,
 * suspicious destination ports). Thread-safe without locking on inspect()
 * because config_ is immutable and AlertIdGenerator is atomic.
 */
class AnomalyDetector : public IDetector {
public:
    explicit AnomalyDetector(const RuleConfig& config,
                             std::shared_ptr<AlertIdGenerator> id_gen = nullptr);

    void inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) override;
    void periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) override;
    void reset() override;
    void set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) override;

private:
    RuleConfig config_;
    std::shared_ptr<AlertIdGenerator> id_gen_;
    std::atomic<AlertIdGenerator*> id_gen_ptr_{nullptr};
};

} // namespace netguard
