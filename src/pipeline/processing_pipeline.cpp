#include "netguard/pipeline/processing_pipeline.hpp"
#include "netguard/parser/pcap_reader.hpp"
#include "netguard/parser/packet_parser.hpp"
#include "netguard/utils/logger.hpp"
#include <algorithm>
#include <chrono>
#include <exception>
#include <iostream>

namespace netguard {

ProcessingPipeline::ProcessingPipeline(size_t queue_capacity)
    : queue_(std::max<size_t>(1, queue_capacity)),
      alert_id_gen_(std::make_shared<AlertIdGenerator>()) {}

ProcessingPipeline::ProcessingPipeline(size_t queue_capacity, const RuleConfig& config)
    : queue_(std::max<size_t>(1, queue_capacity)),
      cleanup_interval_us_(config.cleanup_interval_us > 0 ? config.cleanup_interval_us
                                                          : 10000000ULL),
      flow_idle_timeout_us_(config.flow_idle_timeout_us > 0 ? config.flow_idle_timeout_us
                                                            : 60000000ULL),
      alert_id_gen_(std::make_shared<AlertIdGenerator>()) {}

ProcessingPipeline::~ProcessingPipeline() {
    stop_and_wait();
}

void ProcessingPipeline::add_detector(std::shared_ptr<IDetector> detector) {
    if (!detector)
        return;
    detector->set_alert_id_generator(alert_id_gen_);
    detectors_.push_back(std::move(detector));
}

bool ProcessingPipeline::configure_cleanup(uint64_t cleanup_interval_us,
                                           uint64_t flow_idle_timeout_us) {
    if (cleanup_interval_us == 0 || flow_idle_timeout_us == 0) {
        return false;
    }
    cleanup_interval_us_ = cleanup_interval_us;
    flow_idle_timeout_us_ = flow_idle_timeout_us;
    return true;
}

void ProcessingPipeline::start_workers(size_t worker_threads) {
    if (is_running_)
        return;

    const size_t count = std::max<size_t>(1, worker_threads);
    is_running_ = true;
    start_time_ = std::chrono::high_resolution_clock::now();
    workers_.reserve(count);

    for (size_t i = 0; i < count; ++i) {
        workers_.emplace_back(&ProcessingPipeline::worker_loop, this);
    }
}

void ProcessingPipeline::push_packet(RawPacket pkt) {
    const size_t payload_bytes = pkt.payload.size();
    if (!queue_.push(std::move(pkt))) {
        return;
    }
    total_packets_++;
    total_bytes_ += payload_bytes;
}

void ProcessingPipeline::push_packets(std::vector<RawPacket>& pkts) {
    if (pkts.empty())
        return;
    uint64_t batch_bytes = 0;
    for (const auto& p : pkts) {
        batch_bytes += p.payload.size();
    }
    const size_t total_in_batch = pkts.size();
    const size_t pushed = queue_.push_batch(pkts);
    if (pushed == total_in_batch) {
        total_packets_ += pushed;
        total_bytes_ += batch_bytes;
    } else if (pushed > 0) {
        total_packets_ += pushed;
    }
}

void ProcessingPipeline::stop_and_wait() {
    if (!is_running_)
        return;

    queue_.stop();
    for (auto& w : workers_) {
        if (w.joinable()) {
            w.join();
        }
    }
    workers_.clear();

    // Run one final deterministic cleanup pass at max_packet_timestamp_us_ after all
    // workers have joined so slightly out-of-order late packets cannot leave stale state.
    if (has_cleanup_baseline_.load(std::memory_order_acquire)) {
        const uint64_t final_ts = max_packet_timestamp_us_.load(std::memory_order_acquire);
        last_cleanup_timestamp_us_.store(final_ts, std::memory_order_release);
        flow_tracker_.cleanup_idle_flows(final_ts, flow_idle_timeout_us_);
        std::vector<Alert> final_alerts;
        for (auto& detector : detectors_) {
            detector->periodic_check(final_ts, final_alerts);
        }
        if (!final_alerts.empty()) {
            std::lock_guard lock(alerts_mutex_);
            alerts_.insert(alerts_.end(), std::make_move_iterator(final_alerts.begin()),
                           std::make_move_iterator(final_alerts.end()));
        }
    }

    is_running_ = false;
    end_time_ = std::chrono::high_resolution_clock::now();
}

void ProcessingPipeline::maybe_run_periodic_cleanup(uint64_t packet_timestamp_us,
                                                    std::vector<Alert>& local_alerts) {
    // Track highest packet timestamp observed across workers (lock-free CAS).
    uint64_t prev_max = max_packet_timestamp_us_.load(std::memory_order_relaxed);
    while (packet_timestamp_us > prev_max &&
           !max_packet_timestamp_us_.compare_exchange_weak(prev_max, packet_timestamp_us,
                                                           std::memory_order_release,
                                                           std::memory_order_relaxed)) {
    }

    // Establish initial packet-time baseline on the first packet.
    if (!has_cleanup_baseline_.load(std::memory_order_acquire)) {
        std::lock_guard lock(cleanup_mutex_);
        if (!has_cleanup_baseline_.load(std::memory_order_relaxed)) {
            last_cleanup_timestamp_us_.store(packet_timestamp_us, std::memory_order_release);
            has_cleanup_baseline_.store(true, std::memory_order_release);
        }
        return;
    }

    uint64_t last_cleanup = last_cleanup_timestamp_us_.load(std::memory_order_relaxed);
    if (packet_timestamp_us <= last_cleanup ||
        (packet_timestamp_us - last_cleanup) < cleanup_interval_us_) {
        return;
    }

    // Only one worker runs cleanup per interval; others skip immediately without blocking.
    std::unique_lock<std::mutex> lock(cleanup_mutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        return;
    }

    last_cleanup = last_cleanup_timestamp_us_.load(std::memory_order_acquire);
    uint64_t current_max_ts = max_packet_timestamp_us_.load(std::memory_order_acquire);
    if (current_max_ts <= last_cleanup || (current_max_ts - last_cleanup) < cleanup_interval_us_) {
        return;
    }

    last_cleanup_timestamp_us_.store(current_max_ts, std::memory_order_release);
    flow_tracker_.cleanup_idle_flows(current_max_ts, flow_idle_timeout_us_);
    for (auto& detector : detectors_) {
        detector->periodic_check(current_max_ts, local_alerts);
    }
}

void ProcessingPipeline::worker_loop() {
    constexpr size_t kWorkerBatchSize = 64;
    std::vector<RawPacket> batch;
    std::vector<Alert> local_alerts;

    while (queue_.pop_batch(batch, kWorkerBatchSize)) {
        local_alerts.clear();
        for (const auto& raw : batch) {
            try {
                ParsedPacket parsed = PacketParser::parse(raw);
                if (parsed.is_valid) {
                    valid_packets_.fetch_add(1, std::memory_order_relaxed);
                    flow_tracker_.update_flow(parsed);
                } else {
                    malformed_packets_.fetch_add(1, std::memory_order_relaxed);
                }

                for (auto& detector : detectors_) {
                    detector->inspect(parsed, local_alerts);
                }

                maybe_run_periodic_cleanup(parsed.timestamp_us, local_alerts);
            } catch (const std::exception& ex) {
                malformed_packets_.fetch_add(1, std::memory_order_relaxed);
                Logger::instance().error(std::string("Worker error processing packet: ") +
                                         ex.what());
            }
        }

        if (!local_alerts.empty()) {
            std::lock_guard lock(alerts_mutex_);
            alerts_.insert(alerts_.end(), std::make_move_iterator(local_alerts.begin()),
                           std::make_move_iterator(local_alerts.end()));
        }
    }
}

bool ProcessingPipeline::process_pcap(const std::string& pcap_path, size_t worker_threads) {
    PCAPReader reader(pcap_path);
    if (!reader.open()) {
        return false;
    }

    start_workers(worker_threads);
    try {
        constexpr size_t kProducerBatchSize = 64;
        std::vector<RawPacket> batch;
        batch.reserve(kProducerBatchSize);
        RawPacket pkt;
        while (reader.read_next_packet(pkt)) {
            batch.push_back(std::move(pkt));
            if (batch.size() >= kProducerBatchSize) {
                push_packets(batch);
                batch.clear();
            }
        }
        if (!batch.empty()) {
            push_packets(batch);
        }
    } catch (...) {
        reader.close();
        stop_and_wait();
        throw;
    }

    reader.close();
    stop_and_wait();
    return true;
}

std::vector<Alert> ProcessingPipeline::get_alerts() const {
    std::lock_guard lock(alerts_mutex_);
    return alerts_;
}

PipelineStats ProcessingPipeline::get_stats() const {
    PipelineStats stats;
    stats.total_packets = total_packets_.load();
    stats.valid_packets = valid_packets_.load();
    stats.malformed_packets = malformed_packets_.load();
    stats.total_bytes = total_bytes_.load();

    {
        std::lock_guard lock(alerts_mutex_);
        stats.total_alerts = alerts_.size();
    }

    auto end = is_running_ ? std::chrono::high_resolution_clock::now() : end_time_;
    std::chrono::duration<double> dur = end - start_time_;
    stats.elapsed_seconds = dur.count();

    if (stats.elapsed_seconds > 0.0) {
        stats.packets_per_sec = stats.total_packets / stats.elapsed_seconds;
        stats.megabytes_per_sec = (stats.total_bytes / (1024.0 * 1024.0)) / stats.elapsed_seconds;
    }

    return stats;
}

void ProcessingPipeline::reset() {
    stop_and_wait();
    queue_.reset();
    total_packets_ = 0;
    valid_packets_ = 0;
    malformed_packets_ = 0;
    total_bytes_ = 0;
    has_cleanup_baseline_ = false;
    max_packet_timestamp_us_ = 0;
    last_cleanup_timestamp_us_ = 0;
    {
        std::lock_guard lock(alerts_mutex_);
        alerts_.clear();
    }
    flow_tracker_.reset();
    alert_id_gen_->reset();
    for (auto& detector : detectors_) {
        detector->reset();
    }
}

} // namespace netguard
