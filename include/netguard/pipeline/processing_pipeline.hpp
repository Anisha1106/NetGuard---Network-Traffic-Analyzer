#pragma once

#include "netguard/core/packet.hpp"
#include "netguard/core/alert.hpp"
#include "netguard/pipeline/bounded_queue.hpp"
#include "netguard/pipeline/flow_tracker.hpp"
#include "netguard/ids/detector.hpp"
#include "netguard/ids/rule_config.hpp"
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <memory>

namespace netguard {

struct PipelineStats {
    uint64_t total_packets{0};
    uint64_t valid_packets{0};
    uint64_t malformed_packets{0};
    uint64_t total_bytes{0};
    uint64_t total_alerts{0};
    double elapsed_seconds{0.0};
    double packets_per_sec{0.0};
    double megabytes_per_sec{0.0};
};

/**
 * Multithreaded producer/consumer packet analysis pipeline.
 *
 * Threading model:
 * - Producer thread (caller of process_pcap / push_packet) reads raw packets
 *   and pushes them into the BoundedQueue, blocking on cv_not_full_ if full.
 * - N worker threads (started by start_workers) pop packets from the queue,
 *   parse headers, update FlowTracker, evaluate IDetector instances, and run
 *   periodic packet-timestamp cleanup.
 * - Packets may be processed out of strict PCAP order across workers because
 *   multiple workers concurrently pop and contend on detector/flow mutexes.
 *
 * Lock ordering (acyclic):
 * - BoundedQueue::mutex_ (leaf lock, never acquires other locks).
 * - cleanup_mutex_ -> FlowTracker shard/table mutex OR IDetector mutex.
 * - alerts_mutex_ (leaf lock, acquired only after releasing cleanup/detector locks).
 *
 * Shutdown:
 * - stop_and_wait() calls queue_.stop() (unblocking producers and letting workers
 *   drain remaining queued packets before exiting) and joins all worker threads.
 */
class ProcessingPipeline {
public:
    explicit ProcessingPipeline(size_t queue_capacity = 10000);
    ProcessingPipeline(size_t queue_capacity, const RuleConfig& config);
    ~ProcessingPipeline();

    void add_detector(std::shared_ptr<IDetector> detector);
    bool configure_cleanup(uint64_t cleanup_interval_us, uint64_t flow_idle_timeout_us);

    // Process PCAP file using multi-worker pipeline
    bool process_pcap(const std::string& pcap_path, size_t worker_threads = 4);

    // Push individual packet or batch manually (e.g. for testing/benchmarking)
    void push_packet(RawPacket pkt);
    void push_packets(std::vector<RawPacket>& pkts);
    void start_workers(size_t worker_threads = 4);
    void stop_and_wait();

    std::vector<Alert> get_alerts() const;
    const FlowTracker& get_flow_tracker() const { return flow_tracker_; }
    FlowTracker& get_flow_tracker() { return flow_tracker_; }
    PipelineStats get_stats() const;
    void reset();

private:
    void worker_loop();
    void maybe_run_periodic_cleanup(uint64_t packet_timestamp_us, std::vector<Alert>& local_alerts);

    BoundedQueue<RawPacket> queue_;
    FlowTracker flow_tracker_;
    std::vector<std::shared_ptr<IDetector>> detectors_;
    std::vector<std::thread> workers_;

    std::atomic<bool> is_running_{false};
    std::atomic<uint64_t> total_packets_{0};
    std::atomic<uint64_t> valid_packets_{0};
    std::atomic<uint64_t> malformed_packets_{0};
    std::atomic<uint64_t> total_bytes_{0};

    uint64_t cleanup_interval_us_{10000000ULL};
    uint64_t flow_idle_timeout_us_{60000000ULL};
    std::atomic<bool> has_cleanup_baseline_{false};
    std::atomic<uint64_t> max_packet_timestamp_us_{0};
    std::atomic<uint64_t> last_cleanup_timestamp_us_{0};
    std::mutex cleanup_mutex_;

    std::shared_ptr<AlertIdGenerator> alert_id_gen_;
    mutable std::mutex alerts_mutex_;
    std::vector<Alert> alerts_;

    std::chrono::high_resolution_clock::time_point start_time_;
    std::chrono::high_resolution_clock::time_point end_time_;
};

} // namespace netguard
