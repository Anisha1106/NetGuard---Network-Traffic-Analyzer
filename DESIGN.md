# NetGuard Architecture & Design Notes

## Overview

NetGuard is a concurrent batch/stream data-processing engine that ingests binary `.pcap` captures, aggregates bidirectional session metrics, and evaluates stateful and stateless rules across worker threads. Key engineering goals:
- Decode untrusted binary buffers safely without unaligned memory access or out-of-bounds reads.
- Cap memory usage on large inputs via bounded producer-consumer queues and periodic idle-entry eviction.
- Use event timestamps (capture timestamps) rather than wall-clock time for all sliding windows and timeouts so offline runs are deterministic.

### Scope & Non-Goals
- No live NIC packet capture (`libpcap`, `AF_XDP`, or DPDK).
- No full TCP byte-stream reassembly or application-layer decryption.
- Single-process CLI and static library (`netguard_lib`); no external database or message broker.

## Architecture

```mermaid
flowchart TD
    PCAP["Input File (.pcap)"] --> Reader["PCAPReader (Producer Thread)"]
    Reader -->|"push_batch(64)"| Queue["BoundedQueue&lt;RawPacket&gt;"]
    Queue -->|"pop_batch(64)"| Workers["Worker Threads (1..N)"]

    subgraph WorkerPipeline["Per-Worker Loop"]
        Workers --> Parser["PacketParser::parse"]
        Parser -->|"valid"| Flow["FlowTracker (64 Shards)"]
        Parser -->|"valid or malformed"| Detectors["IDetector Rules"]
        Detectors -->|"unique IDs"| IdGen["AlertIdGenerator (atomic)"]
        Detectors --> Cleanup["Event-Time Eviction (try_to_lock)"]
        Cleanup --> Flow
        Cleanup --> Detectors
    end

    Detectors -->|"local_alerts"| AlertsVec["alerts_ (alerts_mutex_)"]
    Flow --> Reporters["Console / JSON / CSV Reporters"]
    AlertsVec --> Reporters
```

## Execution & Data Flow

1. `main.cpp` parses CLI arguments, validates `--threads >= 1`, and loads/validates `RuleConfig` (`RuleConfig::load_from_file`).
2. `ProcessingPipeline::process_pcap` opens the input file via `PCAPReader::open()`, starts worker threads, and reads records on the producer thread in 64-item batches.
3. `BoundedQueue<RawPacket>::push_batch` blocks on `cv_not_full_` when capacity (default 10,000 items) is reached, enforcing backpressure to bound memory.
4. Each worker pops up to 64 records via `pop_batch`, decodes headers with `PacketParser::parse`, updates atomic counters, updates `FlowTracker::update_flow` for valid records, and evaluates all registered `IDetector` rules into a thread-local `local_alerts` buffer.
5. Whenever event timestamps advance by `cleanup_interval_us_`, one worker acquires `cleanup_mutex_` with `std::try_to_lock` (other workers skip without blocking) and evicts expired sessions and window entries.
6. Thread-local emitted events are merged into `ProcessingPipeline::alerts_` once per batch under `alerts_mutex_`.
7. On EOF or exception, the producer closes `PCAPReader` and calls `stop_and_wait()`, draining queued items, joining all workers, and running one final cleanup pass at `max_packet_timestamp_us_` before generating reports.

## Concurrency Model & Lock Ordering

### Shared State & Synchronization
- `BoundedQueue<RawPacket>`: single `mutex_` with `cv_not_full_`, `cv_not_empty_`, and `stopped_`.
- `ProcessingPipeline`: atomic counters (`total_packets_`, `valid_packets_`, `malformed_packets_`, `total_bytes_`, `max_packet_timestamp_us_`, `last_cleanup_timestamp_us_`, `has_cleanup_baseline_`), `cleanup_mutex_`, and `alerts_mutex_`.
- `AlertIdGenerator`: single `std::atomic<uint64_t>` shared across all rule evaluators in a pipeline.

### Acyclic Lock Order
1. `BoundedQueue::mutex_` is a leaf lock.
2. `cleanup_mutex_` may acquire one `FlowTracker::Shard::mutex` or one `IDetector` shard mutex at a time.
3. `alerts_mutex_` is a leaf lock acquired only after releasing `cleanup_mutex_` and shard locks.
4. Sharded tables (`FlowTracker`, `PortScanDetector`, `TrafficSpikeDetector`, `ConnectionSpikeDetector`) iterate shards `0..63` sequentially and never hold two shard locks at once.

### Out-of-Order Execution & Clean Shutdown
- Concurrent workers pulling from a shared queue can process events from the same key slightly out of timestamp order.
- Stateful evaluators anchor windows at `max(max_timestamp_us, pkt.timestamp_us)`, keep event deques sorted via `insert_sorted_by_timestamp`, and suppress `pkt_ts_us <= last_alert_ts_us` in `should_fire_alert` to prevent `uint64_t` underflow and duplicate alerts. `FlowMetrics::update` uses `std::min` / `std::max` for `first_seen_us` and `last_seen_us`.
- `BoundedQueue::stop()` sets `stopped_ = true` under `mutex_` and wakes all waiters. Blocked producers return immediately while consumers drain remaining items before exiting. `worker_loop` catches `std::exception` per record so malformed inputs never terminate worker threads.

## Data Structures & Complexity

| Component | Representation | Time Complexity (Typical) | Space Complexity |
|---|---|---|---|
| `BoundedQueue<T>` | `std::queue<T>` + mutex + 2 CVs | O(1) push / pop | O(capacity) |
| `FlowTracker` | 64 `alignas(64)` shards of `unordered_map<FlowKey, FlowMetrics>` with fixed `std::array<uint8_t, 16>` keys + `hash_combine` | O(1) expected | O(F) active sessions |
| `PortScanDetector` | 64 shards of `unordered_map<src_ip, SrcRecord>` with `std::deque<TargetEvent>` + `unordered_map<TargetKey, size_t>` | Amortized O(1) monotonic (O(K) backward scan if reordered by K) | O(S + E) keys & events |
| `TrafficSpikeDetector` | 64 shards of `std::deque<PacketEntry>` + running byte sum | Amortized O(1) monotonic | O(S + E) |
| `ConnectionSpikeDetector` | 64 shards of `std::deque<SynTimestamp>` | Amortized O(1) monotonic | O(S + E) |
| `AnomalyDetector` | Immutable `RuleConfig` + `unordered_set<uint16_t>` ports + atomic ID pointer (lock-free `inspect`) | O(1) expected | O(P) configured ports |

## Rule Evaluator Semantics

- **PortScanDetector**: Tracks distinct `(dst_ip, dst_port)` endpoints per `src_ip` within `port_scan_window_us`, firing when distinct targets reach `port_scan_threshold_ports` and applying a cooldown window.
- **TrafficSpikeDetector**: Sums `ip_total_len` (or `payload_len`) per `src_ip` within `traffic_spike_window_us` and fires at `traffic_spike_bytes_per_sec`.
- **ConnectionSpikeDetector**: Counts SYN-only TCP packets (`is_syn_only()`, ignoring `SYN-ACK` replies) per `src_ip` within `connection_spike_window_us` and fires at `connection_spike_syn_per_sec`.
- **AnomalyDetector**: Lock-free per-record checks for malformed frames, configured port matches, anomalous TCP flag combinations (`FIN+PSH+URG` or zero flags), and UDP/53 payload lengths outside `12..512` bytes.

## Performance Notes

Measured on Apple M1 (8 cores: 4P + 4E, 8 GiB RAM, macOS Darwin 25.5.0, Apple Clang 21.0.0, Release `-O3`) with 500,000 valid 64B records across 1,024 flows and 64 source keys:

- **Unsharded (single `shared_mutex` per component)**:
  - 1 / 2 / 4 / 8 workers: `0.84` / `1.09` / `0.76` / `0.36 MPPS`
- **64-Way Sharding + Lock-Free `AnomalyDetector` (single-item queue)**:
  - 1 / 2 / 4 / 8 workers: `0.86` / `1.20` / `0.94` / `0.70 MPPS` (~45.8 MB RSS)
- **64-Way Sharding + 64-Item Queue Batching (`push_batch` / `pop_batch`)**:
  - Parser microbenchmark: `1.98 MPPS` (`504.11 ns/record`)
  - 1 / 2 / 4 / 8 workers: `1.17` / `1.71` / `1.69` / `0.99 MPPS` (~45.0 MB RSS, 14.7x fewer involuntary context switches at 8 workers)

On Apple M1, 4–8 workers plus the producer thread spill onto the 4 slower efficiency cores while sharing one memory bus and `BoundedQueue` mutex, which explains why throughput peaks at 2–4 workers.

## Known Limitations & Tradeoffs

- **Shared Sharded State vs. Key-Partitioned Queues**: 64-way sharding keeps `IDetector` and `FlowTracker` interfaces simple while leaving one uncontended shard lock per record. Partitioning queues by flow hash (producer routes 5-tuple hash to worker `i`) would remove `BoundedQueue` and `FlowTracker` contention altogether.
- **Per-Record String Formatting**: `PacketParser` formats `src_ip` / `dst_ip` strings via `inet_ntop` per record, and rate evaluators still key shards by `std::string src_ip` rather than binary IP arrays.
- **Duplicate-Target Window Growth in `PortScanDetector`**: Keeping all window events in `std::deque` means high-rate duplicate traffic to one `(dst_ip, dst_port)` grows deque memory proportionally to packet rate until expiration.
- **Flat `RuleConfig` Parser**: The dependency-free JSON parser supports flat configuration keys and `suspicious_ports` rather than arbitrary nested JSON documents.
