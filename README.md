# NetGuard

<p align="center">
  <img src="https://img.shields.io/badge/C%2B%2B-20-blue.svg" alt="C++20" />
  <img src="https://img.shields.io/badge/CMake-3.20%2B-green.svg" alt="CMake 3.20+" />
  <a href="https://github.com/Anisha1106/NetGuard---Network-Traffic-Analyzer/actions/workflows/ci.yml"><img src="https://github.com/Anisha1106/NetGuard---Network-Traffic-Analyzer/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
</p>

NetGuard is a multithreaded C++20 stream-processing and rule-evaluation engine for binary packet captures (`.pcap`). It reads binary records directly without external capture libraries, aggregates bidirectional session metrics across sharded hash tables, evaluates pluggable sliding-window rules concurrently, and exports structured reports.

## Engineering Highlights

- **Producer-Consumer Pipeline with Backpressure**: Bounded MPMC queue (`BoundedQueue<RawPacket>`) with 64-item batch transfers (`push_batch` / `pop_batch`), blocking backpressure, and graceful worker draining on shutdown.
- **Contention-Minimized Shared State**: 64-way cache-aligned (`alignas(64)`) sharded hash tables (`std::shared_mutex`) for session aggregation (`FlowTracker`) and stateful rule evaluators, plus lock-free atomic ID generation and timestamp tracking.
- **Amortized `O(1)` Sliding-Window Aggregations**: `std::deque`-based time windows driven by event timestamps (rather than wall-clock time), handling out-of-order worker delivery without unsigned underflow or duplicate triggers.
- **Extensible Strategy & Reporter Design**: Pluggable `IDetector` rule interface and modular output formatters (console summary, RFC 4180 CSV, escaped JSON) driven by a validated JSON configuration (`RuleConfig`).
- **Safe Binary Decoding**: Bounds-checked `std::memcpy` + `std::span` parser handling endianness swapping, Ethernet, stacked VLAN tags (`802.1Q` / `802.1ad`), IPv4 (with fragments), IPv6 (with bounded extension headers), TCP, and UDP.

## Architecture

```text
Binary Capture Input (.pcap)
   │
   ▼
PCAPReader (Producer Thread, 64-record batches)
   │
   ▼
BoundedQueue<RawPacket>
   │
   ├── Worker Threads (1..N)
   │      ├── PacketParser (Bounds-checked binary decoder)
   │      ├── FlowTracker (64-shard normalized 5-tuple hash table)
   │      ├── IDetector Rules (Sliding-window & stateless evaluators)
   │      └── Event-Time Periodic State Eviction
   │
   ▼
Reporters (Console / JSON / CSV)
```

See [DESIGN.md](DESIGN.md) for concurrency guarantees, lock ordering, data structures, complexity analysis, and benchmark scaling notes.

## Requirements

- CMake 3.20+
- C++20 compiler (`g++`, `clang++`, or Apple Clang)
- Make or Ninja

## Build & Run

```bash
git clone https://github.com/Anisha1106/NetGuard---Network-Traffic-Analyzer.git
cd NetGuard---Network-Traffic-Analyzer

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

Generate a sample dataset (`sample_capture.pcap`) and run the pipeline:

```bash
./build/netguard_sample_gen sample_capture.pcap
./build/netguard_cli --pcap sample_capture.pcap --rules config/netguard_rules.json --json report.json --csv alerts.csv --threads 4
```

## CLI Options

```text
--pcap, -p        Input PCAP file
--rules, -r       Rule configuration file (JSON)
--json, -j        JSON report output path
--csv, -c         CSV events output path
--threads, -t     Worker thread count >= 1 (default: 4)
--verbose, -v     Enable debug logging
--help, -h        Show usage
```

## Rule Evaluators

Built-in `IDetector` implementations demonstrate both stateful sliding-window aggregations and stateless predicate checks:

- **Distinct-Target Window (`PortScanDetector`)**: Counts distinct `(dst_ip, dst_port)` pairs per source over a configurable window using `std::deque` + reference-counted hash map.
- **Volumetric Rate Window (`TrafficSpikeDetector`)**: Tracks rolling byte volume per source over a sliding window.
- **Connection Burst Window (`ConnectionSpikeDetector`)**: Counts TCP SYN-only initiation packets per source while filtering out `SYN-ACK` responses.
- **Stateless Rules (`AnomalyDetector`)**: Lock-free per-record checks for malformed headers, configured port sets, anomalous TCP flag combinations, and UDP/53 payload size bounds.

## Example Output

Running on the generated 100-packet sample dataset:

```text
[Security Intrusion Detection Alerts] (9 detected)
  1 | MEDIUM | SUSPICIOUS_PORT     | 192.168.1.50 -> 192.168.1.1
  2 | HIGH   | PORT_SCAN           | 192.168.1.50 -> 192.168.1.1
  3 | MEDIUM | SUSPICIOUS_PORT     | 192.168.1.50 -> 192.168.1.1
  4 | HIGH   | BRUTE_FORCE_ATTEMPT | 192.168.1.50 -> 192.168.1.1
  5 | HIGH   | BRUTE_FORCE_ATTEMPT | 10.0.0.66    -> 192.168.1.1
  6 | HIGH   | XMAS_SCAN           | 192.168.1.77 -> 192.168.1.1
  7 | HIGH   | NULL_SCAN           | 192.168.1.88 -> 192.168.1.1
  8 | MEDIUM | SUSPICIOUS_PORT     | 192.168.1.99 -> 192.168.1.1
  9 | MEDIUM | SUSPICIOUS_PORT     | 192.168.1.99 -> 192.168.1.1
```

## Tests & Sanitizers

Run the full test suite (unit, concurrency, 250k-input randomized parser fuzzing, and CLI end-to-end tests):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

Sanitizer builds:

```bash
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=Debug -DSANITIZE_ADDRESS=ON -DSANITIZE_UNDEFINED=ON
cmake --build build-asan --parallel
ctest --test-dir build-asan --output-on-failure

cmake -S . -B build-tsan -DCMAKE_BUILD_TYPE=Debug -DSANITIZE_THREAD=ON
cmake --build build-tsan --parallel
ctest --test-dir build-tsan --output-on-failure
```

## Benchmarks

```bash
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release --parallel
./build-release/benchmarks/netguard_benchmarks
```

Measured on Apple M1 (8 cores, Apple Clang 21.0.0, Release `-O3`, synthetic 64B multi-flow records):
- Parser microbenchmark: **1.98M packets/sec** (`504 ns/packet`)
- Pipeline throughput (1 / 2 / 4 / 8 workers, 64-item batching): **1.17 / 1.71 / 1.69 / 0.99 MPPS** (~45 MB peak RSS)

## Docker

```bash
docker build -t netguard-cpp:latest .
docker run --rm netguard-cpp:latest --pcap /app/sample_attack.pcap --rules /app/config/netguard_rules.json --threads 4
```
