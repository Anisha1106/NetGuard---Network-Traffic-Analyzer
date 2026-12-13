# Build Stage
FROM debian:bookworm-slim AS builder

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    g++ \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY . .

RUN cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTS=ON -DBUILD_BENCHMARKS=ON && \
    cmake --build build --parallel $(nproc)

# Run Tests during image build
RUN ctest --test-dir build --output-on-failure

# Runtime Stage
FROM debian:bookworm-slim AS runner

RUN apt-get update && apt-get install -y --no-install-recommends \
    libstdc++6 \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/build/netguard_cli /usr/local/bin/netguard_cli
COPY --from=builder /app/build/netguard_sample_gen /usr/local/bin/netguard_sample_gen
COPY --from=builder /app/build/benchmarks/netguard_benchmarks /usr/local/bin/netguard_benchmarks
COPY --from=builder /app/config/netguard_rules.json /app/config/netguard_rules.json

# Generate sample PCAP inside container
RUN netguard_sample_gen /app/sample_attack.pcap

ENTRYPOINT ["netguard_cli"]
CMD ["--pcap", "/app/sample_attack.pcap", "--rules", "/app/config/netguard_rules.json"]
