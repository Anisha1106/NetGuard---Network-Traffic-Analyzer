#include <gtest/gtest.h>
#include "netguard/ids/rule_config.hpp"
#include <filesystem>
#include <fstream>

using namespace netguard;

namespace {

std::string write_temp_json(const std::string& filename, const std::string& content) {
    auto path = (std::filesystem::temp_directory_path() / filename).string();
    std::ofstream out(path);
    out << content;
    return path;
}

struct ScopedJsonRemover {
    std::string path;
    ~ScopedJsonRemover() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

} // namespace

TEST(RuleConfigTest, DefaultConfigIsValid) {
    RuleConfig cfg = RuleConfig::load_default();
    std::string err;
    EXPECT_TRUE(cfg.validate(&err)) << err;
    EXPECT_TRUE(cfg.enable_port_scan_detection);
    EXPECT_GT(cfg.port_scan_threshold_ports, 0U);
    EXPECT_GT(cfg.cleanup_interval_us, 0U);
    EXPECT_GT(cfg.flow_idle_timeout_us, 0U);
}

TEST(RuleConfigTest, ValidFullConfigurationAndPartialMissingFields) {
    const std::string full_json = R"({
        "enable_port_scan_detection": false,
        "port_scan_threshold_ports": 12,
        "port_scan_window_us": 3000000,
        "enable_traffic_spike_detection": true,
        "traffic_spike_bytes_per_sec": 5000000,
        "traffic_spike_window_us": 2000000,
        "enable_connection_spike_detection": false,
        "connection_spike_syn_per_sec": 25,
        "connection_spike_window_us": 1500000,
        "enable_anomaly_detection": true,
        "detect_xmas_scans": false,
        "detect_null_scans": true,
        "detect_suspicious_ports": true,
        "detect_dns_anomalies": false,
        "suspicious_ports": [4444, 31337],
        "cleanup_interval_us": 8000000,
        "flow_idle_timeout_us": 45000000
    })";

    const std::string full_path = write_temp_json("netguard_rules_full.json", full_json);
    ScopedJsonRemover g1{full_path};

    RuleConfig cfg;
    std::string err;
    ASSERT_TRUE(RuleConfig::load_from_file(full_path, cfg, &err)) << err;
    EXPECT_FALSE(cfg.enable_port_scan_detection);
    EXPECT_EQ(cfg.port_scan_threshold_ports, 12U);
    EXPECT_EQ(cfg.port_scan_window_us, 3000000ULL);
    EXPECT_EQ(cfg.traffic_spike_bytes_per_sec, 5000000ULL);
    EXPECT_EQ(cfg.traffic_spike_window_us, 2000000ULL);
    EXPECT_FALSE(cfg.enable_connection_spike_detection);
    EXPECT_EQ(cfg.connection_spike_syn_per_sec, 25U);
    EXPECT_EQ(cfg.connection_spike_window_us, 1500000ULL);
    EXPECT_FALSE(cfg.detect_xmas_scans);
    EXPECT_FALSE(cfg.detect_dns_anomalies);
    EXPECT_EQ(cfg.suspicious_ports.size(), 2U);
    EXPECT_TRUE(cfg.suspicious_ports.count(4444));
    EXPECT_TRUE(cfg.suspicious_ports.count(31337));
    EXPECT_EQ(cfg.cleanup_interval_us, 8000000ULL);
    EXPECT_EQ(cfg.flow_idle_timeout_us, 45000000ULL);

    // Partial configuration with missing fields preserves defaults
    const std::string partial_path =
        write_temp_json("netguard_rules_partial.json", R"({"port_scan_threshold_ports": 7})");
    ScopedJsonRemover g2{partial_path};
    RuleConfig partial_cfg;
    ASSERT_TRUE(RuleConfig::load_from_file(partial_path, partial_cfg, &err)) << err;
    EXPECT_EQ(partial_cfg.port_scan_threshold_ports, 7U);
    EXPECT_EQ(partial_cfg.traffic_spike_bytes_per_sec,
              RuleConfig::load_default().traffic_spike_bytes_per_sec);
}

TEST(RuleConfigTest, RejectsMalformedJsonZeroThresholdsAndInvalidWindows) {
    RuleConfig cfg;
    std::string err;

    // Missing file
    EXPECT_FALSE(RuleConfig::load_from_file("/nonexistent/netguard_rules.json", cfg, &err));
    EXPECT_FALSE(err.empty());

    // Malformed JSON cases
    for (const char* bad :
         {"", "{", "{\"port_scan_threshold_ports\": }", "{\"unknown_key\": 1}",
          "{\"port_scan_threshold_ports\": 5} trailing", "{\"port_scan_threshold_ports\": -5}",
          "{\"enable_port_scan_detection\": \"yes\"}"}) {
        const std::string p = write_temp_json("netguard_rules_bad.json", bad);
        ScopedJsonRemover g{p};
        err.clear();
        EXPECT_FALSE(RuleConfig::load_from_file(p, cfg, &err)) << "Should reject: " << bad;
        EXPECT_FALSE(err.empty());
    }

    // Zero thresholds
    for (const char* zero_thresh :
         {R"({"port_scan_threshold_ports": 0})", R"({"traffic_spike_bytes_per_sec": 0})",
          R"({"connection_spike_syn_per_sec": 0})"}) {
        const std::string p = write_temp_json("netguard_rules_zero_t.json", zero_thresh);
        ScopedJsonRemover g{p};
        EXPECT_FALSE(RuleConfig::load_from_file(p, cfg, &err));
    }

    // Invalid (zero) windows and cleanup timeouts
    for (const char* zero_win :
         {R"({"port_scan_window_us": 0})", R"({"traffic_spike_window_us": 0})",
          R"({"connection_spike_window_us": 0})", R"({"cleanup_interval_us": 0})",
          R"({"flow_idle_timeout_us": 0})"}) {
        const std::string p = write_temp_json("netguard_rules_zero_w.json", zero_win);
        ScopedJsonRemover g{p};
        EXPECT_FALSE(RuleConfig::load_from_file(p, cfg, &err));
    }

    // Out-of-range uint16_t port in suspicious_ports
    {
        const std::string p =
            write_temp_json("netguard_rules_bad_port.json", R"({"suspicious_ports": [80, 70000]})");
        ScopedJsonRemover g{p};
        EXPECT_FALSE(RuleConfig::load_from_file(p, cfg, &err));
    }
}
