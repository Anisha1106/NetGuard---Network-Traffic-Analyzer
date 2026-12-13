#include <gtest/gtest.h>
#include "netguard/reporting/json_reporter.hpp"
#include "netguard/reporting/csv_reporter.hpp"
#include "netguard/reporting/console_reporter.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>

using namespace netguard;

namespace {

std::string read_file_contents(const std::string& path) {
    std::ifstream in(path);
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

struct ScopedOutputRemover {
    std::string path;
    ~ScopedOutputRemover() {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }
};

} // namespace

TEST(ReporterTest, EmptyReportsAcrossAllReporters) {
    PipelineStats stats{};
    std::vector<Alert> alerts;
    std::vector<FlowMetrics> flows;

    std::string json = JSONReporter::generate_report(stats, alerts, flows);
    EXPECT_NE(json.find("\"total_packets\": 0"), std::string::npos);
    EXPECT_NE(json.find("\"alerts\": ["), std::string::npos);
    EXPECT_NE(json.find("\"active_flows\": ["), std::string::npos);

    const std::string csv_path =
        (std::filesystem::temp_directory_path() / "netguard_empty_alerts.csv").string();
    ScopedOutputRemover g{csv_path};
    ASSERT_TRUE(CSVReporter::export_alerts(csv_path, alerts));
    std::string csv = read_file_contents(csv_path);
    EXPECT_EQ(csv, "AlertID,TimestampUS,Severity,Type,RuleName,SrcIP,DstIP,DstPort,Protocol,"
                   "MetricValue,ThresholdValue,Description\n");

    std::ostringstream console_out;
    ConsoleReporter::print_summary(stats, alerts, flows, false, console_out);
    EXPECT_NE(console_out.str().find("No security threats"), std::string::npos);
}

TEST(ReporterTest, EscapesQuotesCommasAndMultipleAlerts) {
    PipelineStats stats{};
    stats.total_packets = 12;
    stats.valid_packets = 10;
    stats.malformed_packets = 2;
    stats.total_bytes = 2048;
    stats.total_alerts = 2;
    stats.elapsed_seconds = 0.5;
    stats.packets_per_sec = 24.0;

    Alert a1;
    a1.alert_id = 1;
    a1.timestamp_us = 1000000;
    a1.severity = AlertSeverity::HIGH;
    a1.type = AlertType::PORT_SCAN;
    a1.rule_name = "Rule \"Alpha\", Phase 1";
    a1.src_ip = "192.168.1.50";
    a1.dst_ip = "10.0.0.1";
    a1.dst_port = 22;
    a1.protocol = Protocol::TCP;
    a1.description = "Port scan with \"quotes\", commas, and\\backslash";
    a1.metric_value = 5.0;
    a1.threshold_value = 5.0;

    Alert a2;
    a2.alert_id = 2;
    a2.timestamp_us = 1005000;
    a2.severity = AlertSeverity::MEDIUM;
    a2.type = AlertType::MALFORMED_PACKET;
    a2.rule_name = "Malformed Header";
    a2.description = "Truncated\nHeader";

    std::vector<Alert> alerts = {a1, a2};

    ParsedPacket pkt;
    pkt.is_valid = true;
    pkt.ethertype = EtherType::IPv4;
    pkt.src_ip = "192.168.1.50";
    pkt.dst_ip = "10.0.0.1";
    pkt.src_port = 40000;
    pkt.dst_port = 22;
    pkt.protocol = Protocol::TCP;
    pkt.ip_total_len = 60;
    pkt.timestamp_us = 1000000;
    FlowTracker tracker;
    tracker.update_flow(pkt);
    auto flows = tracker.get_active_flows();

    // JSON escaping check
    std::string json = JSONReporter::generate_report(stats, alerts, flows);
    EXPECT_NE(json.find("\\\"Alpha\\\""), std::string::npos);
    EXPECT_NE(json.find("and\\\\backslash"), std::string::npos);
    EXPECT_NE(json.find("Truncated\\nHeader"), std::string::npos);
    EXPECT_NE(json.find("\"alert_id\": 2"), std::string::npos);

    const std::string json_path =
        (std::filesystem::temp_directory_path() / "netguard_test_report.json").string();
    ScopedOutputRemover g_json{json_path};
    ASSERT_TRUE(JSONReporter::write_to_file(json_path, stats, alerts, flows));
    EXPECT_EQ(read_file_contents(json_path), json);

    // CSV RFC 4180 quoting/escaping check
    const std::string csv_path =
        (std::filesystem::temp_directory_path() / "netguard_test_alerts.csv").string();
    ScopedOutputRemover g_csv{csv_path};
    ASSERT_TRUE(CSVReporter::export_alerts(csv_path, alerts));
    std::string csv = read_file_contents(csv_path);
    EXPECT_NE(csv.find("\"Rule \"\"Alpha\"\", Phase 1\""), std::string::npos);
    EXPECT_NE(csv.find("\"Port scan with \"\"quotes\"\", commas, and\\backslash\""),
              std::string::npos);

    const std::string flows_csv_path =
        (std::filesystem::temp_directory_path() / "netguard_test_flows.csv").string();
    ScopedOutputRemover g_fcsv{flows_csv_path};
    ASSERT_TRUE(CSVReporter::export_flows(flows_csv_path, flows));
    std::string flows_csv = read_file_contents(flows_csv_path);
    EXPECT_NE(flows_csv.find("10.0.0.1,192.168.1.50,22,40000,TCP,1,60"), std::string::npos);

    // Console output check
    std::ostringstream console_out;
    ConsoleReporter::print_summary(stats, alerts, flows, false, console_out);
    EXPECT_NE(console_out.str().find("(2 detected)"), std::string::npos);
    EXPECT_NE(console_out.str().find("PORT_SCAN"), std::string::npos);
    EXPECT_NE(console_out.str().find("MALFORMED_PACKET"), std::string::npos);
    EXPECT_NE(console_out.str().find("10.0.0.1"), std::string::npos);
}
