#include "netguard/reporting/csv_reporter.hpp"
#include <fstream>
#include <string>
#include <string_view>

namespace netguard {

namespace {

std::string escape_csv_field(std::string_view field) {
    bool needs_quotes = field.find_first_of(",\"\r\n") != std::string_view::npos;
    if (!needs_quotes) {
        return std::string(field);
    }
    std::string out;
    out.reserve(field.size() + 4);
    out.push_back('"');
    for (char c : field) {
        if (c == '"') {
            out.push_back('"');
        }
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

} // namespace

bool CSVReporter::export_alerts(const std::string& filepath, const std::vector<Alert>& alerts) {
    std::ofstream file(filepath);
    if (!file.is_open())
        return false;

    file << "AlertID,TimestampUS,Severity,Type,RuleName,SrcIP,DstIP,DstPort,Protocol,MetricValue,"
            "ThresholdValue,Description\n";

    for (const auto& a : alerts) {
        file << a.alert_id << "," << a.timestamp_us << "," << severity_to_string(a.severity) << ","
             << alert_type_to_string(a.type) << "," << escape_csv_field(a.rule_name) << ","
             << escape_csv_field(a.src_ip) << "," << escape_csv_field(a.dst_ip) << "," << a.dst_port
             << "," << protocol_to_string(a.protocol) << "," << a.metric_value << ","
             << a.threshold_value << "," << escape_csv_field(a.description) << "\n";
    }

    return file.good();
}

bool CSVReporter::export_flows(const std::string& filepath, const std::vector<FlowMetrics>& flows) {
    std::ofstream file(filepath);
    if (!file.is_open())
        return false;

    file << "SrcIP,DstIP,SrcPort,DstPort,Protocol,PacketCount,ByteCount,DurationSec,PacketsPerSec,"
            "BytesPerSec\n";

    for (const auto& f : flows) {
        file << escape_csv_field(f.key.src_ip_str()) << "," << escape_csv_field(f.key.dst_ip_str())
             << "," << f.key.src_port << "," << f.key.dst_port << ","
             << protocol_to_string(f.key.protocol) << "," << f.packet_count << "," << f.byte_count
             << "," << f.duration_seconds() << "," << f.packets_per_second() << ","
             << f.bytes_per_second() << "\n";
    }

    return file.good();
}

} // namespace netguard