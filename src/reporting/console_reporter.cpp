#include "netguard/reporting/console_reporter.hpp"
#include <iostream>
#include <iomanip>

namespace netguard {

void ConsoleReporter::print_summary(const PipelineStats& stats, const std::vector<Alert>& alerts,
                                    const std::vector<FlowMetrics>& flows, bool use_colors,
                                    std::ostream& out) {
    const std::string RESET = use_colors ? "\033[0m" : "";
    const std::string BOLD = use_colors ? "\033[1m" : "";
    const std::string RED = use_colors ? "\033[31m" : "";
    const std::string GREEN = use_colors ? "\033[32m" : "";
    const std::string YELLOW = use_colors ? "\033[33m" : "";
    const std::string CYAN = use_colors ? "\033[36m" : "";

    out << "\n"
        << BOLD << CYAN
        << "================================================================================\n"
        << "            NETGUARD C++ :: TRAFFIC ANALYZER & IDS ENGINE SUMMARY               \n"
        << "================================================================================\n"
        << RESET;

    out << BOLD << " [Pipeline Statistics]\n" << RESET;
    out << "  - Total Packets Processed: " << stats.total_packets << "\n";
    out << "  - Valid Packets:           " << GREEN << stats.valid_packets << RESET << "\n";
    if (stats.malformed_packets > 0) {
        out << "  - Malformed Packets:       " << RED << stats.malformed_packets << RESET << "\n";
    }
    out << "  - Total Bytes Analyzed:    " << stats.total_bytes << " bytes (" << std::fixed
        << std::setprecision(2) << (stats.total_bytes / (1024.0 * 1024.0)) << " MB)\n";
    out << "  - Processing Time:         " << stats.elapsed_seconds << " sec\n";
    out << "  - Throughput (Packets):    " << BOLD << stats.packets_per_sec << " pkt/sec" << RESET
        << "\n";
    out << "  - Throughput (Bandwidth):  " << BOLD << stats.megabytes_per_sec << " MB/sec" << RESET
        << "\n";

    out << "\n"
        << BOLD << " [Security Intrusion Detection Alerts] (" << (alerts.empty() ? GREEN : RED)
        << alerts.size() << " detected" << RESET << ")\n";

    if (alerts.empty()) {
        out << GREEN << "  [✓] No security threats or suspicious activity detected.\n" << RESET;
    } else {
        out << "  ----------------------------------------------------------------------------\n";
        out << "  ID | Severity | Alert Type         | Source IP -> Dest IP         | Rule\n";
        out << "  ----------------------------------------------------------------------------\n";
        for (const auto& a : alerts) {
            std::string sev_color =
                (a.severity == AlertSeverity::CRITICAL || a.severity == AlertSeverity::HIGH)
                    ? RED
                    : YELLOW;
            out << "  " << std::setw(2) << a.alert_id << " | " << sev_color << std::setw(8)
                << severity_to_string(a.severity) << RESET << " | " << std::setw(18)
                << alert_type_to_string(a.type) << " | " << std::setw(15) << a.src_ip << " -> "
                << std::setw(15) << a.dst_ip << " | " << a.rule_name << "\n";
            out << "     Detail: " << a.description << "\n";
        }
        out << "  ----------------------------------------------------------------------------\n";
    }

    out << "\n" << BOLD << " [Top Network Flows] (" << flows.size() << " active flows)\n" << RESET;
    if (!flows.empty()) {
        out << "  ----------------------------------------------------------------------------\n";
        out << "  Source IP        | Dest IP          | Proto | Packets  | Total Bytes  \n";
        out << "  ----------------------------------------------------------------------------\n";
        size_t print_count = std::min<size_t>(flows.size(), 10);
        for (size_t i = 0; i < print_count; ++i) {
            const auto& f = flows[i];
            out << "  " << std::setw(16) << f.key.src_ip_str() << " | " << std::setw(16)
                << f.key.dst_ip_str() << " | " << std::setw(5) << protocol_to_string(f.key.protocol)
                << " | " << std::setw(8) << f.packet_count << " | " << std::setw(12) << f.byte_count
                << "\n";
        }
        out << "  ----------------------------------------------------------------------------\n";
    }

    out << BOLD << CYAN
        << "================================================================================\n\n"
        << RESET;
}

} // namespace netguard
