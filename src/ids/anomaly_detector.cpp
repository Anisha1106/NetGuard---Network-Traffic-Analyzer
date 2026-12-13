#include "netguard/ids/anomaly_detector.hpp"
#include <sstream>

namespace netguard {

AnomalyDetector::AnomalyDetector(const RuleConfig& config, std::shared_ptr<AlertIdGenerator> id_gen)
    : config_(config), id_gen_(id_gen ? std::move(id_gen) : AlertIdGenerator::default_instance()),
      id_gen_ptr_(id_gen_.get()) {}

void AnomalyDetector::inspect(const ParsedPacket& pkt, std::vector<Alert>& alerts) {
    if (!config_.enable_anomaly_detection) {
        return;
    }

    AlertIdGenerator* id_gen = id_gen_ptr_.load(std::memory_order_acquire);

    // Check for malformed packets
    if (!pkt.is_valid) {
        Alert alert;
        alert.alert_id = id_gen->next_id();
        alert.timestamp_us = pkt.timestamp_us;
        alert.severity = AlertSeverity::MEDIUM;
        alert.type = AlertType::MALFORMED_PACKET;
        alert.rule_name = "Malformed Packet Header";
        alert.src_ip = pkt.src_ip;
        alert.dst_ip = pkt.dst_ip;
        alert.description = "Packet failed parsing: " + pkt.error_message;
        alerts.push_back(std::move(alert));
        return;
    }

    if (pkt.protocol == Protocol::TCP) {
        // Xmas Scan Detection
        if (config_.detect_xmas_scans && pkt.tcp_flags.is_xmas()) {
            Alert alert;
            alert.alert_id = id_gen->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::HIGH;
            alert.type = AlertType::XMAS_SCAN;
            alert.rule_name = "TCP Xmas Stealth Scan";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = Protocol::TCP;
            alert.description = "Stealth Xmas scan detected (FIN, PSH, URG flags set)";
            alerts.push_back(std::move(alert));
        }

        // Null Scan Detection
        if (config_.detect_null_scans && pkt.tcp_flags.is_null()) {
            Alert alert;
            alert.alert_id = id_gen->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::HIGH;
            alert.type = AlertType::NULL_SCAN;
            alert.rule_name = "TCP Null Stealth Scan";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = Protocol::TCP;
            alert.description = "Stealth Null scan detected (No TCP flags set)";
            alerts.push_back(std::move(alert));
        }
    }

    // Suspicious Port Check
    if (config_.detect_suspicious_ports) {
        if (config_.suspicious_ports.count(pkt.dst_port) > 0) {
            Alert alert;
            alert.alert_id = id_gen->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::MEDIUM;
            alert.type = AlertType::SUSPICIOUS_PORT;
            alert.rule_name = "Suspicious Destination Port Contact";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = pkt.protocol;

            std::ostringstream ss;
            ss << "Traffic targeting suspicious / high-risk port " << pkt.dst_port;
            alert.description = ss.str();
            alert.metric_value = static_cast<double>(pkt.dst_port);

            alerts.push_back(std::move(alert));
        }
    }

    // DNS Anomaly Check (RFC 1035: 12-byte header minimum, 512-byte classic UDP DNS limit)
    if (config_.detect_dns_anomalies && pkt.protocol == Protocol::UDP &&
        (pkt.dst_port == 53 || pkt.src_port == 53)) {
        if (pkt.payload_len < 12 || pkt.payload_len > 512) {
            Alert alert;
            alert.alert_id = id_gen->next_id();
            alert.timestamp_us = pkt.timestamp_us;
            alert.severity = AlertSeverity::MEDIUM;
            alert.type = AlertType::DNS_ANOMALY;
            alert.rule_name = "DNS Payload Size Anomaly";
            alert.src_ip = pkt.src_ip;
            alert.dst_ip = pkt.dst_ip;
            alert.dst_port = pkt.dst_port;
            alert.protocol = Protocol::UDP;

            std::ostringstream ss;
            ss << "Unusual UDP DNS payload length (" << pkt.payload_len
               << " bytes; expected 12..512 bytes).";
            alert.description = ss.str();
            alert.metric_value = static_cast<double>(pkt.payload_len);
            alert.threshold_value = (pkt.payload_len < 12) ? 12.0 : 512.0;

            alerts.push_back(std::move(alert));
        }
    }
}

void AnomalyDetector::periodic_check(uint64_t current_time_us, std::vector<Alert>& alerts) {
    (void)current_time_us;
    (void)alerts;
}

void AnomalyDetector::reset() {}

void AnomalyDetector::set_alert_id_generator(std::shared_ptr<AlertIdGenerator> generator) {
    if (!generator)
        return;
    id_gen_ = std::move(generator);
    id_gen_ptr_.store(id_gen_.get(), std::memory_order_release);
}

} // namespace netguard