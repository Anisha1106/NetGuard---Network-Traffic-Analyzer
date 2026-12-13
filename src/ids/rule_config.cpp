#include "netguard/ids/rule_config.hpp"
#include <cctype>
#include <charconv>
#include <fstream>
#include <limits>
#include <sstream>

namespace netguard {

namespace {

void skip_ws(const std::string& s, size_t& pos) {
    while (pos < s.size() && std::isspace(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
}

bool parse_json_string(const std::string& s, size_t& pos, std::string& out, std::string& err) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '"') {
        err = "Expected '\"' at offset " + std::to_string(pos);
        return false;
    }
    ++pos;
    out.clear();
    while (pos < s.size()) {
        char c = s[pos++];
        if (c == '"') {
            return true;
        }
        if (c == '\\') {
            if (pos >= s.size()) {
                err = "Unterminated escape in JSON string";
                return false;
            }
            char esc = s[pos++];
            switch (esc) {
            case '"':
                out.push_back('"');
                break;
            case '\\':
                out.push_back('\\');
                break;
            case '/':
                out.push_back('/');
                break;
            case 'n':
                out.push_back('\n');
                break;
            case 'r':
                out.push_back('\r');
                break;
            case 't':
                out.push_back('\t');
                break;
            default:
                err = "Unsupported escape sequence in JSON string";
                return false;
            }
        } else if (static_cast<unsigned char>(c) < 0x20) {
            err = "Unescaped control character in JSON string";
            return false;
        } else {
            out.push_back(c);
        }
    }
    err = "Unterminated JSON string";
    return false;
}

bool parse_json_bool(const std::string& s, size_t& pos, bool& out, std::string& err) {
    skip_ws(s, pos);
    if (s.compare(pos, 4, "true") == 0 &&
        (pos + 4 == s.size() ||
         (!std::isalnum(static_cast<unsigned char>(s[pos + 4])) && s[pos + 4] != '_'))) {
        out = true;
        pos += 4;
        return true;
    }
    if (s.compare(pos, 5, "false") == 0 &&
        (pos + 5 == s.size() ||
         (!std::isalnum(static_cast<unsigned char>(s[pos + 5])) && s[pos + 5] != '_'))) {
        out = false;
        pos += 5;
        return true;
    }
    err = "Expected boolean at offset " + std::to_string(pos);
    return false;
}

bool parse_json_uint64(const std::string& s, size_t& pos, uint64_t& out, std::string& err) {
    skip_ws(s, pos);
    if (pos >= s.size() || !std::isdigit(static_cast<unsigned char>(s[pos]))) {
        err = "Expected non-negative integer at offset " + std::to_string(pos);
        return false;
    }
    size_t start = pos;
    while (pos < s.size() && std::isdigit(static_cast<unsigned char>(s[pos]))) {
        ++pos;
    }
    // Reject trailing decimal or exponent tokens as invalid integer
    if (pos < s.size() && (s[pos] == '.' || s[pos] == 'e' || s[pos] == 'E')) {
        err = "Expected integer (not floating point) at offset " + std::to_string(start);
        return false;
    }
    uint64_t val = 0;
    auto res = std::from_chars(s.data() + start, s.data() + pos, val);
    if (res.ec != std::errc{} || res.ptr != s.data() + pos) {
        err = "Integer out of range at offset " + std::to_string(start);
        return false;
    }
    out = val;
    return true;
}

template <typename T>
bool parse_json_uint(const std::string& s, size_t& pos, T& out, std::string& err) {
    uint64_t tmp = 0;
    if (!parse_json_uint64(s, pos, tmp, err)) {
        return false;
    }
    if (tmp > std::numeric_limits<T>::max()) {
        err = "Integer value exceeds target field range";
        return false;
    }
    out = static_cast<T>(tmp);
    return true;
}

bool parse_ports_array(const std::string& s, size_t& pos, std::unordered_set<uint16_t>& ports,
                       std::string& err) {
    skip_ws(s, pos);
    if (pos >= s.size() || s[pos] != '[') {
        err = "Expected '[' for suspicious_ports array";
        return false;
    }
    ++pos;
    ports.clear();
    skip_ws(s, pos);
    if (pos < s.size() && s[pos] == ']') {
        ++pos;
        return true;
    }
    while (pos < s.size()) {
        uint16_t port = 0;
        if (!parse_json_uint<uint16_t>(s, pos, port, err)) {
            return false;
        }
        ports.insert(port);
        skip_ws(s, pos);
        if (pos >= s.size()) {
            err = "Unterminated suspicious_ports array";
            return false;
        }
        if (s[pos] == ',') {
            ++pos;
            continue;
        }
        if (s[pos] == ']') {
            ++pos;
            return true;
        }
        err = "Expected ',' or ']' in suspicious_ports array";
        return false;
    }
    err = "Unterminated suspicious_ports array";
    return false;
}

} // namespace

bool RuleConfig::validate(std::string* error_msg) const {
    auto fail = [error_msg](const std::string& msg) {
        if (error_msg)
            *error_msg = msg;
        return false;
    };

    if (port_scan_threshold_ports == 0) {
        return fail("port_scan_threshold_ports must be > 0");
    }
    if (port_scan_window_us == 0) {
        return fail("port_scan_window_us must be > 0");
    }
    if (traffic_spike_bytes_per_sec == 0) {
        return fail("traffic_spike_bytes_per_sec must be > 0");
    }
    if (traffic_spike_window_us == 0) {
        return fail("traffic_spike_window_us must be > 0");
    }
    if (connection_spike_syn_per_sec == 0) {
        return fail("connection_spike_syn_per_sec must be > 0");
    }
    if (connection_spike_window_us == 0) {
        return fail("connection_spike_window_us must be > 0");
    }
    if (cleanup_interval_us == 0) {
        return fail("cleanup_interval_us must be > 0");
    }
    if (flow_idle_timeout_us == 0) {
        return fail("flow_idle_timeout_us must be > 0");
    }
    return true;
}

RuleConfig RuleConfig::load_default() {
    return RuleConfig{};
}

bool RuleConfig::load_from_file(const std::string& filepath, RuleConfig& out_config,
                                std::string* error_msg) {
    auto fail = [error_msg](const std::string& msg) {
        if (error_msg)
            *error_msg = msg;
        return false;
    };

    std::ifstream file(filepath);
    if (!file.is_open()) {
        return fail("Unable to open configuration file: " + filepath);
    }

    std::ostringstream buffer;
    buffer << file.rdbuf();
    const std::string content = buffer.str();

    RuleConfig config = load_default();
    size_t pos = 0;
    std::string err;

    skip_ws(content, pos);
    if (pos >= content.size() || content[pos] != '{') {
        return fail("Malformed JSON: expected '{' at start of configuration");
    }
    ++pos;

    skip_ws(content, pos);
    if (pos < content.size() && content[pos] == '}') {
        ++pos;
        skip_ws(content, pos);
        if (pos != content.size()) {
            return fail("Malformed JSON: trailing characters after '}'");
        }
        if (!config.validate(error_msg)) {
            return false;
        }
        out_config = std::move(config);
        return true;
    }

    while (pos < content.size()) {
        std::string key;
        if (!parse_json_string(content, pos, key, err)) {
            return fail("Malformed JSON key: " + err);
        }

        skip_ws(content, pos);
        if (pos >= content.size() || content[pos] != ':') {
            return fail("Malformed JSON: expected ':' after key \"" + key + "\"");
        }
        ++pos;

        bool ok = true;
        if (key == "enable_port_scan_detection") {
            ok = parse_json_bool(content, pos, config.enable_port_scan_detection, err);
        } else if (key == "port_scan_threshold_ports") {
            ok = parse_json_uint(content, pos, config.port_scan_threshold_ports, err);
        } else if (key == "port_scan_window_us") {
            ok = parse_json_uint(content, pos, config.port_scan_window_us, err);
        } else if (key == "enable_traffic_spike_detection") {
            ok = parse_json_bool(content, pos, config.enable_traffic_spike_detection, err);
        } else if (key == "traffic_spike_bytes_per_sec") {
            ok = parse_json_uint(content, pos, config.traffic_spike_bytes_per_sec, err);
        } else if (key == "traffic_spike_window_us") {
            ok = parse_json_uint(content, pos, config.traffic_spike_window_us, err);
        } else if (key == "enable_connection_spike_detection") {
            ok = parse_json_bool(content, pos, config.enable_connection_spike_detection, err);
        } else if (key == "connection_spike_syn_per_sec") {
            ok = parse_json_uint(content, pos, config.connection_spike_syn_per_sec, err);
        } else if (key == "connection_spike_window_us") {
            ok = parse_json_uint(content, pos, config.connection_spike_window_us, err);
        } else if (key == "enable_anomaly_detection") {
            ok = parse_json_bool(content, pos, config.enable_anomaly_detection, err);
        } else if (key == "detect_xmas_scans") {
            ok = parse_json_bool(content, pos, config.detect_xmas_scans, err);
        } else if (key == "detect_null_scans") {
            ok = parse_json_bool(content, pos, config.detect_null_scans, err);
        } else if (key == "detect_suspicious_ports") {
            ok = parse_json_bool(content, pos, config.detect_suspicious_ports, err);
        } else if (key == "detect_dns_anomalies") {
            ok = parse_json_bool(content, pos, config.detect_dns_anomalies, err);
        } else if (key == "suspicious_ports") {
            ok = parse_ports_array(content, pos, config.suspicious_ports, err);
        } else if (key == "cleanup_interval_us") {
            ok = parse_json_uint(content, pos, config.cleanup_interval_us, err);
        } else if (key == "flow_idle_timeout_us") {
            ok = parse_json_uint(content, pos, config.flow_idle_timeout_us, err);
        } else {
            return fail("Unknown configuration key: \"" + key + "\"");
        }

        if (!ok) {
            return fail("Invalid value for \"" + key + "\": " + err);
        }

        skip_ws(content, pos);
        if (pos >= content.size()) {
            return fail("Malformed JSON: unexpected end of file");
        }
        if (content[pos] == ',') {
            ++pos;
            continue;
        }
        if (content[pos] == '}') {
            ++pos;
            skip_ws(content, pos);
            if (pos != content.size()) {
                return fail("Malformed JSON: trailing characters after '}'");
            }
            if (!config.validate(error_msg)) {
                return false;
            }
            out_config = std::move(config);
            return true;
        }
        return fail("Malformed JSON: expected ',' or '}' at offset " + std::to_string(pos));
    }

    return fail("Malformed JSON: unexpected end of object");
}

RuleConfig RuleConfig::load_from_file(const std::string& filepath) {
    RuleConfig config;
    if (!load_from_file(filepath, config, nullptr)) {
        return load_default();
    }
    return config;
}

bool RuleConfig::save_to_file(const std::string& filepath) const {
    std::ofstream file(filepath);
    if (!file.is_open())
        return false;

    file << "{\n"
         << "  \"enable_port_scan_detection\": " << (enable_port_scan_detection ? "true" : "false")
         << ",\n"
         << "  \"port_scan_threshold_ports\": " << port_scan_threshold_ports << ",\n"
         << "  \"port_scan_window_us\": " << port_scan_window_us << ",\n"
         << "  \"enable_traffic_spike_detection\": "
         << (enable_traffic_spike_detection ? "true" : "false") << ",\n"
         << "  \"traffic_spike_bytes_per_sec\": " << traffic_spike_bytes_per_sec << ",\n"
         << "  \"traffic_spike_window_us\": " << traffic_spike_window_us << ",\n"
         << "  \"enable_connection_spike_detection\": "
         << (enable_connection_spike_detection ? "true" : "false") << ",\n"
         << "  \"connection_spike_syn_per_sec\": " << connection_spike_syn_per_sec << ",\n"
         << "  \"connection_spike_window_us\": " << connection_spike_window_us << ",\n"
         << "  \"enable_anomaly_detection\": " << (enable_anomaly_detection ? "true" : "false")
         << ",\n"
         << "  \"detect_xmas_scans\": " << (detect_xmas_scans ? "true" : "false") << ",\n"
         << "  \"detect_null_scans\": " << (detect_null_scans ? "true" : "false") << ",\n"
         << "  \"detect_suspicious_ports\": " << (detect_suspicious_ports ? "true" : "false")
         << ",\n"
         << "  \"detect_dns_anomalies\": " << (detect_dns_anomalies ? "true" : "false") << ",\n"
         << "  \"cleanup_interval_us\": " << cleanup_interval_us << ",\n"
         << "  \"flow_idle_timeout_us\": " << flow_idle_timeout_us << "\n"
         << "}\n";
    return file.good();
}

} // namespace netguard