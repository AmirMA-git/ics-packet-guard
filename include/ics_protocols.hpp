#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace otsentinel {

enum class Severity {
    INFO,
    MEDIUM,
    HIGH,
    CRITICAL
};

struct IcsFrameEvent {
    uint64_t packet_index = 0;
    uint32_t ts_sec = 0;
    uint32_t ts_usec = 0;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    std::string protocol;      // "MODBUS_TCP" or "S7COMM"
    uint8_t function_code = 0;
    std::string function_name;
    uint16_t target_address = 0;
    uint16_t quantity_or_value = 0;
    bool is_write_or_control = false;
    bool malformed = false;
    std::string raw_hex;
};

struct AlertRecord {
    std::string id;
    uint64_t packet_index = 0;
    uint32_t ts_sec = 0;
    Severity severity = Severity::INFO;
    std::string mitre_ics_id;
    std::string rule_name;
    std::string src_ip;
    std::string dst_ip;
    std::string protocol;
    std::string detail;
    std::string raw_hex;
};

struct PolicyConfig {
    std::vector<std::string> authorized_engineering_ips;
    uint16_t safety_register_min = 40001;
    uint16_t safety_register_max = 40050;
    bool strict_writes = true;
};

struct InspectionReport {
    uint64_t total_packets = 0;
    uint64_t ics_frames = 0;
    uint64_t modbus_frames = 0;
    uint64_t s7comm_frames = 0;
    uint64_t malformed_frames = 0;
    std::vector<IcsFrameEvent> events;
    std::vector<AlertRecord> alerts;
};

std::string severity_to_string(Severity s);
std::string bytes_to_hex(const uint8_t* data, size_t len, size_t max_bytes = 32);
bool parse_modbus_tcp(const uint8_t* payload, size_t len, IcsFrameEvent& out);
bool parse_s7comm(const uint8_t* payload, size_t len, IcsFrameEvent& out);
void evaluate_policy(const IcsFrameEvent& ev, const PolicyConfig& policy,
                     std::vector<AlertRecord>& alerts, uint64_t& alert_seq);
bool inspect_pcap_file(const std::string& path, const PolicyConfig& policy,
                       InspectionReport& report, std::string& error_out);
std::string report_to_json(const InspectionReport& report);

}  // namespace otsentinel
