#include "ics_protocols.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace otsentinel {

namespace {

inline uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t read_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

std::string ipv4_to_string(const uint8_t* p) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", p[0], p[1], p[2], p[3]);
    return std::string(buf);
}

std::string json_escape(const std::string& in) {
    std::ostringstream oss;
    for (char c : in) {
        switch (c) {
            case '"': oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n"; break;
            case '\r': oss << "\\r"; break;
            case '\t': oss << "\\t"; break;
            default: oss << c; break;
        }
    }
    return oss.str();
}

std::string modbus_fc_name(uint8_t fc, bool& is_write) {
    is_write = false;
    if (fc >= 0x80) {
        return "Exception Response (0x" + bytes_to_hex(&fc, 1) + ")";
    }
    switch (fc) {
        case 0x01: return "Read Coils";
        case 0x02: return "Read Discrete Inputs";
        case 0x03: return "Read Holding Registers";
        case 0x04: return "Read Input Registers";
        case 0x05: is_write = true; return "Write Single Coil";
        case 0x06: is_write = true; return "Write Single Register";
        case 0x0F: is_write = true; return "Write Multiple Coils";
        case 0x10: is_write = true; return "Write Multiple Registers";
        case 0x17: is_write = true; return "Read/Write Multiple Registers";
        case 0x2B: return "Read Device Identification (MEI)";
        default: return "Vendor/Unknown FC";
    }
}

std::string s7_fc_name(uint8_t fc, bool& is_control) {
    is_control = false;
    switch (fc) {
        case 0x04: return "Read Variable";
        case 0x05: is_control = true; return "Write Variable";
        case 0x1A: is_control = true; return "Request Download";
        case 0x1B: is_control = true; return "Download Block";
        case 0x1C: is_control = true; return "Download Ended";
        case 0x1D: is_control = true; return "Start Upload";
        case 0x28: is_control = true; return "PLC Control (PI Service)";
        case 0x29: is_control = true; return "PLC STOP Command";
        case 0xF0: return "Setup Communication";
        default: return "S7 Function";
    }
}

bool is_ip_authorized(const std::string& ip, const std::vector<std::string>& allowlist) {
    if (allowlist.empty()) return false;
    return std::find(allowlist.begin(), allowlist.end(), ip) != allowlist.end();
}

}  // namespace

std::string severity_to_string(Severity s) {
    switch (s) {
        case Severity::INFO: return "INFO";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "INFO";
}

std::string bytes_to_hex(const uint8_t* data, size_t len, size_t max_bytes) {
    std::ostringstream oss;
    const size_t n = std::min(len, max_bytes);
    for (size_t i = 0; i < n; ++i) {
        if (i > 0) oss << ' ';
        oss << std::uppercase << std::hex << std::setw(2) << std::setfill('0')
            << static_cast<unsigned int>(data[i]);
    }
    if (len > max_bytes) oss << " ...";
    return oss.str();
}

bool parse_modbus_tcp(const uint8_t* payload, size_t len, IcsFrameEvent& out) {
    // MBAP header = 7 bytes (TxID:2, ProtoID:2, Length:2, UnitID:1) + at least 1 byte FC
    if (len < 8) return false;

    const uint16_t proto_id = read_be16(payload + 2);
    const uint16_t declared_len = read_be16(payload + 4);
    if (proto_id != 0x0000) {
        out.protocol = "MODBUS_TCP";
        out.malformed = true;
        out.function_name = "Invalid MBAP Protocol ID";
        out.raw_hex = bytes_to_hex(payload, len);
        return true;
    }

    out.protocol = "MODBUS_TCP";
    out.raw_hex = bytes_to_hex(payload, len);

    if (declared_len < 2 || static_cast<size_t>(declared_len) + 6 > len) {
        out.malformed = true;
        out.function_name = "Truncated/Oversized MBAP Length";
        return true;
    }

    const uint8_t fc = payload[7];
    out.function_code = fc;
    out.function_name = modbus_fc_name(fc, out.is_write_or_control);

    if (len >= 12 && (fc == 0x01 || fc == 0x02 || fc == 0x03 || fc == 0x04 ||
                      fc == 0x05 || fc == 0x06 || fc == 0x0F || fc == 0x10)) {
        out.target_address = read_be16(payload + 8);
        out.quantity_or_value = read_be16(payload + 10);
    }
    return true;
}

bool parse_s7comm(const uint8_t* payload, size_t len, IcsFrameEvent& out) {
    // RFC 1006 TPKT (4 bytes: ver=0x03, res=0x00, len:2) + COTP (>=3 bytes)
    if (len < 7 || payload[0] != 0x03 || payload[1] != 0x00) {
        return false;
    }

    const uint16_t tpkt_len = read_be16(payload + 2);
    out.protocol = "S7COMM";
    out.raw_hex = bytes_to_hex(payload, len);

    if (tpkt_len > len || tpkt_len < 7) {
        out.malformed = true;
        out.function_name = "Malformed TPKT Framing";
        return true;
    }

    const uint8_t cotp_len = payload[4];
    const uint8_t cotp_pdu = payload[5];
    const size_t s7_offset = 4 + 1 + static_cast<size_t>(cotp_len);

    if (cotp_pdu != 0xF0) {
        out.function_code = cotp_pdu;
        out.function_name = (cotp_pdu == 0xE0) ? "COTP Connection Request"
                          : (cotp_pdu == 0xD0) ? "COTP Connection Confirm"
                                               : "COTP Control PDU";
        return true;
    }

    // S7comm header: Protocol ID (0x32), ROSCTR, Redundancy(2), PDU Ref(2), ParamLen(2), DataLen(2) = 10 bytes
    if (s7_offset + 10 > len) {
        out.malformed = true;
        out.function_name = "Truncated S7comm Header";
        return true;
    }

    const uint8_t* s7 = payload + s7_offset;
    if (s7[0] != 0x32) {
        out.malformed = true;
        out.function_name = "Unexpected S7 Protocol Magic";
        return true;
    }

    const uint8_t rosctr = s7[1];
    const uint16_t param_len = read_be16(s7 + 6);
    const size_t param_offset = s7_offset + ((rosctr == 0x02 || rosctr == 0x03) ? 12 : 10);

    if (param_len > 0 && param_offset < len) {
        const uint8_t fc = payload[param_offset];
        out.function_code = fc;
        out.function_name = s7_fc_name(fc, out.is_write_or_control);
    } else {
        out.function_name = (rosctr == 0x03) ? "S7 Ack_Data" : "S7 Frame";
    }
    return true;
}

void evaluate_policy(const IcsFrameEvent& ev, const PolicyConfig& policy,
                     std::vector<AlertRecord>& alerts, uint64_t& alert_seq) {
    auto push_alert = [&](Severity sev, const std::string& mitre,
                          const std::string& rule, const std::string& detail) {
        AlertRecord a;
        char id_buf[32];
        std::snprintf(id_buf, sizeof(id_buf), "OT-%04llu",
                      static_cast<unsigned long long>(++alert_seq));
        a.id = id_buf;
        a.packet_index = ev.packet_index;
        a.ts_sec = ev.ts_sec;
        a.severity = sev;
        a.mitre_ics_id = mitre;
        a.rule_name = rule;
        a.src_ip = ev.src_ip;
        a.dst_ip = ev.dst_ip;
        a.protocol = ev.protocol;
        a.detail = detail;
        a.raw_hex = ev.raw_hex;
        alerts.push_back(std::move(a));
    };

    if (ev.malformed) {
        push_alert(Severity::HIGH, "T0831", "ICS_PROTOCOL_MALFORMED_FRAME",
                   ev.protocol + " framing anomaly: " + ev.function_name);
        return;
    }

    const bool authorized = is_ip_authorized(ev.src_ip, policy.authorized_engineering_ips);

    if (ev.protocol == "S7COMM" && (ev.function_code == 0x29 || ev.function_code == 0x28)) {
        push_alert(Severity::CRITICAL, "T0816", "S7COMM_PLC_STATE_CONTROL",
                   "Critical Siemens S7 PLC control/STOP command (" + ev.function_name +
                   ") issued from " + ev.src_ip + " -> " + ev.dst_ip +
                   (authorized ? " [Authorized EWS - Verify Change Window]" : " [UNAUTHORIZED SOURCE]"));
        return;
    }

    if (ev.protocol == "S7COMM" && (ev.function_code == 0x1A || ev.function_code == 0x1B)) {
        push_alert(authorized ? Severity::MEDIUM : Severity::CRITICAL, "T0843",
                   "S7COMM_PROGRAM_DOWNLOAD",
                   "PLC program block download (" + ev.function_name + ") from " + ev.src_ip +
                   (authorized ? " [Allowlisted EWS]" : " [ROGUE HOST]"));
        return;
    }

    if (ev.is_write_or_control) {
        if (!authorized && policy.strict_writes) {
            push_alert(Severity::CRITICAL, "T0855", "UNAUTHORIZED_ICS_WRITE",
                       "Unauthorized " + ev.protocol + " write (" + ev.function_name +
                       ", addr=" + std::to_string(ev.target_address) +
                       ", val=" + std::to_string(ev.quantity_or_value) +
                       ") from non-allowlisted source " + ev.src_ip);
        }

        if (ev.protocol == "MODBUS_TCP" &&
            ev.target_address >= policy.safety_register_min &&
            ev.target_address <= policy.safety_register_max) {
            push_alert(Severity::CRITICAL, "T0836", "SAFETY_REGISTER_MODIFICATION",
                       "Write targeted safety-critical holding register " +
                       std::to_string(ev.target_address) + " (value=" +
                       std::to_string(ev.quantity_or_value) + ") on PLC " + ev.dst_ip);
        }
    }
}

bool inspect_pcap_file(const std::string& path, const PolicyConfig& policy,
                       InspectionReport& report, std::string& error_out) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        error_out = "Unable to open PCAP file: " + path;
        return false;
    }

    uint8_t ghdr[24];
    file.read(reinterpret_cast<char*>(ghdr), sizeof(ghdr));
    if (file.gcount() != sizeof(ghdr)) {
        error_out = "Truncated PCAP global header.";
        return false;
    }

    const uint32_t magic_le = read_le32(ghdr);
    bool big_endian = false;
    if (magic_le == 0xA1B2C3D4u || magic_le == 0xA1B23C4Du) {
        big_endian = false;
    } else if (magic_le == 0xD4C3B2A1u || magic_le == 0x4D3CB2A1u) {
        big_endian = true;
    } else {
        error_out = "Unsupported PCAP magic header (expected standard libpcap format).";
        return false;
    }

    auto rd32 = [&](const uint8_t* p) { return big_endian ? read_be32(p) : read_le32(p); };
    uint64_t alert_seq = 0;

    while (true) {
        uint8_t phdr[16];
        file.read(reinterpret_cast<char*>(phdr), sizeof(phdr));
        if (file.gcount() == 0) break;
        if (file.gcount() != sizeof(phdr)) {
            error_out = "Truncated PCAP packet header.";
            return false;
        }

        const uint32_t ts_sec = rd32(phdr);
        const uint32_t ts_usec = rd32(phdr + 4);
        const uint32_t incl_len = rd32(phdr + 8);
        if (incl_len > 65535u) {
            error_out = "Invalid packet capture length (> 65535 bytes).";
            return false;
        }

        std::vector<uint8_t> buf(incl_len);
        file.read(reinterpret_cast<char*>(buf.data()), incl_len);
        if (static_cast<uint32_t>(file.gcount()) != incl_len) {
            error_out = "Unexpected EOF while reading packet bytes.";
            return false;
        }

        ++report.total_packets;

        // Ethernet II (14 bytes) + IPv4 (>=20 bytes) + TCP (>=20 bytes)
        if (incl_len < 54) continue;
        const uint16_t ethertype = read_be16(buf.data() + 12);
        if (ethertype != 0x0800) continue;

        const uint8_t* ip = buf.data() + 14;
        if ((ip[0] >> 4) != 4) continue;
        const size_t ip_hdr_len = static_cast<size_t>(ip[0] & 0x0F) * 4;
        if (ip_hdr_len < 20 || 14 + ip_hdr_len + 20 > incl_len) continue;
        if (ip[9] != 6) continue;  // TCP only

        const uint8_t* tcp = ip + ip_hdr_len;
        const size_t tcp_hdr_len = static_cast<size_t>((tcp[12] >> 4) & 0x0F) * 4;
        const size_t payload_offset = 14 + ip_hdr_len + tcp_hdr_len;
        if (tcp_hdr_len < 20 || payload_offset >= incl_len) continue;

        const uint16_t src_port = read_be16(tcp);
        const uint16_t dst_port = read_be16(tcp + 2);
        const uint8_t* payload = buf.data() + payload_offset;
        const size_t payload_len = incl_len - payload_offset;

        IcsFrameEvent ev;
        ev.packet_index = report.total_packets;
        ev.ts_sec = ts_sec;
        ev.ts_usec = ts_usec;
        ev.src_ip = ipv4_to_string(ip + 12);
        ev.dst_ip = ipv4_to_string(ip + 16);
        ev.src_port = src_port;
        ev.dst_port = dst_port;

        bool matched = false;
        if (dst_port == 502 || src_port == 502) {
            matched = parse_modbus_tcp(payload, payload_len, ev);
            if (matched) ++report.modbus_frames;
        } else if (dst_port == 102 || src_port == 102) {
            matched = parse_s7comm(payload, payload_len, ev);
            if (matched) ++report.s7comm_frames;
        }

        if (matched) {
            ++report.ics_frames;
            if (ev.malformed) ++report.malformed_frames;
            evaluate_policy(ev, policy, report.alerts, alert_seq);
            report.events.push_back(std::move(ev));
        }
    }

    return true;
}

std::string report_to_json(const InspectionReport& r) {
    std::ostringstream o;
    o << "{\n";
    o << "  \"engine\": \"ot-sentinel-ics/1.0.0\",\n";
    o << "  \"summary\": {\n";
    o << "    \"total_packets\": " << r.total_packets << ",\n";
    o << "    \"ics_frames\": " << r.ics_frames << ",\n";
    o << "    \"modbus_frames\": " << r.modbus_frames << ",\n";
    o << "    \"s7comm_frames\": " << r.s7comm_frames << ",\n";
    o << "    \"malformed_frames\": " << r.malformed_frames << ",\n";
    o << "    \"alert_count\": " << r.alerts.size() << "\n";
    o << "  },\n";

    o << "  \"alerts\": [\n";
    for (size_t i = 0; i < r.alerts.size(); ++i) {
        const auto& a = r.alerts[i];
        o << "    {\n";
        o << "      \"id\": \"" << json_escape(a.id) << "\",\n";
        o << "      \"packet_index\": " << a.packet_index << ",\n";
        o << "      \"ts_sec\": " << a.ts_sec << ",\n";
        o << "      \"severity\": \"" << severity_to_string(a.severity) << "\",\n";
        o << "      \"mitre_ics_id\": \"" << json_escape(a.mitre_ics_id) << "\",\n";
        o << "      \"rule_name\": \"" << json_escape(a.rule_name) << "\",\n";
        o << "      \"src_ip\": \"" << json_escape(a.src_ip) << "\",\n";
        o << "      \"dst_ip\": \"" << json_escape(a.dst_ip) << "\",\n";
        o << "      \"protocol\": \"" << json_escape(a.protocol) << "\",\n";
        o << "      \"detail\": \"" << json_escape(a.detail) << "\",\n";
        o << "      \"raw_hex\": \"" << json_escape(a.raw_hex) << "\"\n";
        o << "    }" << (i + 1 < r.alerts.size() ? "," : "") << "\n";
    }
    o << "  ],\n";

    o << "  \"events\": [\n";
    for (size_t i = 0; i < r.events.size(); ++i) {
        const auto& e = r.events[i];
        o << "    {\n";
        o << "      \"packet_index\": " << e.packet_index << ",\n";
        o << "      \"ts_sec\": " << e.ts_sec << ",\n";
        o << "      \"src_ip\": \"" << json_escape(e.src_ip) << "\",\n";
        o << "      \"dst_ip\": \"" << json_escape(e.dst_ip) << "\",\n";
        o << "      \"src_port\": " << e.src_port << ",\n";
        o << "      \"dst_port\": " << e.dst_port << ",\n";
        o << "      \"protocol\": \"" << json_escape(e.protocol) << "\",\n";
        o << "      \"function_code\": " << static_cast<int>(e.function_code) << ",\n";
        o << "      \"function_name\": \"" << json_escape(e.function_name) << "\",\n";
        o << "      \"target_address\": " << e.target_address << ",\n";
        o << "      \"quantity_or_value\": " << e.quantity_or_value << ",\n";
        o << "      \"is_write_or_control\": " << (e.is_write_or_control ? "true" : "false") << ",\n";
        o << "      \"malformed\": " << (e.malformed ? "true" : "false") << ",\n";
        o << "      \"raw_hex\": \"" << json_escape(e.raw_hex) << "\"\n";
        o << "    }" << (i + 1 < r.events.size() ? "," : "") << "\n";
    }
    o << "  ]\n";
    o << "}\n";
    return o.str();
}

}  // namespace otsentinel
