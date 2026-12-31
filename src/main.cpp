#include "ics_protocols.hpp"

#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <vector>

namespace {

void print_usage() {
    std::cout
        << "ot-sentinel — Passive OT/ICS Deep Packet Inspector (Modbus TCP / Siemens S7comm)\n"
        << "Authorized defense, auditing, and controlled laboratory research ONLY.\n\n"
        << "Usage:\n"
        << "  ot-sentinel --pcap <file.pcap> [options]\n"
        << "  ot-sentinel --self-test\n\n"
        << "Options:\n"
        << "  --pcap <path>          Input libpcap capture file\n"
        << "  --allow-src <ip>       Allowlisted Engineering Workstation IP (repeatable)\n"
        << "  --safety-min <addr>    Safety-critical register range start (default: 40001)\n"
        << "  --safety-max <addr>    Safety-critical register range end   (default: 40050)\n"
        << "  --json <path>          Write structured JSON telemetry for SCADA HMI / SIEM\n"
        << "  --strict               Exit with code 2 if any HIGH or CRITICAL alerts occur\n"
        << "  --self-test            Execute built-in protocol parser & rule verification\n"
        << "  -h, --help             Show this help message\n";
}

int run_self_test() {
    using namespace otsentinel;
    PolicyConfig pol;
    pol.authorized_engineering_ips = {"10.10.2.5"};

    // 1. Valid Modbus TCP Read Holding Registers (FC 0x03)
    const uint8_t mb_read[] = {0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0x9C, 0x41, 0x00, 0x0A};
    IcsFrameEvent ev1;
    ev1.packet_index = 1;
    ev1.src_ip = "10.10.2.5";
    ev1.dst_ip = "10.10.1.10";
    if (!parse_modbus_tcp(mb_read, sizeof(mb_read), ev1) || ev1.function_code != 0x03 || ev1.is_write_or_control) {
        std::cerr << "[FAIL] Modbus read parsing failed.\n";
        return 1;
    }

    // 2. Rogue Modbus Write Single Register (FC 0x06) to safety register 40012 (0x9C4C)
    const uint8_t mb_write[] = {0x00, 0x02, 0x00, 0x00, 0x00, 0x06, 0x01, 0x06, 0x9C, 0x4C, 0x03, 0xE8};
    IcsFrameEvent ev2;
    ev2.packet_index = 2;
    ev2.src_ip = "10.10.9.44";
    ev2.dst_ip = "10.10.1.10";
    if (!parse_modbus_tcp(mb_write, sizeof(mb_write), ev2) || !ev2.is_write_or_control || ev2.target_address != 40012) {
        std::cerr << "[FAIL] Modbus write parsing failed.\n";
        return 1;
    }

    // 3. Siemens S7comm PLC STOP (FC 0x29) over TPKT + COTP DT
    const uint8_t s7_stop[] = {
        0x03, 0x00, 0x00, 0x1D,  // TPKT len=29
        0x02, 0xF0, 0x80,        // COTP DT
        0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x0C, 0x00, 0x00,  // S7 Job header
        0x29, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x50, 0x5F, 0x50, 0x52, 0x4F  // PLC STOP
    };
    IcsFrameEvent ev3;
    ev3.packet_index = 3;
    ev3.src_ip = "10.10.9.44";
    ev3.dst_ip = "10.10.1.11";
    if (!parse_s7comm(s7_stop, sizeof(s7_stop), ev3) || ev3.function_code != 0x29 || !ev3.is_write_or_control) {
        std::cerr << "[FAIL] S7comm PLC STOP parsing failed.\n";
        return 1;
    }

    std::vector<AlertRecord> alerts;
    uint64_t seq = 0;
    evaluate_policy(ev1, pol, alerts, seq);
    evaluate_policy(ev2, pol, alerts, seq);
    evaluate_policy(ev3, pol, alerts, seq);

    if (alerts.size() != 3) {
        std::cerr << "[FAIL] Expected 3 policy alerts (T0855, T0836, T0816), got " << alerts.size() << "\n";
        return 1;
    }

    std::cout << "[PASS] ot-sentinel self-test passed (Modbus TCP + S7comm + 3 MITRE ATT&CK for ICS alerts).\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    using namespace otsentinel;

    std::string pcap_path;
    std::string json_out_path;
    PolicyConfig policy;
    bool strict = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-h" || arg == "--help") {
            print_usage();
            return 0;
        } else if (arg == "--self-test") {
            return run_self_test();
        } else if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (arg == "--allow-src" && i + 1 < argc) {
            policy.authorized_engineering_ips.push_back(argv[++i]);
        } else if (arg == "--safety-min" && i + 1 < argc) {
            policy.safety_register_min = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--safety-max" && i + 1 < argc) {
            policy.safety_register_max = static_cast<uint16_t>(std::stoi(argv[++i]));
        } else if (arg == "--json" && i + 1 < argc) {
            json_out_path = argv[++i];
        } else if (arg == "--strict") {
            strict = true;
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    if (pcap_path.empty()) {
        print_usage();
        return 1;
    }

    InspectionReport report;
    std::string err;
    if (!inspect_pcap_file(pcap_path, policy, report, err)) {
        std::cerr << "[ERROR] " << err << "\n";
        return 1;
    }

    std::cout << "========================================================================\n";
    std::cout << " OT-SENTINEL ICS INSPECTION REPORT\n";
    std::cout << "========================================================================\n";
    std::cout << " Source PCAP    : " << pcap_path << "\n";
    std::cout << " Total Packets  : " << report.total_packets << "\n";
    std::cout << " ICS Frames     : " << report.ics_frames
              << " (Modbus TCP: " << report.modbus_frames
              << " | S7comm: " << report.s7comm_frames
              << " | Malformed: " << report.malformed_frames << ")\n";
    std::cout << " Policy Alerts  : " << report.alerts.size() << "\n";
    std::cout << "------------------------------------------------------------------------\n";

    bool has_severe = false;
    for (const auto& a : report.alerts) {
        if (a.severity == Severity::HIGH || a.severity == Severity::CRITICAL) {
            has_severe = true;
        }
        std::cout << "[" << std::setw(8) << severity_to_string(a.severity) << "] "
                  << a.id << " | " << a.mitre_ics_id << " | " << a.rule_name << "\n"
                  << "           pkt=#" << a.packet_index << " " << a.src_ip << " -> " << a.dst_ip
                  << " (" << a.protocol << ")\n"
                  << "           " << a.detail << "\n";
    }

    if (!json_out_path.empty()) {
        std::ofstream jf(json_out_path);
        if (!jf) {
            std::cerr << "[ERROR] Unable to write JSON output to " << json_out_path << "\n";
            return 1;
        }
        jf << report_to_json(report);
        std::cout << "------------------------------------------------------------------------\n";
        std::cout << " Telemetry JSON written to: " << json_out_path << "\n";
    }

    return (strict && has_severe) ? 2 : 0;
}
