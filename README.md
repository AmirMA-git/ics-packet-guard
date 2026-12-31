# ot-sentinel-ics

**Zero-dependency C++20 passive OT/ICS deep packet inspector (Modbus TCP & Siemens S7comm) with MITRE ATT&CK for ICS policy alerting and an offline Siemens WinCC / SCADA-styled telemetry HMI.**

> **LEGAL NOTICE & FULL USER LIABILITY DISCLAIMER**
>
> This software is provided **strictly for authorized OT/ICS security defense, passive network auditing, incident response, and controlled laboratory research**.
> **If you use this software or any derivative work to conduct unauthorized monitoring, disrupt industrial control systems, cause physical/financial damage, or engage in illegal activities, you bear 100% sole legal, civil, and criminal responsibility. The author (Amir M. Alimadadi) accepts zero liability under any circumstances.** See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

---

<p align="center">
  <img src="docs/architecture.svg" alt="OT-Sentinel ICS Inspection Architecture" width="100%" />
</p>

## SCADA Telemetry Console Preview

<p align="center">
  <img src="docs/hmi-preview.png" alt="OT-Sentinel Siemens WinCC & Palantir-Inspired SCADA HMI" width="100%" />
</p>

---

## Engineering Capabilities

- **Zero External C++ Dependencies (`C++20`)**: Parses standard libpcap captures (`Ethernet II → IPv4 → TCP`) directly in native C++ without requiring `libpcap` headers, simplifying deployment on hardened air-gapped Linux OT collector appliances.
- **Modbus TCP Dissector (`TCP/502`)**: Validates MBAP protocol IDs and frame lengths, decodes coil/register function codes (`0x01`–`0x10`, `0x17`, `0x2B`, exception codes `>= 0x80`), and flags malformed framing/fuzzing attempts.
- **Siemens S7comm Dissector (`TCP/102`)**: Unwraps RFC 1006 TPKT, ISO 8073 COTP (`CR/CC/DT`), and S7 (`0x32`) headers to detect variable writes (`0x05`), program downloads (`0x1A`/`0x1B`), and CPU state commands (`0x28` PLC Control, `0x29` PLC STOP).
- **MITRE ATT&CK for ICS Rule Engine**:
  - `T0855` — Unauthorized Command Message (writes from non-allowlisted Engineering Workstations)
  - `T0836` — Modify Parameter (writes targeting safety-critical holding register ranges)
  - `T0816` — Device Restart / Shutdown (Siemens S7comm PLC STOP / Control commands)
  - `T0843` — Program Download (block upload/download to PLC CPU)
  - `T0831` — Manipulation of Control / Protocol Malformed Frame
- **Offline Siemens WinCC / Palantir-Inspired HMI (`hmi/`)**: Pure HTML/CSS/JS control-room annunciator displaying Purdue L1–L3 topology, wire-event ledger, severity filters, and raw hex payload inspection directly from CLI JSON exports.

---

## Quick Start (CLI)

```bash
# 1. Build the C++20 inspection engine
make

# 2. Run built-in protocol & MITRE ICS policy self-tests
./ot-sentinel --self-test

# 3. Generate a synthetic substation PCAP (Modbus TCP + Siemens S7comm)
python3 tools/generate_sample_pcap.py samples/substation_modbus_s7.pcap

# 4. Inspect capture with Engineering Workstation allowlist and emit HMI JSON
./ot-sentinel \
  --pcap samples/substation_modbus_s7.pcap \
  --allow-src 10.10.2.5 \
  --safety-min 40001 \
  --safety-max 40050 \
  --json hmi/sample-telemetry.json \
  --strict
```

### Sample CLI Output

```text
========================================================================
 OT-SENTINEL ICS INSPECTION REPORT
========================================================================
 Source PCAP    : samples/substation_modbus_s7.pcap
 Total Packets  : 6
 ICS Frames     : 6 (Modbus TCP: 4 | S7comm: 2 | Malformed: 1)
 Policy Alerts  : 4
------------------------------------------------------------------------
[CRITICAL] OT-0001 | T0855 | UNAUTHORIZED_ICS_WRITE
           pkt=#4 10.10.9.44 -> 10.10.1.10 (MODBUS_TCP)
           Unauthorized MODBUS_TCP write (Write Single Register, addr=40012, val=1000) from non-allowlisted source 10.10.9.44
[CRITICAL] OT-0002 | T0836 | SAFETY_REGISTER_MODIFICATION
           pkt=#4 10.10.9.44 -> 10.10.1.10 (MODBUS_TCP)
           Write targeted safety-critical holding register 40012 (value=1000) on PLC 10.10.1.10
[CRITICAL] OT-0003 | T0816 | S7COMM_PLC_STATE_CONTROL
           pkt=#5 10.10.9.44 -> 10.10.1.11 (S7COMM)
           Critical Siemens S7 PLC control/STOP command (PLC STOP Command) issued from 10.10.9.44 -> 10.10.1.11 [UNAUTHORIZED SOURCE]
[    HIGH] OT-0004 | T0831 | ICS_PROTOCOL_MALFORMED_FRAME
           pkt=#6 10.10.9.44 -> 10.10.1.12 (MODBUS_TCP)
           MODBUS_TCP framing anomaly: Invalid MBAP Protocol ID
```

### Opening the SCADA Telemetry HMI

Serve `hmi/` locally (no build step, no external CDN dependencies):

```bash
python3 -m http.server 8080 --directory hmi
```

Upload any JSON report produced by `--json` via the **LOAD TELEMETRY JSON** button in the top bar.

---

## License

Released under the [MIT License](LICENSE) subject to [LEGAL_NOTICE.md](LEGAL_NOTICE.md).  
Authored by [Amir M. Alimadadi](https://am-alimadadi.com).
