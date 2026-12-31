# ics-packet-guard

<p align="left">
  <a href="https://github.com/AmirMA-git/ics-packet-guard/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/ics-packet-guard/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-161314?style=flat-square&logo=cplusplus&logoColor=E0A3AB" alt="C++20" />
  <img src="https://img.shields.io/badge/Protocols-Modbus_TCP_%7C_S7comm-008080?style=flat-square" alt="Protocols" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-2FA37C?style=flat-square" alt="Zero Dependencies" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

**Passive, zero-dependency C++20 deep packet inspector for Industrial Control Systems (Modbus TCP & Siemens S7comm), pairing deterministic MITRE ATT&CK for ICS policy evaluation with an offline SCADA telemetry HMI.**

---

## Overview & Motivation

Industrial control networks running Siemens SIMATIC PLCs (`TCP/102`) and Modicon/Modbus controllers (`TCP/502`) are sensitive to active scanning and often operate inside air-gapped facilities where installing heavy runtime dependencies is impractical.

`ics-packet-guard` addresses this gap with a single-binary **C++20 passive inspection engine** that reads standard `libpcap` captures directly—requiring zero external packet-capture libraries or runtime packages—and outputs structured telemetry for SIEM ingestion or offline review in a control-room HMI.

<p align="center">
  <img src="docs/architecture.svg" alt="ICS Packet Guard Inspection Architecture" width="100%" />
</p>

---

## CLI Inspection Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="ICS Packet Guard CLI Output" width="100%" />
</p>

## SCADA Telemetry Console Preview

The repository includes an offline, zero-CDN HTML/CSS/JavaScript telemetry console (`hmi/`) modeled on industrial annunciator layouts. Operators can load any JSON telemetry file emitted by the CLI to inspect Purdue L1–L3 communication paths, alarm severity filters, and raw hexadecimal payloads.

<p align="center">
  <img src="docs/hmi-preview.png" alt="ICS Packet Guard SCADA Telemetry Console" width="100%" />
</p>

---

## Key Capabilities

| Layer | Implementation Details |
| :--- | :--- |
| **Native PCAP Dissector** | Parses libpcap global/packet headers (`Ethernet II → IPv4 → TCP`) in pure C++20 without `libpcap` headers, simplifying air-gapped Linux deployment. |
| **Modbus TCP (`TCP/502`)** | Validates MBAP protocol IDs and declared lengths; decodes coils, discrete inputs, holding/input registers (`0x01`–`0x10`, `0x17`, `0x2B`), exception codes (`>= 0x80`), and framing anomalies. |
| **Siemens S7comm (`TCP/102`)** | Unwraps RFC 1006 TPKT, ISO 8073 COTP (`CR/CC/DT`), and S7 (`0x32`) headers to identify variable writes (`0x05`), program downloads (`0x1A`/`0x1B`), and CPU state commands (`0x28`, `0x29`). |
| **MITRE ATT&CK for ICS Policy** | Evaluates allowlisted Engineering Workstation (EWS) IPs and safety-critical register bands, mapping findings to `T0855`, `T0836`, `T0816`, `T0843`, and `T0831`. |
| **CI & SIEM Integration** | Supports `--strict` non-zero exit gating (exit code `2` on `HIGH`/`CRITICAL` alerts) and structured JSON export (`--json`). |

---

## Prerequisites & Build

- **Compiler**: Any C++20-compliant compiler (`g++ >= 10` or `clang++ >= 12`)
- **Optional**: Python 3.8+ for generating synthetic laboratory PCAP fixtures (`tools/generate_sample_pcap.py`)

```bash
git clone https://github.com/AmirMA-git/ics-packet-guard.git
cd ics-packet-guard
make
```

---

## Usage Guide

### 1. Run Built-in Protocol & Policy Self-Tests

```bash
./ot-sentinel --self-test
```

### 2. Generate a Synthetic Lab Capture & Inspect It

```bash
python3 tools/generate_sample_pcap.py samples/substation_modbus_s7.pcap

./ot-sentinel \
  --pcap samples/substation_modbus_s7.pcap \
  --allow-src 10.10.2.5 \
  --safety-min 40001 \
  --safety-max 40050 \
  --json hmi/sample-telemetry.json \
  --strict
```

### CLI Options Reference

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--pcap <path>` | *(required)* | Input libpcap capture file (`.pcap`). |
| `--allow-src <ip>` | *(empty)* | Authorized Engineering Workstation IP address (repeatable). |
| `--safety-min <addr>` | `40001` | Start of protected safety-critical Modbus register range. |
| `--safety-max <addr>` | `40050` | End of protected safety-critical Modbus register range. |
| `--json <path>` | *(none)* | Write structured JSON telemetry for SIEM pipelines or the HMI console. |
| `--strict` | `false` | Return exit code `2` if any `HIGH` or `CRITICAL` policy alert is triggered. |
| `--self-test` | `false` | Execute built-in Modbus TCP, S7comm, and MITRE ICS verification tests. |

### Opening the Offline SCADA HMI

```bash
python3 -m http.server 8080 --directory hmi
```

Open `http://127.0.0.1:8080/` and click **LOAD TELEMETRY JSON** to inspect any capture report generated by the CLI.

---

## Repository Structure

```text
ics-packet-guard/
├── include/ics_protocols.hpp       # Protocol models, policy config, and public API
├── src/ics_protocols.cpp           # PCAP, Modbus TCP, S7comm dissectors & MITRE engine
├── src/main.cpp                    # CLI entrypoint and built-in self-test harness
├── tools/generate_sample_pcap.py   # Synthetic substation PCAP fixture generator
├── hmi/                            # Offline Siemens-inspired SCADA telemetry console
├── docs/                           # Architecture SVG and rendered HMI preview
├── Makefile                        # Build, test, and demo targets
└── .github/workflows/ci.yml        # Automated C++20 build & regression pipeline
```

---

## Responsible Use & Legal Notice

This software is published strictly for **authorized defensive OT/ICS monitoring, security auditing, and controlled laboratory research**. Any individual or organization using this software bears **sole legal, operational, and financial responsibility** for ensuring proper authorization and compliance with applicable laws; the author accepts zero liability for unauthorized use or operational damage. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md).

## License

Released under the [MIT License](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
