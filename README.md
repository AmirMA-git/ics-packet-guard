# ics-packet-guard

<p align="left">
  <a href="https://github.com/AmirMA-git/ics-packet-guard/actions"><img src="https://img.shields.io/github/actions/workflow/status/AmirMA-git/ics-packet-guard/ci.yml?style=flat-square&label=CI" alt="CI Status" /></a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-161314?style=flat-square&logo=cplusplus&logoColor=E0A3AB" alt="C++20" />
  <img src="https://img.shields.io/badge/Protocols-Modbus_TCP_%7C_S7comm-008080?style=flat-square" alt="Protocols" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-2FA37C?style=flat-square" alt="Zero Dependencies" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-B66D77?style=flat-square" alt="MIT License" /></a>
</p>

Passive C++20 deep packet inspector for Modbus TCP and Siemens S7comm captures, with MITRE ATT&CK for ICS rule evaluation and an offline SCADA telemetry HMI.

---

## Background

Industrial networks running Siemens SIMATIC PLCs (`TCP/102`) and Modbus controllers (`TCP/502`) do not tolerate active probing, and air-gapped collector hosts rarely make it easy to ship third-party packet-capture dependencies.

`ics-packet-guard` compiles to a single C++20 binary with no external libraries. It reads standard `libpcap` files directly, decodes Modbus TCP and S7comm frames, flags policy violations against an Engineering Workstation allowlist, and writes JSON telemetry for SIEM pipelines or the bundled offline HMI.

<p align="center">
  <img src="docs/architecture.svg" alt="ICS Packet Guard Inspection Architecture" width="100%" />
</p>

---

## CLI Inspection Preview

<p align="center">
  <img src="docs/cli-preview.svg" alt="ICS Packet Guard CLI Output" width="100%" />
</p>

## SCADA Telemetry Console

`hmi/` contains a static, offline HTML/CSS/JS annunciator console with no external CDN requests. Load any JSON file emitted by `--json` to review Purdue L1–L3 paths, filter alerts by severity, and inspect raw payload bytes.

<p align="center">
  <img src="docs/hmi-preview.png" alt="ICS Packet Guard SCADA Telemetry Console" width="100%" />
</p>

---

## Protocol & Rule Coverage

| Layer | Details |
| :--- | :--- |
| Native PCAP Reader | Parses libpcap global and packet headers (`Ethernet II -> IPv4 -> TCP`) in pure C++20 with no `libpcap` headers required. |
| Modbus TCP (`TCP/502`) | Checks MBAP protocol IDs and frame lengths, decodes function codes (`0x01`–`0x10`, `0x17`, `0x2B`, exceptions `>= 0x80`), and flags malformed framing. |
| Siemens S7comm (`TCP/102`) | Unwraps RFC 1006 TPKT, ISO 8073 COTP (`CR/CC/DT`), and S7 (`0x32`) headers to detect variable writes (`0x05`), block downloads (`0x1A`/`0x1B`), and CPU control/STOP commands (`0x28`, `0x29`). |
| MITRE ATT&CK for ICS | Maps unauthorized writes (`T0855`), safety-register edits (`T0836`), PLC STOP commands (`T0816`), program downloads (`T0843`), and malformed frames (`T0831`). |
| CI & SIEM Export | Emits structured JSON via `--json` and exits with code `2` under `--strict` whenever a `HIGH` or `CRITICAL` alert fires. |

---

## Build

Requires a C++20 compiler (`g++ >= 10` or `clang++ >= 12`). Python 3.8+ is optional for generating synthetic lab captures via `tools/generate_sample_pcap.py`.

```bash
git clone https://github.com/AmirMA-git/ics-packet-guard.git
cd ics-packet-guard
make
```

A multi-stage Alpine container build is also included in `Dockerfile`.

---

## Usage

Run the built-in protocol and policy self-test:

```bash
./ot-sentinel --self-test
```

Generate a synthetic substation capture and inspect it:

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

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--pcap <path>` | *(required)* | Input libpcap capture file (`.pcap`). |
| `--allow-src <ip>` | *(empty)* | Authorized Engineering Workstation IP (repeatable). |
| `--safety-min <addr>` | `40001` | Start of protected safety-critical Modbus register band. |
| `--safety-max <addr>` | `40050` | End of protected safety-critical Modbus register band. |
| `--json <path>` | *(none)* | Output path for JSON telemetry. |
| `--strict` | `false` | Exit with code `2` if any `HIGH` or `CRITICAL` alert triggers. |
| `--self-test` | `false` | Run built-in Modbus TCP, S7comm, and MITRE ICS assertions. |

### Viewing the Offline HMI

```bash
python3 -m http.server 8080 --directory hmi
```

Open `http://127.0.0.1:8080/` and use **LOAD TELEMETRY JSON** to inspect any capture report.

---

## Repository Layout

```text
ics-packet-guard/
├── include/ics_protocols.hpp       # Protocol structs, policy config, public API
├── src/ics_protocols.cpp           # PCAP, Modbus TCP, S7comm parsers & rule engine
├── src/main.cpp                    # CLI entrypoint and self-test suite
├── tools/generate_sample_pcap.py   # Synthetic substation PCAP generator
├── hmi/                            # Offline SCADA telemetry console
├── docs/                           # Architecture SVG, CLI preview, HMI screenshot
├── Dockerfile                      # Multi-stage Alpine build
├── Makefile                        # Build, test, and demo targets
└── .github/workflows/ci.yml        # Automated C++20 CI pipeline
```

---

## Responsible Use & License

Published strictly for authorized defensive OT/ICS monitoring, security auditing, and controlled lab research. Users are solely responsible for authorization and legal compliance; the author accepts no liability for unauthorized use or operational damage. See [LEGAL_NOTICE.md](LEGAL_NOTICE.md) and [SECURITY.md](SECURITY.md).

MIT License. See [LICENSE](LICENSE). Maintained by [Amir M. Alimadadi](https://am-alimadadi.com).
