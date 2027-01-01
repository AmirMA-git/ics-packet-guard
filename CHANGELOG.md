# Changelog

All notable changes to ics-packet-guard are documented in this file.

## [1.0.0] - 2027-01-01

### Added
- Zero-dependency C++20 passive libpcap dissector for Modbus TCP (port 502) and Siemens S7comm over ISO-on-TCP (port 102).
- MITRE ATT&CK for ICS policy evaluation (T0855, T0836, T0816, T0843, T0831) with Engineering Workstation allowlist and safety-critical register bounds.
- Offline HTML/CSS/JS SCADA telemetry HMI (hmi/) with Purdue L1-L3 topology view and raw hex frame inspector.
- Multi-stage Alpine Dockerfile, SECURITY.md, CONTRIBUTING.md, and GitHub Actions C++20 CI pipeline.