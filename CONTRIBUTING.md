# Contributing to ics-packet-guard

Contributions that strengthen protocol coverage (e.g., DNP3, IEC 60870-5-104, EtherNet/IP), parser fuzzing, or SCADA HMI telemetry clarity are welcome.

## Development Workflow

1. Fork the repository and create a descriptive feature branch (`feat/...` or `fix/...`).
2. Keep the C++20 core free of third-party external library dependencies.
3. Compile cleanly with `-Wall -Wextra -Wpedantic` and verify `make test` passes.
4. Open a Pull Request describing the protocol change, threat model impact, and test evidence.
