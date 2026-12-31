#!/usr/bin/env python3
"""Generate a synthetic industrial substation PCAP containing Modbus TCP & Siemens S7comm frames."""

import socket
import struct
import sys
from pathlib import Path


def ipv4_checksum(header: bytes) -> int:
    if len(header) % 2 == 1:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header)//2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp_frame(src_ip: str, dst_ip: str, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x00\x1b\x1b\x11\x22\x33\x00\x1b\x1b\xaa\xbb\xcc\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 1, 0x50, 0x18, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_wo_cksum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_len, 0x1234, 0x4000, 64, 6, 0,
        socket.inet_aton(src_ip), socket.inet_aton(dst_ip),
    )
    cksum = ipv4_checksum(ip_wo_cksum)
    ip_hdr = ip_wo_cksum[:10] + struct.pack("!H", cksum) + ip_wo_cksum[12:]
    return eth + ip_hdr + tcp_hdr + payload


def write_pcap(out_path: Path) -> None:
    base_ts = 1798723200  # 2027-01-01T00:00:00Z
    packets = [
        # 1. Authorized EWS reading holding registers from Modicon PLC
        (base_ts + 1, "10.10.2.5", "10.10.1.10", 51420, 502,
         bytes.fromhex("0001 0000 0006 01 03 9C41 0008")),
        # 2. Authorized EWS S7comm Setup Communication to Siemens S7-1500 Turbine PLC
        (base_ts + 3, "10.10.2.5", "10.10.1.11", 51421, 102,
         bytes.fromhex("0300 0019 02F080 3201 0000 0001 0008 0000 F000 0001 0001 01E0")),
        # 3. Authorized EWS reading coils from Valve PLC
        (base_ts + 6, "10.10.2.5", "10.10.1.12", 51422, 502,
         bytes.fromhex("0002 0000 0006 01 01 0000 0010")),
        # 4. Rogue host writing safety-critical holding register 40012 (0x9C4C) -> val 1000
        (base_ts + 12, "10.10.9.44", "10.10.1.10", 49102, 502,
         bytes.fromhex("0003 0000 0006 01 06 9C4C 03E8")),
        # 5. Rogue host issuing Siemens S7comm PLC STOP (0x29) to S7-1500 Turbine PLC
        (base_ts + 18, "10.10.9.44", "10.10.1.11", 49103, 102,
         bytes.fromhex("0300 001D 02F080 3201 0000 0002 000C 0000 2900 0000 0000 0950 5F50 524F")),
        # 6. Malformed Modbus TCP fuzzing frame (invalid Protocol ID 0x1337)
        (base_ts + 25, "10.10.9.44", "10.10.1.12", 49104, 502,
         bytes.fromhex("0004 1337 0006 01 06 0001 00FF")),
    ]

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("wb") as fh:
        # Global PCAP header (little-endian, Ethernet linktype=1)
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, src, dst, sp, dp, payload in packets:
            frame = build_tcp_frame(src, dst, sp, dp, payload)
            fh.write(struct.pack("<IIII", ts, 0, len(frame), len(frame)))
            fh.write(frame)


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("samples/substation_modbus_s7.pcap")
    write_pcap(target)
    print(f"Wrote synthetic ICS PCAP: {target}")
