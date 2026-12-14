#!/usr/bin/env python3
"""Generate deterministic synthetic PCAP with normal S1AP/NGAP, malformed Optional IE,
out-of-order IPv4 fragments, and malformed SCTP 0-length chunk for regression testing."""

import argparse
import socket
import struct


def ipv4_checksum(hdr: bytes) -> int:
    total = 0
    for i in range(0, len(hdr), 2):
        total += (hdr[i] << 8) | hdr[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_eth_ipv4(src_ip: str, dst_ip: str, proto: int, payload: bytes, flags_frag: int = 0) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", 0x0800)
    total_len = 20 + len(payload)
    ip_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        0x1234,
        flags_frag,
        64,
        proto,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    csum = ipv4_checksum(ip_no_csum)
    ip = ip_no_csum[:10] + struct.pack("!H", csum) + ip_no_csum[12:]
    return eth + ip + payload


def build_sctp(sport: int, dport: int, vtag: int, chunks: bytes) -> bytes:
    return struct.pack("!HHII", sport, dport, vtag, 0x12345678) + chunks


def chunk_init(ctype: int, init_tag: int, os_cnt: int, mis_cnt: int) -> bytes:
    return struct.pack("!BBHIIHHI", ctype, 0, 20, init_tag, 106496, os_cnt, mis_cnt, 1)


def chunk_data(tsn: int, ppid: int, payload: bytes) -> bytes:
    clen = 16 + len(payload)
    pad = (4 - (clen % 4)) % 4
    return struct.pack("!BBHIHHI", 0, 0x03, clen, tsn, 0, 0, ppid) + payload + (b"\x00" * pad)


def aper_ie(ie_id: int, val: bytes) -> bytes:
    return struct.pack("!HBB", ie_id, 0x00, len(val)) + val


def aper_pdu(pdu_choice: int, proc_code: int, ies: list[bytes]) -> bytes:
    body = b"\x00" + struct.pack("!H", len(ies)) + b"".join(ies)
    return struct.pack("!BBBB", pdu_choice << 5, proc_code, 0x00, len(body)) + body


def generate_pcap(out_path: str) -> None:
    frames: list[tuple[int, int, bytes]] = []
    ts = 1700000000

    # Frame 1 & 2: SCTP INIT + INIT-ACK (5G gNB 10.0.0.1 <-> AMF 10.0.0.2)
    frames.append((ts, 1000, build_eth_ipv4("10.0.0.1", "10.0.0.2", 132,
                  build_sctp(49152, 38412, 0, chunk_init(1, 0x11112222, 10, 16)))))
    frames.append((ts, 2000, build_eth_ipv4("10.0.0.2", "10.0.0.1", 132,
                  build_sctp(38412, 49152, 0x11112222, chunk_init(2, 0x33334444, 20, 8)))))

    # Frame 3: Normal NGSetupRequest (PLMN 460-11, gNB-ID 0x345678, TAC 0x010203)
    ng_setup = aper_pdu(0, 21, [
        aper_ie(27, bytes([0x00, 0x64, 0xF0, 0x11, 0x10, 0x34, 0x56, 0x78])),
        aper_ie(102, bytes([0x00, 0x00, 0x01, 0x02, 0x03, 0x00, 0x64, 0xF0, 0x11])),
    ])
    frames.append((ts, 3000, build_eth_ipv4("10.0.0.1", "10.0.0.2", 132,
                  build_sctp(49152, 38412, 0x33334444, chunk_data(1, 60, ng_setup)))))

    # Frame 4: Normal NGAP InitialUEMessage (RAN-UE=0x7788, NR-CGI=0x123456789, TAC=0x00AABB)
    ng_init_ue = aper_pdu(0, 15, [
        aper_ie(85, bytes([0x40, 0x77, 0x88])),
        aper_ie(121, bytes([0x20, 0x64, 0xF0, 0x11, 0x12, 0x34, 0x56, 0x78, 0x90,
                            0x64, 0xF0, 0x11, 0x00, 0xAA, 0xBB])),
    ])
    frames.append((ts, 4000, build_eth_ipv4("10.0.0.1", "10.0.0.2", 132,
                  build_sctp(49152, 38412, 0x33334444, chunk_data(2, 60, ng_init_ue)))))

    # Frame 5: Normal NGAP UEContextReleaseCommand (AMF-UE=0x2A, RAN-UE=0x7788, Cause=26 RLF)
    ng_rel = aper_pdu(0, 41, [
        aper_ie(114, bytes([0x00, 0x2A, 0x40, 0x77, 0x88])),
        aper_ie(15, bytes([0x03, 0x40])),
    ])
    frames.append((ts, 5000, build_eth_ipv4("10.0.0.2", "10.0.0.1", 132,
                  build_sctp(38412, 49152, 0x11112222, chunk_data(3, 60, ng_rel)))))

    # Frame 6: Normal S1SetupRequest (eNB 10.0.0.3 <-> MME 10.0.0.4, PLMN 460-00, eNB=0x12345)
    s1_setup = aper_pdu(0, 17, [
        aper_ie(59, bytes([0x00, 0x64, 0xF0, 0x00, 0x00, 0x12, 0x34, 0x50])),
        aper_ie(64, bytes([0x00, 0x00, 0x1A, 0x2B, 0x00, 0x64, 0xF0, 0x00])),
    ])
    frames.append((ts, 6000, build_eth_ipv4("10.0.0.3", "10.0.0.4", 132,
                  build_sctp(50000, 36412, 0x55556666, chunk_data(10, 18, s1_setup)))))

    # Frame 7: Normal S1AP InitialUEMessage (eNB-UE=0x1020, PLMN 460-01, TAC=0x0055, Cell=0x0ABCDEF)
    s1_init_ue = aper_pdu(0, 12, [
        aper_ie(8, bytes([0x40, 0x10, 0x20])),
        aper_ie(67, bytes([0x00, 0x64, 0xF0, 0x10, 0x00, 0x55])),
        aper_ie(100, bytes([0x00, 0x64, 0xF0, 0x10, 0x0A, 0xBC, 0xDE, 0xF0])),
    ])
    frames.append((ts, 7000, build_eth_ipv4("10.0.0.3", "10.0.0.4", 132,
                  build_sctp(50000, 36412, 0x55556666, chunk_data(11, 18, s1_init_ue)))))

    # Frame 8: Malformed S1AP Optional IE truncated/OOB (claims 40B in 8B container)
    bad_ie_body = b"\x00\x00\x01" + struct.pack("!HBB", 59, 0x00, 40) + b"\x00\x64\xf0\x00"
    bad_s1 = struct.pack("!BBBB", 0x00, 17, 0x00, len(bad_ie_body)) + bad_ie_body
    frames.append((ts, 8000, build_eth_ipv4("10.0.0.3", "10.0.0.4", 132,
                  build_sctp(50000, 36412, 0x55556666, chunk_data(12, 18, bad_s1)))))

    # Frame 9 & 10: Out-of-order IPv4 fragments (frag #2 arrives before frag #1)
    frames.append((ts, 9000, build_eth_ipv4("10.0.0.5", "10.0.0.6", 132, b"\xAA" * 16, flags_frag=0x0010)))
    frames.append((ts, 9500, build_eth_ipv4("10.0.0.5", "10.0.0.6", 132, b"\xBB" * 16, flags_frag=0x2000)))

    # Frame 11: Malformed SCTP 0-length chunk bomb
    bad_sctp = build_sctp(50000, 36412, 0x55556666, struct.pack("!BBH", 0, 0, 0) + b"\x00" * 12)
    frames.append((ts, 10000, build_eth_ipv4("10.0.0.3", "10.0.0.4", 132, bad_sctp)))

    with open(out_path, "wb") as fp:
        fp.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for sec, usec, raw in frames:
            fp.write(struct.pack("<IIII", sec, usec, len(raw), len(raw)))
            fp.write(raw)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="demo.pcap", help="Output PCAP path")
    args = ap.parse_args()
    generate_pcap(args.out)


if __name__ == "__main__":
    main()
