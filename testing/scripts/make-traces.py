#!/usr/bin/env python3
"""Generate the synthetic test traces in testing/traces (requires scapy).

Every packet is built here, so the expected values in the tests follow from
the bytes and timestamps below rather than from Zeek's output. TCP option
bytes are written verbatim (including malformed ones) and checksums are left
at 0, so the tests run Zeek with -C.

usage: make-traces.py OUTPUT_DIR
"""
import struct
import sys
from pathlib import Path

from scapy.all import (GRE, IP, PPP, Loopback, UDP, VXLAN, CookedLinux, Dot1Q, Ether, IPv6, IPv6ExtHdrDestOpt,
                       IPv6ExtHdrHopByHop, PPPoE, Raw, wrpcap)
from scapy.contrib.mpls import MPLS
from scapy.layers.tls.handshake import TLSClientHello, TLSServerHello, TLSServerHelloDone
from scapy.layers.tls.extensions import TLS_Ext_ALPN, ProtocolName
from scapy.layers.tls.record import TLS, TLSChangeCipherSpec

OUT = Path(sys.argv[1])
T0 = 1700000000.0

# Linux-like SYN and SYN-ACK options: MSS 1460, SACK permitted, timestamps, NOP, window scale 7
SYN_OPTS = bytes.fromhex("020405b4" "0402" "080a0000000100000000" "01" "030307")
SYNACK_OPTS = bytes.fromhex("020405b4" "0402" "080a0000000200000001" "01" "030307")


def tcp(sport, dport, seq, ack, flags, opts=b"", payload=b"", window=64240):
    """Raw TCP header + options (padded to 4 bytes with EOL) + payload, checksum 0."""
    opts = opts + b"\x00" * (-len(opts) % 4)
    off = (20 + len(opts)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, off << 4, flags, window, 0, 0)
    return hdr + opts + payload


SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def handshake(c, s, cp, sp, syn_opts=SYN_OPTS, synack_opts=SYNACK_OPTS, ttl_c=64, ttl_s=57, v6=False, t=T0,
              rtt=0.040):
    """SYN, SYN-ACK, ACK as (time, is_orig, ttl, tcp bytes)."""
    return [(t, True, ttl_c, tcp(cp, sp, 1000, 0, SYN, syn_opts)),
            (t + rtt, False, ttl_s, tcp(sp, cp, 5000, 1001, SYN | ACK, synack_opts, window=65160)),
            (t + rtt + 0.001, True, ttl_c, tcp(cp, sp, 1001, 5001, ACK))]


def ip_pkt(c, s, is_orig, ttl, seg, v6=False, ext=()):
    src, dst = (c, s) if is_orig else (s, c)
    if v6:
        p = IPv6(src=src, dst=dst, hlim=ttl)
        for e in ext:
            p = p / e
        return p / Raw(seg)  # scapy sets the last next-header to 59 for Raw; fixed below
    return IP(src=src, dst=dst, ttl=ttl, flags="DF", proto=6) / Raw(seg)


def fix_v6_nh(p):
    """Point the last IPv6 next-header at TCP (6)."""
    layer = p.getlayer(IPv6)
    last = layer
    while last.payload is not None and not isinstance(last.payload, Raw):
        last = last.payload
    last.nh = 6
    return p


def write(name, frames, linktype=None):
    pkts = []
    for t, p in frames:
        p.time = t
        pkts.append(p)
    kw = {"linktype": linktype} if linktype is not None else {}
    wrpcap(str(OUT / name), pkts, **kw)


def conn_frames(c, s, cp, sp, wrap, **kw):
    v6 = kw.pop("v6", False)
    ext = kw.pop("ext", ())
    out = []
    for t, is_orig, ttl, seg in handshake(c, s, cp, sp, v6=v6, **kw):
        p = ip_pkt(c, s, is_orig, ttl, seg, v6=v6, ext=ext)
        if v6:
            p = fix_v6_nh(p)
        out.append((t, wrap(p)))
    return out


def main():
    OUT.mkdir(parents=True, exist_ok=True)

    # TCP SYN metadata over link layers and encapsulations other than plain Ethernet
    write("tcp-ether.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40000, 443, lambda p: Ether() / p))
    write("tcp-null.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40001, 443, lambda p: Loopback(type=2) / p))
    write("tcp-raw.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40002, 443, lambda p: p), linktype=101)
    write("tcp-sll.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40003, 443,
                                      lambda p: CookedLinux(proto=0x0800) / p))
    write("tcp-qinq.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40004, 443,
                                       lambda p: Ether(type=0x88a8) / Dot1Q(vlan=10, type=0x8100) / Dot1Q(vlan=20) / p))
    write("tcp-pppoe.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40005, 443,
                                        lambda p: Ether() / PPPoE(sessionid=1) / PPP(proto=0x0021) / p))
    write("tcp-mpls.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40006, 443,
                                       lambda p: Ether(type=0x8847) / MPLS(label=100, s=1, ttl=64) / p))
    write("tcp-gre.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40007, 443,
                                      lambda p: Ether() / IP(src="192.0.2.1", dst="192.0.2.2", ttl=255) / GRE(proto=0x0800) / p))
    write("tcp-vxlan.pcap", conn_frames("10.0.0.1", "10.0.0.2", 40008, 443,
                                        lambda p: Ether() / IP(src="192.0.2.1", dst="192.0.2.2", ttl=255)
                                        / UDP(sport=50000, dport=4789) / VXLAN(vni=42) / Ether() / p))
    write("tcp-ipv6-ext.pcap", conn_frames("2001:db8::1", "2001:db8::2", 40009, 443, lambda p: Ether() / p,
                                           v6=True, ext=(IPv6ExtHdrHopByHop(), IPv6ExtHdrDestOpt())))

    # Unusual and malformed TCP options in the SYN (each a separate connection, plain Ethernet)
    odd = [
        ("eol-padding", bytes.fromhex("020405b400000000")),
        ("nop-only", bytes.fromhex("01010101")),
        ("after-eol", bytes.fromhex("020405b4000103030700000000")),
        ("zero-length", bytes.fromhex("020405b408000101")),
        ("overrun", bytes.fromhex("020405b408140101")),
        ("kind-without-length", bytes.fromhex("01010108")),
        ("length-one", bytes.fromhex("0201020405b4")),
    ]
    frames = []
    for i, (_, opts) in enumerate(odd):
        frames += conn_frames("10.1.0.1", "10.1.0.2", 41000 + i, 80, lambda p: Ether() / p, syn_opts=opts,
                              t=T0 + i)
    write("tcp-options-odd.pcap", frames)

    # Non-TCP TTL: a DNS flow whose first captured packet is the server's reply (Zeek flips it so
    # the client is the originator), an ordinary client-first flow, and a GRE-encapsulated flow
    # whose outer and inner TTLs differ.
    c, s = "10.2.0.10", "10.2.0.53"
    dns_q = bytes.fromhex("000801000001000000000000016103746573740000010001")
    dns_r = bytes.fromhex("000781800001000000000000016103746573740000010001")
    write("udp-ttl.pcap", [
        (T0, Ether() / IP(src=s, dst=c, ttl=253) / UDP(sport=53, dport=42001) / Raw(dns_r)),
        (T0 + 0.5, Ether() / IP(src=c, dst=s, ttl=61) / UDP(sport=42001, dport=53) / Raw(dns_q)),
        (T0 + 1.0, Ether() / IP(src=c, dst=s, ttl=62) / UDP(sport=42002, dport=53) / Raw(dns_q)),
        (T0 + 1.01, Ether() / IP(src=s, dst=c, ttl=254) / UDP(sport=53, dport=42002) / Raw(dns_r)),
        (T0 + 2.0, Ether() / IP(src="192.0.2.1", dst="192.0.2.2", ttl=255) / GRE(proto=0x0800)
         / IP(src=c, dst=s, ttl=63) / UDP(sport=42003, dport=53) / Raw(dns_q)),
        (T0 + 2.01, Ether() / IP(src="192.0.2.2", dst="192.0.2.1", ttl=250) / GRE(proto=0x0800)
         / IP(src=s, dst=c, ttl=252) / UDP(sport=53, dport=42003) / Raw(dns_r)),
    ])

    # The same on one host (loopback): both ends have the same address, so only the ports tell
    # which side sent the first packet (the reply, TTL 253; the query has TTL 61).
    lo = "127.0.0.1"
    write("udp-ttl-same-host.pcap", [
        (T0, Ether() / IP(src=lo, dst=lo, ttl=253) / UDP(sport=53, dport=42011) / Raw(dns_r)),
        (T0 + 0.5, Ether() / IP(src=lo, dst=lo, ttl=61) / UDP(sport=42011, dport=53) / Raw(dns_q)),
    ])

    # A TCP connection that stays open for 30 minutes (one small exchange per minute)
    c, s = "10.3.0.1", "10.3.0.2"
    frames = [(t, Ether() / ip_pkt(c, s, o, ttl, seg)) for t, o, ttl, seg in handshake(c, s, 43000, 8443)]
    seq_c, seq_s = 1001, 5001
    for m in range(1, 31):
        t = T0 + 60 * m
        frames.append((t, Ether() / ip_pkt(c, s, True, 64, tcp(43000, 8443, seq_c, seq_s, PSH | ACK, payload=b"ping"))))
        seq_c += 4
        frames.append((t + 0.04, Ether() / ip_pkt(c, s, False, 57, tcp(8443, 43000, seq_s, seq_c, PSH | ACK, payload=b"pong"))))
        seq_s += 4
    write("tcp-long.pcap", frames)

    # TLS: one handshake straight after the TCP handshake and one after an SMTP STARTTLS exchange.
    # The ClientHello is sent 3 ms after the handshake ACK in both.
    ch = bytes(TLS(version=0x0301, msg=[TLSClientHello(version=0x0303, ciphers=[0x002f, 0x0035])]))
    sh = bytes(TLS(version=0x0303, msg=[TLSServerHello(version=0x0303, cipher=0x002f), TLSServerHelloDone()]))
    point = b"\x04" + b"\x11" * 64                       # ECDHE client public key (content irrelevant)
    cke_body = struct.pack("!B", len(point)) + point
    cke_hs = struct.pack("!B", 16) + len(cke_body).to_bytes(3, "big") + cke_body
    cke = struct.pack("!BHH", 22, 0x0303, len(cke_hs)) + cke_hs
    cke_ccs = cke + bytes(TLS(version=0x0303, type=20, msg=[TLSChangeCipherSpec()]))
    ccs = bytes(TLS(version=0x0303, type=20, msg=[TLSChangeCipherSpec()]))

    def tls_conn(cp, sp, preamble):
        c, s = "10.4.0.1", "10.4.0.2"
        hs = handshake(c, s, cp, sp)
        frames = [(t, Ether() / ip_pkt(c, s, o, ttl, seg)) for t, o, ttl, seg in hs]
        t = hs[-1][0]
        seq = {True: 1001, False: 5001}

        def send(when, is_orig, data):
            seg = tcp(cp if is_orig else sp, sp if is_orig else cp, seq[is_orig], seq[not is_orig], PSH | ACK,
                      payload=data)
            seq[is_orig] += len(data)
            frames.append((when, Ether() / ip_pkt(c, s, is_orig, 64 if is_orig else 57, seg)))

        for dt, is_orig, data in preamble:
            t += dt
            send(t, is_orig, data)
        send(t + 0.003, True, ch)
        send(t + 0.003 + 0.065, False, sh)
        send(t + 0.003 + 0.065 + 0.002, True, cke_ccs)
        send(t + 0.003 + 0.065 + 0.002 + 0.065, False, ccs)
        return frames

    write("tls-direct.pcap", tls_conn(44000, 443, []))
    smtp = [(0.020, False, b"220 mail.test ESMTP\r\n"), (0.002, True, b"EHLO client.test\r\n"),
            (0.040, False, b"250-mail.test\r\n250 STARTTLS\r\n"), (0.002, True, b"STARTTLS\r\n"),
            (0.040, False, b"220 2.0.0 Ready to start TLS\r\n")]
    write("smtp-starttls.pcap", tls_conn(44001, 25, smtp))

    # A ServerHello whose ALPN extension has an empty protocol list (invalid, but possible on the wire)
    c, s = "10.5.0.1", "10.5.0.2"
    ch = bytes(TLS(version=0x0301, msg=[TLSClientHello(version=0x0303, ciphers=[0x002f],
                                                       ext=[TLS_Ext_ALPN(protocols=[ProtocolName(protocol=b"h2")])])]))
    sh = bytes(TLSServerHello(version=0x0303, cipher=0x002f, ext=[TLS_Ext_ALPN(protocols=[])]))
    rec = struct.pack("!BHH", 22, 0x0303, len(sh)) + sh + bytes(TLS(version=0x0303, msg=[TLSServerHelloDone()]))
    frames = [(t, Ether() / ip_pkt(c, s, o, ttl, seg)) for t, o, ttl, seg in handshake(c, s, 45000, 443)]
    frames.append((T0 + 0.044, Ether() / ip_pkt(c, s, True, 64, tcp(45000, 443, 1001, 5001, PSH | ACK, payload=ch))))
    frames.append((T0 + 0.1, Ether() / ip_pkt(c, s, False, 57, tcp(443, 45000, 5001, 1001 + len(ch), PSH | ACK, payload=rec))))
    write("tls-alpn-empty-server.pcap", frames)


if __name__ == "__main__":
    main()
