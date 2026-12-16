"""
PacketMind Core — Pure-Python RFC PCAP/PCAPNG Binary Parser & 18-Feature Flow Extractor.
Zero Scapy/C-compiler dependencies. Works identically in Google Colab Pro (training)
and offline analyst workstations (inference).
"""
import math
import socket
import struct
from collections import Counter, defaultdict
from typing import Dict, List, Tuple

FEATURE_NAMES = [
    "log_pkt_count",
    "log_total_bytes",
    "mean_pkt_size",
    "std_pkt_size",
    "duration_sec",
    "pkts_per_sec",
    "bytes_per_sec",
    "fwd_bwd_pkt_ratio",
    "fwd_bwd_byte_ratio",
    "syn_ratio",
    "fin_ratio",
    "rst_ratio",
    "ack_ratio",
    "iat_mean",
    "iat_cv",              # Low CV with regular interval = strong C2 beacon signal
    "dst_port_norm",
    "src_unique_dst_ports_log",  # High = port scan signal
    "dns_entropy_max",     # High (>3.6 bits) = DNS tunneling / DGA signal
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def parse_dns_qname(udp_payload: bytes) -> str:
    """Extract query domain name from raw DNS UDP payload (RFC 1035)."""
    if len(udp_payload) < 13:
        return ""
    idx = 12
    labels = []
    while idx < len(udp_payload):
        ln = udp_payload[idx]
        if ln == 0:
            break
        if ln > 63 or idx + 1 + ln > len(udp_payload):
            break
        try:
            labels.append(udp_payload[idx + 1 : idx + 1 + ln].decode("ascii", errors="ignore"))
        except Exception:
            break
        idx += 1 + ln
    return ".".join(labels)


def _locate_ip_layer(raw: bytes, link_type: int = 1):
    """
    Locate (eth_type, ip_offset) across Ethernet, 802.1Q/QinQ VLAN, Linux SLL/SLL2,
    BSD/macOS Loopback, Raw IP, IEEE 802.11 Wi-Fi + LLC/SNAP (including Windows pktmon
    Wi-Fi captures marked link_type=1), and Radiotap headers.
    """
    if link_type in (101, 12):  # Raw IP
        if len(raw) >= 20:
            v = raw[0] >> 4
            if v == 4:
                return 0x0800, 0
            if v == 6:
                return 0x86DD, 0
        return None, 0

    if link_type == 0:  # BSD / macOS Loopback (4-byte AF_INET / AF_INET6)
        if len(raw) >= 24:
            fam_le = struct.unpack("<I", raw[:4])[0]
            fam_be = struct.unpack(">I", raw[:4])[0]
            if fam_le == 2 or fam_be == 2:
                return 0x0800, 4
            if fam_le in (24, 28, 30) or fam_be in (24, 28, 30):
                return 0x86DD, 4
        return None, 0

    if link_type == 113:  # Linux cooked SLL
        if len(raw) >= 36:
            et = struct.unpack("!H", raw[14:16])[0]
            off = 16
            for _ in range(3):
                if et in (0x8100, 0x88A8, 0x9100) and len(raw) >= off + 4:
                    et = struct.unpack("!H", raw[off + 2 : off + 4])[0]
                    off += 4
                else:
                    break
            if et in (0x0800, 0x86DD):
                return et, off
        return None, 0

    if link_type == 276:  # Linux cooked SLL2 (modern tcpdump -i any)
        if len(raw) >= 40:
            et = struct.unpack("!H", raw[0:2])[0]
            off = 20
            for _ in range(3):
                if et in (0x8100, 0x88A8, 0x9100) and len(raw) >= off + 4:
                    et = struct.unpack("!H", raw[off + 2 : off + 4])[0]
                    off += 4
                else:
                    break
            if et in (0x0800, 0x86DD):
                return et, off
        return None, 0

    # Standard Ethernet II (including stacked 802.1Q / 802.1ad QinQ VLAN tags)
    if link_type == 1 and len(raw) >= 34:
        et = struct.unpack("!H", raw[12:14])[0]
        off = 14
        for _ in range(4):
            if et in (0x8100, 0x88A8, 0x9100) and len(raw) >= off + 4:
                et = struct.unpack("!H", raw[off + 2 : off + 4])[0]
                off += 4
            else:
                break
        if et in (0x0800, 0x86DD):
            return et, off

    # IEEE 802.11 Wi-Fi Data / QoS Data + LLC/SNAP (also emitted by Windows pktmon on Wi-Fi NICs!)
    if link_type in (1, 105, 127) and len(raw) >= 34:
        snap_idx = raw.find(b"\xaa\xaa\x03\x00\x00\x00", 0, min(len(raw), 96))
        if snap_idx >= 0 and snap_idx + 8 < len(raw):
            et = struct.unpack("!H", raw[snap_idx + 6 : snap_idx + 8])[0]
            if et in (0x0800, 0x86DD):
                return et, snap_idx + 8

    return None, 0


def _parse_ip_packet(raw: bytes, link_type: int = 1):
    """Parse Ethernet/Wi-Fi/Raw IPv4 or IPv6 frame into normalized packet dict or None."""
    eth_type, offset = _locate_ip_layer(raw, link_type)
    if eth_type is None:
        return None

    if eth_type == 0x0800:
        if len(raw) < offset + 20:
            return None
        ver_ihl = raw[offset]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        if ihl < 20 or len(raw) < offset + ihl:
            return None
        total_len = struct.unpack("!H", raw[offset + 2 : offset + 4])[0]
        proto = raw[offset + 9]
        src_ip = socket.inet_ntoa(raw[offset + 12 : offset + 16])
        dst_ip = socket.inet_ntoa(raw[offset + 16 : offset + 20])
        l4_off = offset + ihl
    elif eth_type == 0x86DD:
        if len(raw) < offset + 40:
            return None
        if (raw[offset] >> 4) != 6:
            return None
        payload_len = struct.unpack("!H", raw[offset + 4 : offset + 6])[0]
        total_len = 40 + payload_len
        proto = raw[offset + 6]
        src_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 8 : offset + 24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, raw[offset + 24 : offset + 40])
        l4_off = offset + 40
    else:
        return None

    src_port = 0
    dst_port = 0
    tcp_flags = 0
    dns_qname = ""

    if proto == 6 and len(raw) >= l4_off + 14:  # TCP
        src_port, dst_port = struct.unpack("!HH", raw[l4_off : l4_off + 4])
        tcp_flags = raw[l4_off + 13]
    elif proto == 17 and len(raw) >= l4_off + 8:  # UDP
        src_port, dst_port = struct.unpack("!HH", raw[l4_off : l4_off + 4])
        if dst_port == 53 or src_port == 53:
            dns_qname = parse_dns_qname(raw[l4_off + 8 :])
    elif proto in (1, 58):  # ICMP / ICMPv6
        src_port, dst_port = 0, 0

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "proto": proto,
        "src_port": src_port,
        "dst_port": dst_port,
        "length": max(len(raw), total_len),
        "tcp_flags": tcp_flags,
        "dns_qname": dns_qname,
    }


def read_pcap_packets(pcap_path: str) -> List[dict]:
    """Read classic libpcap (.pcap) or .pcapng files using pure Python stdlib."""
    with open(pcap_path, "rb") as f:
        data = f.read()

    if len(data) < 24:
        raise ValueError("File is too small to be a valid PCAP/PCAPNG capture.")

    magic = data[:4]
    packets: List[dict] = []

    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        little = magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1")
        nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
        endian = "<" if little else ">"
        _, _, _, _, _, _, link_type = struct.unpack(endian + "IHHiIII", data[:24])
        pos = 24
        while pos + 16 <= len(data):
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(endian + "IIII", data[pos : pos + 16])
            pos += 16
            if pos + incl_len > len(data):
                break
            pkt_bytes = data[pos : pos + incl_len]
            pos += incl_len
            parsed = _parse_ip_packet(pkt_bytes, link_type)
            if parsed is not None:
                parsed["ts"] = ts_sec + ts_sub / (1e9 if nano else 1e6)
                parsed["length"] = max(parsed["length"], orig_len)
                packets.append(parsed)
    elif magic == b"\x0a\x0d\x0d\x0a":
        # PCAPNG minimal block parser (IDB + EPB)
        pos = 0
        link_types: List[int] = []
        while pos + 12 <= len(data):
            btype, blen = struct.unpack("<II", data[pos : pos + 8])
            if blen < 12 or pos + blen > len(data):
                break
            if btype == 0x00000001 and blen >= 20:  # IDB
                lt = struct.unpack("<H", data[pos + 8 : pos + 10])[0]
                link_types.append(lt)
            elif btype == 0x00000006 and blen >= 32:  # EPB
                iface_id, ts_hi, ts_lo, cap_len, orig_len = struct.unpack("<IIIII", data[pos + 8 : pos + 28])
                lt = link_types[iface_id] if iface_id < len(link_types) else 1
                pkt_bytes = data[pos + 28 : pos + 28 + cap_len]
                parsed = _parse_ip_packet(pkt_bytes, lt)
                if parsed is not None:
                    parsed["ts"] = ((ts_hi << 32) | ts_lo) / 1e6
                    parsed["length"] = max(parsed["length"], orig_len)
                    packets.append(parsed)
            pos += blen
    else:
        raise ValueError(f"Unsupported PCAP magic header: {magic.hex()}")

    return packets


def extract_flows_and_features(packets: List[dict]) -> List[dict]:
    """
    Aggregate packets into bidirectional 5-tuple flows and compute the 18 normalized ML features
    plus analyst-readable metadata & deterministic security heuristics.
    """
    # Track host-level fan-out (unique destination ports per src_ip -> dst_ip) for port scan detection
    src_dst_ports: Dict[Tuple[str, str], set] = defaultdict(set)
    for p in packets:
        if p["dst_port"] > 0:
            src_dst_ports[(p["src_ip"], p["dst_ip"])].add(p["dst_port"])

    # Group into bidirectional flows
    flow_map: Dict[tuple, List[dict]] = defaultdict(list)
    flow_initiator: Dict[tuple, Tuple[str, int]] = {}

    for p in packets:
        ep1 = (p["src_ip"], p["src_port"])
        ep2 = (p["dst_ip"], p["dst_port"])
        if ep1 <= ep2:
            key = (ep1[0], ep1[1], ep2[0], ep2[1], p["proto"])
        else:
            key = (ep2[0], ep2[1], ep1[0], ep1[1], p["proto"])
        if key not in flow_initiator:
            flow_initiator[key] = (p["src_ip"], p["src_port"])
        flow_map[key].append(p)

    results = []
    proto_names = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}
    well_known_server_ports = {21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 445, 587, 993, 995, 1433, 3306, 3389, 5432, 6379, 8080, 8443}

    def _is_multicast_or_broadcast(ip: str) -> bool:
        if ip.startswith("ff") or ip.startswith("FF") or ip == "255.255.255.255":
            return True
        if "." in ip:
            try:
                first_oct = int(ip.split(".")[0])
                if 224 <= first_oct <= 239 or ip.endswith(".255"):
                    return True
            except ValueError:
                pass
        return False

    for key, pkts in flow_map.items():
        pkts.sort(key=lambda x: x["ts"])
        init_ip, init_port = flow_initiator[key]
        first = pkts[0]
        src_ip = first["src_ip"]
        dst_ip = first["dst_ip"]
        src_port = first["src_port"]
        dst_port = first["dst_port"]
        proto = first["proto"]

        # Canonicalize mid-stream captures: if first captured packet is from a well-known server port
        # to an ephemeral client port (and isn't a client SYN), flip direction so client is src.
        first_is_syn = bool((first["tcp_flags"] & 0x02) and not (first["tcp_flags"] & 0x10))
        if not first_is_syn and (src_port <= 1024 or src_port in well_known_server_ports) and dst_port >= 1024 and dst_port > src_port:
            src_ip, dst_ip = dst_ip, src_ip
            src_port, dst_port = dst_port, src_port
            init_ip, init_port = src_ip, src_port

        n = len(pkts)
        sizes = [p["length"] for p in pkts]
        total_bytes = sum(sizes)
        # Clamp per-packet sizes to standard wire MTU (1514B) for distribution features so
        # Windows/Linux NIC TSO/LRO/RSC coalesced super-frames don't skew std_pkt_size.
        wire_sizes = [min(s, 1514) for s in sizes]
        mean_sz = sum(wire_sizes) / n
        var_sz = sum((s - mean_sz) ** 2 for s in wire_sizes) / n
        std_sz = math.sqrt(var_sz)

        duration = max(0.0, pkts[-1]["ts"] - pkts[0]["ts"])
        eff_dur = max(duration, 0.001)
        pkts_per_sec = min(n / eff_dur, 50000.0)
        bytes_per_sec = min(total_bytes / eff_dur, 1e8)

        fwd_pkts = 0
        fwd_bytes = 0
        syn = fin = rst = ack = 0
        dns_names = []
        dns_ent_max = 0.0

        for p in pkts:
            if p["src_ip"] == init_ip and p["src_port"] == init_port:
                fwd_pkts += 1
                fwd_bytes += p["length"]
            fl = p["tcp_flags"]
            if fl & 0x02:
                syn += 1
            if fl & 0x01:
                fin += 1
            if fl & 0x04:
                rst += 1
            if fl & 0x10:
                ack += 1
            if p["dns_qname"]:
                dns_names.append(p["dns_qname"])
                # Check leftmost subdomain label entropy for DNS tunneling
                first_label = p["dns_qname"].split(".")[0]
                ent = shannon_entropy(first_label)
                if ent > dns_ent_max:
                    dns_ent_max = ent

        bwd_pkts = max(0, n - fwd_pkts)
        bwd_bytes = max(0, total_bytes - fwd_bytes)
        fwd_bwd_pkt_ratio = fwd_pkts / (bwd_pkts + 1.0)
        fwd_bwd_byte_ratio = fwd_bytes / (bwd_bytes + 1.0)

        iats = [pkts[i]["ts"] - pkts[i - 1]["ts"] for i in range(1, n)]
        if iats:
            iat_mean = sum(iats) / len(iats)
            iat_std = math.sqrt(sum((x - iat_mean) ** 2 for x in iats) / len(iats))
            iat_cv = iat_std / (iat_mean + 1e-6)
        else:
            iat_mean = 0.0
            iat_cv = 1.0

        fanout = len(src_dst_ports.get((src_ip, dst_ip), set()))
        features = [
            math.log1p(n),
            math.log1p(total_bytes),
            mean_sz / 1500.0,
            std_sz / 1500.0,
            min(duration, 600.0) / 60.0,
            math.log1p(pkts_per_sec),
            math.log1p(bytes_per_sec),
            math.log1p(fwd_bwd_pkt_ratio),
            math.log1p(fwd_bwd_byte_ratio),
            syn / n,
            fin / n,
            rst / n,
            ack / n,
            min(iat_mean, 60.0) / 10.0,
            min(iat_cv, 5.0),
            min(dst_port, 65535) / 65535.0,
            math.log1p(fanout),
            dns_ent_max / 5.0,
        ]

        # Deterministic explainability tags (combined with ML Autoencoder error at inference)
        reasons = []
        mitre = []
        if fanout >= 12 and (syn / n) >= 0.45:
            reasons.append(f"Port Scan Fan-Out ({fanout} unique dst ports, SYN ratio {syn/n:.0%})")
            mitre.append("T1046 Network Service Discovery")
        if dns_ent_max >= 3.65 and any(len(q.split(".")[0]) >= 18 for q in dns_names):
            reasons.append(f"High-Entropy DNS Subdomain ({dns_ent_max:.2f} bits — possible DNS tunneling)")
            mitre.append("T1071.004 DNS Tunneling")
        is_mcast = _is_multicast_or_broadcast(dst_ip)
        if not is_mcast and n >= 8 and iat_mean >= 1.5 and iat_cv <= 0.12:
            reasons.append(f"Periodic C2 Beaconing (interval ~{iat_mean:.2f}s, jitter CV={iat_cv:.3f})")
            mitre.append("T1071 Application Layer Protocol")
        if total_bytes >= 150000 and fwd_bwd_byte_ratio >= 8.0:
            reasons.append(f"Asymmetric Outbound Data Spike ({total_bytes/1024:.1f} KB, fwd/bwd={fwd_bwd_byte_ratio:.1f}x)")
            mitre.append("T1048 Exfiltration Over Alternative Protocol")
        if dst_port in (22, 3389, 23, 445) and n >= 18 and (rst / n >= 0.15 or syn / n >= 0.25):
            reasons.append(f"Credential Brute-Force Pattern on port {dst_port} ({n} pkts)")
            mitre.append("T1110 Brute Force")
        if proto in (1, 17) and n >= 30 and pkts_per_sec >= 25.0 and bwd_pkts == 0:
            reasons.append(f"One-Way {proto_names.get(proto, proto)} Flood ({pkts_per_sec:.1f} pkt/s)")
            mitre.append("T1498 Network Denial of Service")

        results.append({
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "proto": proto_names.get(proto, str(proto)),
            "start_ts": pkts[0]["ts"],
            "duration": round(duration, 3),
            "packets": n,
            "bytes": total_bytes,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "fanout_ports": fanout,
            "dns_entropy": round(dns_ent_max, 3),
            "dns_sample": dns_names[0] if dns_names else "",
            "iat_mean": round(iat_mean, 3),
            "iat_cv": round(iat_cv, 3),
            "is_multicast": is_mcast,
            "features": features,
            "rule_reasons": reasons,
            "mitre": sorted(set(mitre)),
        })

    return results
