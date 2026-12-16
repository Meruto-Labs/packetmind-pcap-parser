#!/usr/bin/env python3
"""
PacketMind Open-Source PCAP/PCAPNG Parser & Flow Feature Extractor (MIT License)
By Meruto Labs — Zero-dependency pure Python parser supporting:
  - Classic .pcap (LE/BE, micro/nano) and .pcapng
  - Windows pktmon IEEE 802.11 Wi-Fi + LLC/SNAP captures
  - IPv4, IPv6 (with extension headers), ICMPv6, DNS QNAME entropy
  - Ethernet II, 802.1Q / QinQ VLAN, Linux SLL (113), Linux SLL2 (276), BSD/macOS Loopback (0), Raw IP (101)
  - Mid-stream direction canonicalization & NIC TSO/LRO MTU normalization

For the full Offline ONNX Deep Autoencoder (ROC-AUC 1.000), MITRE ATT&CK Interactive Split-Pane HTML
Forensic Workbench, and SIEM JSON exporter, see PacketMind Pro:
  - Live free browser demo: https://merutolabs.itch.io/packetmind-pro-offline-pcap-network-anomaly-inspector-onnx
  - PacketMind Pro ($39):   https://mertskz.gumroad.com/l/uatnmc
"""
import argparse, json
from packetmind_core import read_pcap_packets, extract_flows_and_features

def main():
    ap = argparse.ArgumentParser(description="Zero-dependency PCAP/PCAPNG flow & forensic feature extractor")
    ap.add_argument("pcap", help="Path to .pcap or .pcapng capture file")
    ap.add_argument("--json", dest="json_out", help="Optional JSON output path")
    args = ap.parse_args()

    pkts = read_pcap_packets(args.pcap)
    flows = extract_flows_and_features(pkts)
    flagged = [f for f in flows if f["rule_reasons"]]
    print(f"[PacketMind OSS] Parsed {len(pkts):,} packets -> {len(flows):,} flows ({len(flagged)} rule-flagged)")
    for f in flagged[:20]:
        print(f"  [ALERT] {f['proto']:6s} {f['src_ip']}:{f['src_port']} -> {f['dst_ip']}:{f['dst_port']} | {', '.join(f['rule_reasons'])}")
    if args.json_out:
        clean = [{k: v for k, v in f.items() if k != "features"} for f in flows]
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump({"packets": len(pkts), "flows": clean}, fh, indent=2)
        print(f"[PacketMind OSS] JSON written to {args.json_out}")

if __name__ == "__main__":
    main()
