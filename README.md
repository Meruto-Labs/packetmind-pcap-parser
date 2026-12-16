# PacketMind PCAP/PCAPNG Parser (Pure Python, Zero Dependencies)

A battle-tested, zero-dependency Python stdlib parser and bidirectional flow extractor for `.pcap` and `.pcapng` captures — built specifically to handle the real-world OS capture quirks that break naive parsers:

- **Windows `pktmon etl2pcap` Wi-Fi captures** (IEEE 802.11 Data/QoS Data + LLC/SNAP frames labeled `link_type=1`)
- **Full IPv4 & IPv6** (including IPv6 Hop-by-Hop / Routing / Fragment extension headers & ICMPv6)
- **Linux `tcpdump -i any`** (both legacy SLL `113` and modern Ubuntu/Debian SLL2 `276`)
- **macOS / BSD Loopback (`lo0`, `link_type=0`)** & **802.1Q / QinQ double-VLAN tags**
- **Mid-stream direction canonicalization** & **Windows/Linux NIC TSO/LRO MTU normalization**
- **18 ML-ready flow features + 6 deterministic MITRE ATT&CK heuristics** (SYN Port Scan, DNS Tunneling entropy, C2 Beaconing jitter, Outbound Exfiltration, Auth Brute Force, UDP/ICMP Flood)

## Try It Live in Your Browser (100% Local, Zero Uploads)
Drop any `.pcap` or `.pcapng` file directly into our free client-side workbench (runs 100% offline in your browser):
👉 **[Launch PacketMind Lite (Free Browser Workbench)](https://merutolabs.itch.io/packetmind-pro-offline-pcap-network-anomaly-inspector-onnx)**

## Quick Start (Pure Python 3.9+, No Scapy / No C Compiler)
```bash
python inspect_pcap.py your_capture.pcapng --json flows.json
```

### Capture Live Windows Traffic Without Installing Wireshark (Admin PowerShell)
```powershell
pktmon start --capture --pkt-size 0 --file-name live.etl
Start-Sleep -Seconds 15
pktmon stop
pktmon etl2pcap live.etl --out live.pcapng
python inspect_pcap.py live.pcapng
```

## Need Offline Deep Learning Anomaly Detection + Interactive Forensic Reports?
**[PacketMind Pro ($39 — One-Time, 100% Offline)](https://mertskz.gumroad.com/l/uatnmc)** adds:
- Trained **PyTorch Deep Tabular Autoencoder** exported to **ONNX** (`ROC-AUC: 1.000`, `F1: 0.996`) + pure-NumPy fallback
- Self-contained **Split-Pane Dark Forensic HTML Report** (`j`/`k` triage, log-scale MSE gauge, byte asymmetry bar, MITRE filtering, 1-click IOC CSV export)
- 3 realistic PCAP benchmark captures (`clean_office`, `homelab_suspicious`, `incident_breach`) + SIEM JSON pipeline output

- Gumroad: https://mertskz.gumroad.com/l/uatnmc
- itch.io (+ Free Live Browser Demo): https://merutolabs.itch.io/packetmind-pro-offline-pcap-network-anomaly-inspector-onnx

## License
MIT License — Copyright (c) 2026 Meruto Labs
