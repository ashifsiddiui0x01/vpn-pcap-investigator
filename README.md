# VPN PCAP Investigator

Analyze Wireshark PCAP/PCAPNG captures to identify VPN entry servers, tunnel protocols, and ExpressVPN-style infrastructure signatures.

## Features

- Detect VPN-related DNS queries (ExpressVPN, Lightway, IKEv2)
- Identify top UDP tunnel conversations and entry server IPs
- Summarize IP conversations and protocol hierarchy
- Export a structured investigation report (JSON)

## Requirements

- Python 3.10+
- [Wireshark/tshark](https://www.wireshark.org/download.html) installed and in PATH

## Installation

```bash
git clone https://github.com/ashifsiddiui0x01/vpn-pcap-investigator.git
cd vpn-pcap-investigator
pip install -r requirements.txt
```

## Usage

```bash
python vpn_pcap_investigator.py capture.pcapng
python vpn_pcap_investigator.py capture.pcapng --exit-ip 173.239.196.146
python vpn_pcap_investigator.py capture.pcapng --output report.json
```

## Example Output

```
[+] Capture: firtsnepal.pcapng
[+] VPN Entry IP (primary): 23.27.18.145 (UDP/17876, Lightway)
[+] ExpressVPN DNS signatures found
[+] Exit IP (provided): 173.239.196.146 — not visible in PCAP (encrypted tunnel)
```

## Use Case

Digital forensics and network investigation when analyzing VPN traffic captured on a local interface.

## Author

**Ashif Siddiqui** — [@ashifsiddiui0x01](https://github.com/ashifsiddiui0x01)

## License

MIT
