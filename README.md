
# cert-scanner-for-inventory

Two practical ways to build a **crypto inventory** of TLS server certificates in your environment:

1. **Active network scan** — connect to specified IP ranges / hostnames and ports, fetch server certificates, and export a CSV.
2. **Passive PCAP analysis** — parse captured network traffic (PCAP/PCAPNG) to extract TLS certificate details and export a CSV.

This repository contains two Python scripts:

- `tls_cert_scanner.py` — TLS Certificate Scanner: fetch certificate info from specified IP/host + ports and export to CSV.  
- `extract_cert_info_from_pcap.py` — Extract certificate information from a PCAP file using PyShark/TShark and export to CSV. 

> For in-depth walkthroughs and background, see the related Qiita articles:
> - *Creating a simple crypto inventory via network scan* (Japanese) [Link to Qiita](https://qiita.com/khirazo/items/b2084f948d13e7060754)  
> - *Creating a simple crypto inventory via network capture* (Japanese) [Link to Qiita](https://qiita.com/khirazo/items/5f192ce14b6cacf0f178)

---

## Why crypto inventory?

TLS certificates underpin secure web/API communication, but organizations often face risks from expiration, weak algorithms, or misuse. A **crypto inventory** helps enumerate where certificates are used and what characteristics they have, enabling lifecycle management and PQC (post-quantum cryptography) planning.

---

## Features

**Common CSV output columns (both scripts):**
- `Host`, `Port`, `URI`
- `Version`, `Serial Number`, `Signature Algorithm`
- `Issuer`, `Subject`
- `Not Before`, `Not After` (validity)
- `Subject Alt Name`
- `Key Usage`, `Extended Key Usage`
- `Last Scanned` (timestamp)

**Active scan (`tls_cert_scanner.py`):**
- Targets: IP ranges (CIDR or wildcard), hostnames/FQDNs. 
- Ports: range or list (e.g., `443-8443` or `443,8443`).
- Uses Python `ssl`, `socket`, `ipaddress`, and `cryptography`. Certificate verification is disabled to allow scanning internal/self-signed endpoints.

**Passive analysis (`extract_cert_info_from_pcap.py`):**
- Input: PCAP/PCAPNG file captured via tcpdump/Wireshark.
- Depends on PyShark (TShark under the hood) plus `cryptography`. 
- Focuses on TLS 1.2 Server Certificate messages. 

---

## Requirements

- Python 3.8+  
- **Active scan**: `cryptography` library.
- **Passive PCAP analysis**: `pyshark`, `cryptography`, and **TShark** available in `PATH`. Verify TShark by running `tshark -D`.

---

## Installation

```bash
# (Recommended) Create a virtual environment
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate

# Install dependencies
pip install cryptography
pip install pyshark   # only required for extract_cert_info_from_pcap.py

# Ensure TShark is installed and on PATH (for the PCAP script)
tshark -D   # should list capture interfaces
