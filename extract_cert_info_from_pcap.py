#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
usage: extract_cert_info_from_pcap.py [-h] -i INPUT [-o OUTPUT] [--tls-ports TLS_PORTS] [--limit LIMIT]

Extract certificate information from PCAP (TLS 1.2 Server Certificate only) and export a minimal CSV.

options:
  -h, --help            show this help message and exit
  -i INPUT, --input INPUT
                        Input PCAP/PCAPNG path
  -o OUTPUT, --output OUTPUT
                        Output CSV path
  --tls-ports TLS_PORTS
                        Comma-separated TCP ports to be treated as TLS (default: 443). Example: --tls-ports 443,8443,5432
  --limit LIMIT         Max packets to process (0 = unlimited)
"""

# This code includes collective AI generated fragments

import argparse
import csv
import os
import sys
import binascii
import datetime

try:
    import pyshark  # Requires tshark; install with `pip install pyshark`
except ImportError:
    print("ERROR: PyShark is not installed. Please run `pip install pyshark`.", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID
except ImportError:
    print("ERROR: cryptography is not installed. Please run `pip install cryptography`.", file=sys.stderr)
    sys.exit(1)


def ip_and_port_from_packet(pkt):
    """Return (server_ip, server_port) from a Server Certificate message (server -> client)."""
    ip = None
    port = None

    if hasattr(pkt, "ip") and getattr(pkt.ip, "src", None):
        ip = pkt.ip.src
    elif hasattr(pkt, "ipv6") and getattr(pkt.ipv6, "src", None):
        ip = pkt.ipv6.src

    if hasattr(pkt, "tcp") and getattr(pkt.tcp, "srcport", None):
        port = pkt.tcp.srcport

    return ip, port


def normalize_uri(ip, port):
    """Format URI as https://IP:PORT (IPv6 as https://[IP]:PORT)."""
    if ":" in ip and not ip.startswith("["):
        return "https://[{}]:{}".format(ip, port)
    return "https://{}:{}".format(ip, port)


def extract_first_cert_hex_string(tls_layer):
    """
    Obtain hex string of the first certificate (server certificate) from TLS layer.

    Wireshark builds may expose `tls.handshake.certificate` as a comma-separated list
    of hex strings (one per certificate in the chain). We split by comma and take
    ONLY the first element (server certificate).
    """
    raw = None
    try:
        if hasattr(tls_layer, "get_field_value"):
            raw = tls_layer.get_field_value("tls.handshake.certificate")
        if not raw and hasattr(tls_layer, "handshake_certificate"):
            raw = getattr(tls_layer, "handshake_certificate", None)
    except Exception:
        raw = None

    if not raw:
        return None

    parts = [p.strip() for p in str(raw).split(",") if p.strip()]
    if not parts:
        return None

    first_hex = parts[0]
    # Keep only hex chars; DO NOT concatenate multiple certs
    hex_str = "".join(ch for ch in first_hex if ch in "0123456789abcdefABCDEF")
    return hex_str if hex_str else None


def hex_to_der(hex_str):
    """Convert hex string to DER bytes with basic sanity checks."""
    if not hex_str:
        return None
    if len(hex_str) < 40 or len(hex_str) % 2 != 0:
        return None
    # DER usually starts with 0x30 (SEQUENCE)
    if not hex_str.lower().startswith("30"):
        return None
    try:
        return binascii.unhexlify(hex_str)
    except binascii.Error:
        return None


def parse_certificate_fields(cert_bytes):
    """
    Parse DER-encoded certificate and return the fields required by the minimal CSV:
    Version, Serial Number, Signature Algorithm, Issuer, Subject,
    Not Before, Not After, Subject Alt Name, Key Usage, Extended Key Usage
    """
    cert = x509.load_der_x509_certificate(cert_bytes, default_backend())

    # Version
    version = cert.version.name  # e.g., 'v3'

    # Serial Number (hex string)
    serial_number = hex(cert.serial_number)

    # Signature Algorithm (hash)
    sig_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "Unknown"

    # Issuer / Subject as "attr=value" comma-separated
    issuer = ", ".join("{}={}".format(attr.oid._name, attr.value) for attr in cert.issuer)
    subject = ", ".join("{}={}".format(attr.oid._name, attr.value) for attr in cert.subject)

    # Validity (ISO-like)
    not_before = cert.not_valid_before.isoformat(sep=" ")
    not_after = cert.not_valid_after.isoformat(sep=" ")

    # Subject Alt Name (DNS + URI merged)
    san_dns = []
    san_uri = []
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        san_dns = san.get_values_for_type(x509.DNSName)
        san_uri = san.get_values_for_type(x509.UniformResourceIdentifier)
    except x509.ExtensionNotFound:
        pass
    subject_alt_name = ", ".join(san_dns + san_uri)

    # Key Usage (human-friendly flags)
    key_usage_items = []
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        mapping = {
            "Digital Signature": ku.digital_signature,
            "Content Commitment": ku.content_commitment,
            "Key Encipherment": ku.key_encipherment,
            "Data Encipherment": ku.data_encipherment,
            "Key Agreement": ku.key_agreement,
            "Key Cert Sign": ku.key_cert_sign,
            "CRL Sign": ku.crl_sign,
            "Encipher Only": ku.encipher_only if ku.key_agreement else False,
            "Decipher Only": ku.decipher_only if ku.key_agreement else False,
        }
        key_usage_items = [name for name, val in mapping.items() if val]
    except x509.ExtensionNotFound:
        pass
    key_usage = ", ".join(key_usage_items)

    # Extended Key Usage (human-friendly names where possible)
    eku_items = []
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        eku_map = {
            ExtendedKeyUsageOID.SERVER_AUTH.dotted_string: "TLS Web Server Authentication",
            ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string: "TLS Web Client Authentication",
            ExtendedKeyUsageOID.CODE_SIGNING.dotted_string: "Code Signing",
            ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string: "Email Protection",
            ExtendedKeyUsageOID.TIME_STAMPING.dotted_string: "Time Stamping",
            ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string: "OCSP Signing",
        }
        for oid in eku:
            eku_items.append(eku_map.get(oid.dotted_string, oid.dotted_string))
    except x509.ExtensionNotFound:
        pass
    extended_key_usage = ", ".join(eku_items)

    return {
        "Version": version,
        "Serial Number": serial_number,
        "Signature Algorithm": sig_hash,
        "Issuer": issuer,
        "Subject": subject,
        "Not Before": not_before,
        "Not After": not_after,
        "Subject Alt Name": subject_alt_name,
        "Key Usage": key_usage,
        "Extended Key Usage": extended_key_usage,
    }


def detect_tls13(input_path, custom_parameters, limit):
    """Conservative TLS 1.3 detection: only use 'tls.record.version == 0x0304' and disable JSON mode."""
    display_filter = "tls.record.version == 0x0304"

    try:
        cap = pyshark.FileCapture(
            input_path,
            display_filter=display_filter,
            use_json=False,
            keep_packets=False,
            custom_parameters=custom_parameters
        )
    except Exception as e:
        print("INFO: TLS 1.3 detection skipped due to error: {}".format(e), file=sys.stderr)
        return False

    found = False
    try:
        for _ in cap:
            found = True
            break
    except Exception as e:
        print("INFO: TLS 1.3 detection read error: {}".format(e), file=sys.stderr)
        found = False
    finally:
        try:
            cap.close()
        except Exception as e:
            print("INFO: TLS 1.3 detection close error: {}".format(e), file=sys.stderr)

    return found


def main():
    parser = argparse.ArgumentParser(
        description="Extract certificate information from PCAP (TLS 1.2 Server Certificate only) and export a minimal CSV."
    )
    parser.add_argument("-i", "--input", required=True, help="Input PCAP/PCAPNG path")
    parser.add_argument("-o", "--output", default="certificate_info_from_pcap.csv", help="Output CSV path")
    parser.add_argument(
        "--tls-ports",
        default="443",
        help="Comma-separated TCP ports to be treated as TLS (default: 443). Example: --tls-ports 443,8443,5432"
    )
    parser.add_argument("--limit", type=int, default=0, help="Max packets to process (0 = unlimited)")
    args = parser.parse_args()

    if not os.path.exists(args.input):
        print("ERROR: Input file not found: {}".format(args.input), file=sys.stderr)
        sys.exit(2)

    # Build custom_parameters for forced TLS decode and reassembly
    custom_params = []
    tls_ports = [p.strip() for p in args.tls_ports.split(",") if p.strip()]
    for port in tls_ports:
        custom_params += ["-d", "tcp.port=={},ssl".format(port)]
    # Ensure certificate fragments are reassembled
    custom_params += [
        "-o", "tcp.desegment_tcp_streams:true",
        "-o", "tls.desegment_ssl_records:true"
    ]

    # Detect TLS 1.3 presence
    tls13_present = detect_tls13(args.input, custom_params, args.limit)
    if tls13_present:
        print("WARNING: TLS 1.3 detected in the capture. TLS 1.3 is NOT SUPPORTED by this script. "
              "Certificates from TLS 1.3 handshakes will NOT be extracted.", file=sys.stderr)

    display_filter = "tls.handshake.type == 11"

    try:
        cap = pyshark.FileCapture(
            args.input,
            display_filter=display_filter,
            use_json=False,            # more compatible for field extraction
            keep_packets=False,
            custom_parameters=custom_params
        )
    except Exception as e:
        print("ERROR: Failed to open capture: {}".format(e), file=sys.stderr)
        sys.exit(3)

    rows = []
    seen = set()  # deduplicate by (Host, Port)
    count = 0

    try:
        for pkt in cap:
            count += 1
            if args.limit and count > args.limit:
                break

            if not hasattr(pkt, "tls"):
                continue

            host, port = ip_and_port_from_packet(pkt)
            if not host or not port:
                continue

            key = (host, port)
            if key in seen:
                continue

            uri = normalize_uri(host, port)

            # Extract first cert hex and convert to DER
            hex_str = extract_first_cert_hex_string(pkt.tls)
            der = hex_to_der(hex_str)
            if not der:
                # Could be TLS 1.3 (encrypted) or environment limitation; skip gracefully
                continue

            info = parse_certificate_fields(der)

            # Use packet capture timestamp for "Last Scanned"
            try:
                # PyShark provides a per-packet capture time
                last_scanned_str = pkt.sniff_time.strftime("%Y-%m-%d %H:%M:%S")
            except Exception:
                # Fallback to current time if sniff_time is unavailable
                last_scanned_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

            rows.append([
                host,
                str(port),
                uri,
                info["Version"],
                info["Serial Number"],
                info["Signature Algorithm"],
                info["Issuer"],
                info["Subject"],
                info["Not Before"],
                info["Not After"],
                info["Subject Alt Name"],
                info["Key Usage"],
                info["Extended Key Usage"],
                last_scanned_str
            ])

            seen.add(key)
    finally:
        try:
            cap.close()
        except Exception:
            pass

    if not rows:
        print("WARNING: No server certificates extracted. Ensure the capture contains TLS 1.2 "
              "Certificate (type=11) messages, and consider forcing TLS decode for non-standard ports "
              "with --tls-ports (e.g., --tls-ports 443,8443,5432).", file=sys.stderr)

    # Write minimal CSV (UTF-8 with BOM, CRLF for Windows-friendly imports)
    headers = [
        "Host", "Port", "URI", "Version", "Serial Number", "Signature Algorithm",
        "Issuer", "Subject", "Not Before", "Not After", "Subject Alt Name",
        "Key Usage", "Extended Key Usage", "Last Scanned"
    ]

    try:
        with open(args.output, "w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f, lineterminator="\r\n")
            writer.writerow(headers)
            writer.writerows(rows)
    except Exception as e:
        print("ERROR: Failed to write CSV: {}".format(e), file=sys.stderr)
        sys.exit(4)

    print("OK: Extracted {} certificate(s). CSV saved to: {}".format(len(rows), args.output))


if __name__ == "__main__":
    main()
