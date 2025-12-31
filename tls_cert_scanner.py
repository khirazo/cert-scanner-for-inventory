#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
usage: tls_cert_scanner.py [-h] [--ip IP] [--hosts HOSTS] -p PORTS [-o OUTPUT_CSV] [--timeout TIMEOUT]

TLS Certificate Scanner: fetch certificate info from specified IP/host + ports and export to CSV

options:
  -h, --help            show this help message and exit
  --ip IP               Comma-separated IP ranges in CIDR or wildcard format (e.g., 192.168.1.0/24,10.0.0.*)
  --hosts HOSTS         Comma-separated hostnames/FQDNs (e.g., example.com,another.example.net)
  -p PORTS, --ports PORTS
                        Port range or list (e.g., 443-8443 or 443,8443)
  -o OUTPUT_CSV, --output_csv OUTPUT_CSV
                        Output CSV file name (default: certificate_info.csv)
  --timeout TIMEOUT     Optional connection timeout in seconds (default: 5.0)
"""

# This code includes collective AI generated fragments

import argparse
import csv
import ipaddress
import ssl
import socket
from datetime import datetime
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID

# Human-readable names for common Extended Key Usage OIDs
EKU_NAMES = {
    ExtendedKeyUsageOID.SERVER_AUTH.dotted_string: "TLS Web Server Authentication",
    ExtendedKeyUsageOID.CLIENT_AUTH.dotted_string: "TLS Web Client Authentication",
    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string: "Code Signing",
    ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string: "Email Protection",
    ExtendedKeyUsageOID.TIME_STAMPING.dotted_string: "Time Stamping",
    ExtendedKeyUsageOID.OCSP_SIGNING.dotted_string: "OCSP Signing",
}


def expand_ips(ip_pattern):
    """
    Expand IP pattern into a list of IPs:
      - CIDR: 192.168.1.0/24
      - Single-octet wildcard: 192.168.1.*
      - Single IP: 192.168.1.10
    """
    ips = []
    ip_pattern = ip_pattern.strip()
    if not ip_pattern:
        return ips

    if "*" in ip_pattern:
        base = ip_pattern.split("*")[0]
        if not base.endswith("."):
            base += "."
        for i in range(256):
            ips.append(f"{base}{i}")
        return ips

    if "/" in ip_pattern:
        try:
            network = ipaddress.ip_network(ip_pattern, strict=False)
            return [str(ip) for ip in network.hosts()]
        except ValueError:
            return [ip_pattern]

    # Single IP
    return [ip_pattern]


def expand_ports(port_pattern):
    """
    Expand ports from range/list pattern:
      - Range: 443-8443
      - List: 443,8443
    """
    ports = []
    for part in port_pattern.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start, end = map(int, part.split("-"))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    # Deduplicate and sort
    return sorted(set(ports))


def is_ip_address(value):
    """Return True if value is a valid IP address; otherwise False."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_certificate(cert_bytes):
    """
    Parse DER-encoded certificate and return key fields.
    Returns tuple:
    (version, serial_number, signature_algorithm, issuer, subject,
     not_before, not_after, subject_alt_name, key_usage, extended_key_usage)
    """
    cert = x509.load_der_x509_certificate(cert_bytes, default_backend())
    version = cert.version.name
    serial_number = hex(cert.serial_number)
    signature_algorithm = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "Unknown"
    issuer = ", ".join([f"{attr.oid._name}={attr.value}" for attr in cert.issuer])
    subject = ", ".join([f"{attr.oid._name}={attr.value}" for attr in cert.subject])
    not_before = str(cert.not_valid_before)
    not_after = str(cert.not_valid_after)

    subject_alt_name = ""
    key_usage = ""
    extended_key_usage = ""

    for ext in cert.extensions:
        if ext.oid == ExtensionOID.SUBJECT_ALTERNATIVE_NAME:
            subject_alt_name = ", ".join(ext.value.get_values_for_type(x509.DNSName))
        elif ext.oid == ExtensionOID.KEY_USAGE:
            key_usage = ", ".join([name for name, value in {
                "Digital Signature": ext.value.digital_signature,
                "Content Commitment": ext.value.content_commitment,
                "Key Encipherment": ext.value.key_encipherment,
                "Data Encipherment": ext.value.data_encipherment,
                "Key Agreement": ext.value.key_agreement,
                "Key Cert Sign": ext.value.key_cert_sign,
                "CRL Sign": ext.value.crl_sign
            }.items() if value])
        elif ext.oid == ExtensionOID.EXTENDED_KEY_USAGE:
            eku_names = []
            for eku in ext.value:
                eku_names.append(EKU_NAMES.get(eku.dotted_string, eku.dotted_string))
            extended_key_usage = ", ".join(eku_names)

    return (
        version,
        serial_number,
        signature_algorithm,
        issuer,
        subject,
        not_before,
        not_after,
        subject_alt_name,
        key_usage,
        extended_key_usage if extended_key_usage else "",
    )


def fetch_certificate(host, port, timeout=5.0):
    """
    Connect to host:port over TLS and return DER certificate bytes.
    - Uses SNI for hostnames.
    - Skips SNI for IP addresses to improve compatibility.
    - Disables certificate verification to avoid CERTIFICATE_VERIFY_FAILED.
    """
    # Create SSL context without certificate verification
    context = ssl._create_unverified_context()
    server_hostname = None if is_ip_address(host) else host

    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        ssock = context.wrap_socket(sock, server_hostname=server_hostname)
        try:
            return ssock.getpeercert(binary_form=True)
        finally:
            ssock.close()
    finally:
        sock.close()
        

def generate_targets(ip_patterns, host_list, ports):
    """
    Build (host, port) tuples from IP patterns and hostnames.
    Deduplicates and sorts final list.
    """
    targets = []

    # IPs from patterns
    for ip_pat in ip_patterns:
        for ip in expand_ips(ip_pat):
            for port in ports:
                targets.append((ip, port))

    # Hostnames
    for host in host_list:
        host = host.strip()
        if not host:
            continue
        for port in ports:
            targets.append((host, port))

    # Deduplicate and sort
    unique = sorted(set(targets))
    return unique


def main():
    parser = argparse.ArgumentParser(description="TLS Certificate Scanner: fetch certificate info from specified IP/host + ports and export to CSV")
    parser.add_argument("--ip", help="Comma-separated IP ranges in CIDR or wildcard format (e.g., 192.168.1.0/24,10.0.0.*)")
    parser.add_argument("--hosts", help="Comma-separated hostnames/FQDNs (e.g., example.com,another.example.net)")
    parser.add_argument("-p", "--ports", required=True, help="Port range or list (e.g., 443-8443 or 443,8443)")
    parser.add_argument("-o", "--output_csv", default="certificate_info.csv", help="Output CSV file name (default: certificate_info.csv)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Optional connection timeout in seconds (default: 5.0)")

    args = parser.parse_args()

    if not args.ip and not args.hosts:
        parser.error("You must specify at least one of --ip or --hosts.")
        
    ip_patterns = [p.strip() for p in (args.ip.split(",") if args.ip else []) if p.strip()]
    host_list = [h.strip() for h in (args.hosts.split(",") if args.hosts else []) if h.strip()]
    ports = expand_ports(args.ports)

    targets = generate_targets(ip_patterns, host_list, ports)

    rows = []
    for host, port in targets:
        uri = "https://{0}:{1}".format(host, port)
        # Acquire per-attempt timestamp (local time) in Excel-friendly format
        scan_time_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            cert_bytes = fetch_certificate(host, port, timeout=args.timeout)
            (
                version,
                serial_number,
                signature_algorithm,
                issuer,
                subject,
                not_before,
                not_after,
                subject_alt_name,
                key_usage,
                extended_key_usage,
            ) = parse_certificate(cert_bytes)

            rows.append([
                host, str(port), uri, version, serial_number, signature_algorithm,
                issuer, subject, not_before, not_after, subject_alt_name,
                key_usage, extended_key_usage, scan_time_str
            ])
            print(f"[INFO] Retrieved certificate: {uri}")

        except Exception as e:
            # Keep a minimal row for failed targets; certificate fields stay empty
            rows.append([
                host, str(port), uri, "", "", "", "", "", "", "", "", "", "", scan_time_str
            ])
            print(f"[ERROR] Failed to retrieve certificate: {uri} - {e}")

    with open(args.output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "Host", "Port", "URI", "Version", "Serial Number", "Signature Algorithm",
            "Issuer", "Subject", "Not Before", "Not After", "Subject Alt Name",
            "Key Usage", "Extended Key Usage", "Last Scanned"
        ])
        writer.writerows(rows)

    print(f"[INFO] Wrote {len(rows)} rows to {args.output_csv}")

if __name__ == "__main__":
    main()
