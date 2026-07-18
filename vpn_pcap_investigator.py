#!/usr/bin/env python3
"""VPN PCAP Investigator — identify VPN entry servers from Wireshark captures."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path

VPN_DNS_PATTERNS = (
    "express",
    "vpn",
    "crimson-latch",
    "lightway",
    "openvpn",
    "wireguard",
    "nordvpn",
    "protonvpn",
)

TUNNEL_PORTS = {500, 1194, 443, 4500, 51820, 17876}


def find_tshark() -> str:
    tshark = shutil.which("tshark")
    if tshark:
        return tshark
    for candidate in (
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ):
        if Path(candidate).exists():
            return candidate
    raise FileNotFoundError("tshark not found. Install Wireshark and add tshark to PATH.")


def run_tshark(tshark: str, pcap: Path, *extra: str) -> str:
    cmd = [tshark, "-r", str(pcap), *extra]
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.returncode not in (0, 1):
        raise RuntimeError(result.stderr.strip() or "tshark failed")
    return result.stdout


def parse_conversations(output: str) -> list[tuple[str, str, int, int]]:
    rows: list[tuple[str, str, int, int]] = []
    for line in output.splitlines():
        if "<->" not in line or "Frames" in line:
            continue
        parts = re.split(r"\s{2,}", line.strip())
        if len(parts) < 5:
            continue
        left, right = [p.strip() for p in parts[0].split("<->", 1)]
        try:
            frames = int(parts[2])
            bytes_total = int(parts[3])
        except ValueError:
            continue
        rows.append((left, right, frames, bytes_total))
    return rows


def extract_ip(endpoint: str) -> str | None:
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", endpoint)
    return match.group(0) if match else None


def extract_port(endpoint: str) -> int | None:
    match = re.search(r":(\d+)\s*$", endpoint.strip())
    return int(match.group(1)) if match else None


def find_vpn_dns(tshark: str, pcap: Path) -> list[str]:
    output = run_tshark(
        tshark,
        pcap,
        "-Y",
        "dns.qry.name",
        "-T",
        "fields",
        "-e",
        "dns.qry.name",
    )
    hits = []
    for name in output.splitlines():
        lowered = name.lower()
        if any(token in lowered for token in VPN_DNS_PATTERNS):
            hits.append(name)
    return sorted(set(hits))


def find_entry_candidates(tshark: str, pcap: Path) -> list[dict]:
    output = run_tshark(tshark, pcap, "-q", "-z", "conv,udp")
    conversations = parse_conversations(output)
    scored: Counter[str] = Counter()
    details: dict[str, dict] = {}

    for left, right, frames, bytes_total in conversations:
        for endpoint in (left, right):
            ip = extract_ip(endpoint)
            port = extract_port(endpoint)
            if not ip or ip.startswith(("10.", "192.168.", "172.")):
                continue
            weight = frames + (bytes_total // 1000)
            if port in TUNNEL_PORTS:
                weight *= 3
            scored[ip] += weight
            details.setdefault(ip, {"frames": 0, "bytes": 0, "ports": set()})
            details[ip]["frames"] += frames
            details[ip]["bytes"] += bytes_total
            if port:
                details[ip]["ports"].add(port)

    ranked = []
    for ip, score in scored.most_common(10):
        ranked.append(
            {
                "ip": ip,
                "score": score,
                "frames": details[ip]["frames"],
                "bytes": details[ip]["bytes"],
                "ports": sorted(details[ip]["ports"]),
            }
        )
    return ranked


def analyze(pcap: Path, exit_ip: str | None) -> dict:
    tshark = find_tshark()
    dns_hits = find_vpn_dns(tshark, pcap)
    candidates = find_entry_candidates(tshark, pcap)
    primary = candidates[0]["ip"] if candidates else None

    return {
        "capture": str(pcap),
        "vpn_dns_signatures": dns_hits,
        "entry_candidates": candidates,
        "primary_entry_ip": primary,
        "exit_ip_provided": exit_ip,
        "note": (
            "Exit IP is usually inside the encrypted tunnel and may not appear in local PCAP."
            if exit_ip
            else None
        ),
    }


def print_report(report: dict) -> None:
    print(f"[+] Capture: {Path(report['capture']).name}")
    if report["vpn_dns_signatures"]:
        print("[+] VPN DNS signatures:")
        for item in report["vpn_dns_signatures"][:8]:
            print(f"    - {item}")
    if report["primary_entry_ip"]:
        top = report["entry_candidates"][0]
        ports = ", ".join(str(p) for p in top["ports"]) or "unknown"
        print(f"[+] VPN Entry IP (primary): {report['primary_entry_ip']} (ports: {ports})")
    else:
        print("[!] No strong VPN entry candidate found")
    if report["exit_ip_provided"]:
        print(
            f"[+] Exit IP (provided): {report['exit_ip_provided']} "
            "— likely not visible in PCAP (encrypted tunnel)"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze VPN traffic in PCAP files")
    parser.add_argument("pcap", type=Path, help="Path to .pcap or .pcapng file")
    parser.add_argument("--exit-ip", help="Known VPN exit IP for report context")
    parser.add_argument("--output", type=Path, help="Write JSON report to file")
    args = parser.parse_args()

    if not args.pcap.exists():
        print(f"[!] File not found: {args.pcap}", file=sys.stderr)
        return 1

    report = analyze(args.pcap, args.exit_ip)
    print_report(report)

    if args.output:
        serializable = dict(report)
        serializable["entry_candidates"] = report["entry_candidates"]
        args.output.write_text(json.dumps(serializable, indent=2), encoding="utf-8")
        print(f"[+] Report saved: {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
