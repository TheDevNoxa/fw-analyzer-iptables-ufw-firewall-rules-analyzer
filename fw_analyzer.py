#!/usr/bin/env python3
"""
fw-analyzer — iptables / ufw firewall rules analyzer
Author : Noxa (Valentin Lagarde)
Usage  : sudo python3 fw_analyzer.py
"""

import argparse
import subprocess
import re
from dataclasses import dataclass, field

RISKY_OPEN_PORTS = {
    21:    ("FTP — plaintext, use SFTP instead",          "MEDIUM"),
    23:    ("Telnet — plaintext, use SSH instead",         "HIGH"),
    25:    ("SMTP open — check if relay is allowed",       "MEDIUM"),
    53:    ("DNS open — ensure recursion is restricted",   "LOW"),
    135:   ("RPC — Windows legacy, often exploited",       "HIGH"),
    137:   ("NetBIOS — Windows legacy",                    "HIGH"),
    139:   ("NetBIOS — Windows legacy",                    "HIGH"),
    445:   ("SMB — frequently exploited (EternalBlue…)",   "CRITICAL"),
    1433:  ("MSSQL exposed",                               "HIGH"),
    3306:  ("MySQL exposed to network",                    "HIGH"),
    3389:  ("RDP — brute force target",                    "HIGH"),
    5432:  ("PostgreSQL exposed",                          "MEDIUM"),
    5900:  ("VNC — often unencrypted",                     "HIGH"),
    6379:  ("Redis — no auth by default",                  "CRITICAL"),
    27017: ("MongoDB — no auth by default",                "CRITICAL"),
}


@dataclass
class Finding:
    severity: str
    category: str
    detail: str
    fix: str = ""


@dataclass
class FWResult:
    findings: list[Finding] = field(default_factory=list)

    def add(self, severity, category, detail, fix=""):
        self.findings.append(Finding(severity, category, detail, fix))


def run(cmd: str) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=8)
        return r.stdout.strip()
    except Exception:
        return ""


def get_iptables_rules() -> str:
    out = run("iptables -L -n --line-numbers 2>/dev/null")
    if not out:
        out = run("iptables-legacy -L -n --line-numbers 2>/dev/null")
    return out


def get_ufw_status() -> str:
    return run("ufw status verbose 2>/dev/null")


def get_listening_ports() -> list[tuple[str, int, str]]:
    """Returns list of (proto, port, process)."""
    ports = []
    out = run("ss -tulpn 2>/dev/null")
    if not out:
        out = run("netstat -tulpn 2>/dev/null")
    for line in out.splitlines():
        m = re.search(r'(tcp|udp).*?[:\s](\d+)\s', line, re.I)
        if m:
            proto = m.group(1).upper()
            port  = int(m.group(2))
            proc  = ""
            pm = re.search(r'users:\(\("([^"]+)"', line)
            if pm:
                proc = pm.group(1)
            ports.append((proto, port, proc))
    return list({(p, port, proc) for p, port, proc in ports})


def analyze_iptables(result: FWResult, rules: str) -> None:
    if not rules:
        result.add("HIGH", "iptables", "Could not read iptables rules (run as root?)")
        return

    # Check default policies
    for line in rules.splitlines():
        if "Chain INPUT" in line:
            if "ACCEPT" in line:
                result.add("MEDIUM", "iptables", "INPUT chain default policy is ACCEPT — should be DROP",
                           fix="iptables -P INPUT DROP")
            elif "DROP" in line or "REJECT" in line:
                result.add("INFO", "iptables", "INPUT default policy: DROP/REJECT ✓")
        if "Chain FORWARD" in line:
            if "ACCEPT" in line:
                result.add("LOW", "iptables", "FORWARD chain default ACCEPT — OK only if routing intentionally",
                           fix="iptables -P FORWARD DROP")
        if "Chain OUTPUT" in line:
            if "DROP" in line:
                result.add("INFO", "iptables", "OUTPUT restricted ✓")

    # Detect overly permissive rules
    allow_all_pattern = re.compile(r'ACCEPT\s+all\s+--\s+0\.0\.0\.0/0\s+0\.0\.0\.0/0\s*$')
    for line in rules.splitlines():
        if allow_all_pattern.search(line):
            result.add("MEDIUM", "iptables", f"Permissive ACCEPT all rule found: {line.strip()}")

    result.add("INFO", "iptables", f"Rules loaded ({len(rules.splitlines())} lines)")


def analyze_open_ports(result: FWResult, ports: list) -> None:
    if not ports:
        result.add("INFO", "Open Ports", "No listening ports detected (or need root)")
        return
    for proto, port, proc in sorted(ports, key=lambda x: x[1]):
        if port in RISKY_OPEN_PORTS:
            msg, severity = RISKY_OPEN_PORTS[port]
            result.add(severity, "Open Ports",
                       f"{proto}/{port} open ({proc or 'unknown'}) — {msg}",
                       fix=f"Review if {proto}/{port} needs to be publicly accessible")
        else:
            result.add("INFO", "Open Ports", f"{proto}/{port} ({proc or '?'})")


def check_loopback_rule(result: FWResult, rules: str) -> None:
    if "lo" in rules and "ACCEPT" in rules:
        result.add("INFO", "iptables", "Loopback (lo) traffic accepted ✓")
    else:
        result.add("LOW", "iptables", "Loopback interface rule not found",
                   fix="iptables -A INPUT -i lo -j ACCEPT")


COLORS = {
    "CRITICAL": "\033[91m", "HIGH": "\033[93m",
    "MEDIUM":   "\033[94m", "LOW":  "\033[96m", "INFO": "\033[37m"
}
RESET = "\033[0m"


def print_results(r: FWResult, show_info: bool = False) -> None:
    issues = [f for f in r.findings if f.severity != "INFO"]
    infos  = [f for f in r.findings if f.severity == "INFO"]

    print(f"\n{'=' * 70}")
    print("  FIREWALL ANALYSIS REPORT")
    print(f"{'=' * 70}")
    for f in issues:
        color = COLORS.get(f.severity, "")
        print(f"  {color}[{f.severity:<8}]{RESET} {f.category:<14} {f.detail}")
        if f.fix:
            print(f"  {'':>10}  {'':14} {COLORS['INFO']}Fix: {f.fix}{RESET}")
    if show_info:
        print()
        for f in infos:
            print(f"  {COLORS['INFO']}[INFO    ]{RESET} {f.category:<14} {f.detail}")

    counts = {}
    for f in issues:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    print(f"\n  Summary: ", end="")
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        c = counts.get(sev, 0)
        if c:
            print(f"{COLORS[sev]}{sev}: {c}{RESET}  ", end="")
    print(f"\n{'=' * 70}\n")


def main():
    parser = argparse.ArgumentParser(description="Firewall rules analyzer (educational)")
    parser.add_argument("--info", action="store_true", help="Show INFO findings too")
    args = parser.parse_args()

    result = FWResult()

    print("[*] Reading iptables rules ...")
    rules = get_iptables_rules()
    analyze_iptables(result, rules)
    if rules:
        check_loopback_rule(result, rules)

    ufw = get_ufw_status()
    if ufw:
        if "Status: active" in ufw:
            result.add("INFO", "UFW", "UFW is active ✓")
        else:
            result.add("MEDIUM", "UFW", "UFW is installed but inactive", fix="ufw enable")

    print("[*] Scanning listening ports ...")
    ports = get_listening_ports()
    analyze_open_ports(result, ports)

    print_results(result, show_info=args.info)


if __name__ == "__main__":
    main()
