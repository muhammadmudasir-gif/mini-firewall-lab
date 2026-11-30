#!/usr/bin/env python3
"""Mini Firewall Lab: learn what a firewall rule actually does.

Two halves:
  1. a rule engine + packet simulator  -> shows why a packet is allowed or blocked
  2. a UFW command generator           -> turns the same policy into real ufw commands

Policy syntax (one rule per line, '#' comments):

    allow tcp 22 from any
    allow tcp 443 from any
    allow tcp 22 from 10.0.0.0/8
    deny  tcp any from 203.0.113.0/24
    deny  all any from any

Matching is FIRST MATCH WINS, exactly like ufw/iptables, so order is the lesson:
a 'deny' after a broad 'allow' never fires.

Usage:
    python fwlab.py check policy.rules --src 203.0.113.9 --port 22 --proto tcp
    python fwlab.py simulate policy.rules packets.json --json
    python fwlab.py ufw policy.rules
    python fwlab.py audit policy.rules
"""
import argparse
import ipaddress
import json
import sys

PROTOS = {"tcp", "udp", "icmp", "all"}


class RuleError(Exception):
    pass


def parse_ip(text):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        raise RuleError(f"Not a valid IP address: {text}")


def parse_net(text):
    if text in ("any", "*", "0.0.0.0/0"):
        return None
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise RuleError(f"Not a valid network or IP: {text}")


def parse_port(text):
    if text in ("any", "*"):
        return None
    if "-" in text:
        lo, _, hi = text.partition("-")
        if not (lo.isdigit() and hi.isdigit()):
            raise RuleError(f"Not a valid port range: {text}")
        lo, hi = int(lo), int(hi)
        if not (1 <= lo <= 65535 and 1 <= hi <= 65535) or lo > hi:
            raise RuleError(f"Port range out of bounds or reversed: {text}")
        return (lo, hi)
    if not text.isdigit():
        raise RuleError(f"Not a valid port: {text}")
    p = int(text)
    if not 1 <= p <= 65535:
        raise RuleError(f"Port out of range (1-65535): {text}")
    return (p, p)


class Rule:
    __slots__ = ("action", "proto", "port", "source", "source_text", "line_no", "raw")

    def __init__(self, action, proto, port, source, source_text, line_no, raw):
        self.action, self.proto, self.port = action, proto, port
        self.source, self.source_text = source, source_text
        self.line_no, self.raw = line_no, raw

    def matches(self, pkt):
        if self.proto != "all" and pkt["proto"] != self.proto:
            return False
        if self.port is not None and self.proto not in ("all", "icmp"):
            lo, hi = self.port
            if pkt.get("port") is None or not (lo <= pkt["port"] <= hi):
                return False
        if self.source is not None:
            try:
                if parse_ip(pkt["src"]) not in self.source:
                    return False
            except (RuleError, ValueError):
                return False
        return True

    def to_dict(self):
        return {"action": self.action, "proto": self.proto,
                "port": "any" if self.port is None else (str(self.port[0]) if self.port[0] == self.port[1] else f"{self.port[0]}-{self.port[1]}"),
                "from": self.source_text, "line": self.line_no}


def parse_rules(text):
    rules = []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 5 or parts[3] != "from":
            raise RuleError(f"Line {i}: expected 'allow|deny <proto> <port> from <source>' — got: {raw.strip()}")
        action = parts[0].lower()
        if action not in ("allow", "deny"):
            raise RuleError(f"Line {i}: action must be 'allow' or 'deny', not '{parts[0]}'")
        proto = parts[1].lower()
        if proto not in PROTOS:
            raise RuleError(f"Line {i}: protocol must be one of {', '.join(sorted(PROTOS))}, not '{parts[1]}'")
        port = parse_port(parts[2])
        source_text = " ".join(parts[4:])
        if not source_text:
            raise RuleError(f"Line {i}: missing source after 'from'")
        source = parse_net(source_text)
        if proto == "all" and port is not None:
            raise RuleError(f"Line {i}: 'all' means every protocol, so it cannot take a port — use tcp/udp or 'any'")
        if proto == "icmp" and port is not None:
            raise RuleError(f"Line {i}: ICMP has no ports — use 'any' for the port")
        rules.append(Rule(action, proto, port, source, source_text, i, raw.strip()))
    return rules


def evaluate(rules, pkt, default="deny"):
    """First match wins. Returns {action, rule, reason}."""
    for idx, r in enumerate(rules):
        if r.matches(pkt):
            return {"action": r.action, "rule_index": idx, "rule": r.to_dict(),
                    "reason": f"matched rule {idx + 1} (line {r.line_no}): {r.raw}"}
    return {"action": default, "rule_index": None, "rule": None,
            "reason": f"no rule matched, default policy is '{default}'"}


def normalize_packet(pkt):
    if not isinstance(pkt, dict):
        raise RuleError("Packet must be an object")
    src = str(pkt.get("src", "")).strip()
    parse_ip(src)
    proto = str(pkt.get("proto", "tcp")).lower()
    if proto not in PROTOS:
        raise RuleError(f"Unknown protocol: {proto}")
    port = pkt.get("port")
    if port == "":
        port = None  # an empty field means "no port", e.g. ICMP
    if port is None and proto != "icmp":
        port = None
    elif port is not None:
        if isinstance(port, bool) or not str(port).isdigit():
            raise RuleError(f"Not a valid port: {port}")
        port = int(port)
        if not 1 <= port <= 65535:
            raise RuleError(f"Port out of range (1-65535): {port}")
    return {"src": src, "proto": proto, "port": port}


def simulate(rules, packets, default="deny"):
    out = []
    for p in packets:
        np = normalize_packet(p)
        res = evaluate(rules, np, default)
        out.append({**np, **res})
    return out


def to_ufw(rules, default="deny"):
    """Real ufw commands. ufw evaluates in order, like this engine."""
    cmds = ["# generated by fwlab — review before running",
            "sudo ufw --force reset",
            "sudo ufw default deny incoming",
            "sudo ufw default allow outgoing"]
    for r in rules:
        if r.proto == "all":
            if r.source is None:
                # 'allow/deny everything from anywhere' is a default policy, not a rule
                cmds.append(f"# line {r.line_no}: '{r.raw}' is the default policy, already set above — no rule emitted")
                continue
            cmd = f"sudo ufw {r.action} from {r.source_text}"
        elif r.proto == "icmp":
            cmd = f"sudo ufw {r.action} proto icmp"
            if r.source is not None:
                cmd += f" from {r.source_text}"
        else:
            if r.port is None:
                spec = f"proto {r.proto}"
            elif r.port[0] == r.port[1]:
                spec = f"{r.port[0]}/{r.proto}"
            else:
                spec = f"{r.port[0]}:{r.port[1]}/{r.proto}"
            cmd = f"sudo ufw {r.action} {spec}"
            if r.source is not None:
                cmd += f" from {r.source_text}"
        cmds.append(cmd + f"  # line {r.line_no}")
    cmds.append("sudo ufw --force enable")
    cmds.append("sudo ufw status numbered")
    return cmds


DANGEROUS_PORTS = {21: "FTP sends credentials in clear text", 23: "Telnet is unencrypted", 3389: "RDP exposed to the internet is a top ransomware entry point", 3306: "MySQL should not face the internet", 27017: "MongoDB defaults to no auth"}


def audit(rules, default="deny"):
    """Flag rules that are almost certainly mistakes."""
    findings = []
    for idx, r in enumerate(rules):
        n = idx + 1
        if r.action == "allow" and r.source is None:
            if r.proto == "all":
                findings.append({"severity": "critical", "rule": n, "issue": "allows ALL traffic from anywhere, which disables the firewall",
                                 "fix": "allow only the specific ports you serve"})
                continue
            if r.port is None:
                findings.append({"severity": "high", "rule": n, "issue": f"allows every {r.proto} port from anywhere",
                                 "fix": "name the ports you actually need"})
            else:
                lo, hi = r.port
                if hi - lo > 100:
                    findings.append({"severity": "medium", "rule": n, "issue": f"opens a wide port range ({lo}-{hi}) to the internet",
                                     "fix": "narrow the range"})
                for p in range(lo, min(hi, 65535) + 1):
                    if p in DANGEROUS_PORTS:
                        findings.append({"severity": "high", "rule": n, "issue": f"port {p} open to the internet: {DANGEROUS_PORTS[p]}",
                                         "fix": f"restrict {p} to a VPN or a trusted CIDR"})
        if r.action == "deny" and r.source is not None:
            shadowed = any(prev.action == "allow" and prev.proto in (r.proto, "all") and
                           (prev.source is None or (r.source is not None and r.source.subnet_of(prev.source) if _is_subnet(r.source, prev.source) else False))
                           for prev in rules[:idx])
            if shadowed:
                findings.append({"severity": "medium", "rule": n, "issue": "this deny is unreachable: an earlier broader allow already matches those packets",
                                 "fix": "move the deny above the allow (first match wins)"})
    if default != "deny":
        findings.append({"severity": "high", "rule": 0, "issue": "default policy is allow, so anything not matched is permitted",
                         "fix": "use a default-deny policy"})
    return findings


def _is_subnet(a, b):
    try:
        return a.subnet_of(b)
    except (AttributeError, TypeError):
        return False


def main(argv=None):
    ap = argparse.ArgumentParser(description="Mini firewall lab")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("check", "simulate", "ufw", "audit"):
        p = sub.add_parser(name)
        p.add_argument("rules_file")
        p.add_argument("--json", action="store_true")
        p.add_argument("--default", default="deny", choices=["allow", "deny"])
        if name == "check":
            p.add_argument("--src", required=True)
            p.add_argument("--port", default=None)
            p.add_argument("--proto", default="tcp")
        if name == "simulate":
            p.add_argument("packets_file")
    args = ap.parse_args(argv)
    try:
        rules = parse_rules(open(args.rules_file, encoding="utf-8").read())
        if args.cmd == "check":
            pkt = normalize_packet({"src": args.src, "port": args.port, "proto": args.proto})
            res = evaluate(rules, pkt, args.default)
            if args.json:
                print(json.dumps({**pkt, **res}, indent=2))
            else:
                print(f"{pkt['proto']}/{pkt['port'] if pkt['port'] else 'any'} from {pkt['src']}: {res['action'].upper()}")
                print(f"  {res['reason']}")
            return 0 if res["action"] == "allow" else 1
        if args.cmd == "simulate":
            packets = json.load(open(args.packets_file, encoding="utf-8"))
            results = simulate(rules, packets, args.default)
            if args.json:
                print(json.dumps(results, indent=2))
            else:
                for r in results:
                    print(f"{r['proto']}/{r['port'] if r['port'] else 'any'} from {r['src']}: {r['action'].upper()}  ({r['reason']})")
            return 0
        if args.cmd == "ufw":
            cmds = to_ufw(rules, args.default)
            print(json.dumps(cmds, indent=2) if args.json else "\n".join(cmds))
            return 0
        if args.cmd == "audit":
            findings = audit(rules, args.default)
            if args.json:
                print(json.dumps(findings, indent=2))
            else:
                if not findings:
                    print("No problems found.")
                for f in findings:
                    print(f"[{f['severity'].upper():8}] rule {f['rule']}: {f['issue']}\n           fix: {f['fix']}")
            return 1 if findings else 0
    except FileNotFoundError as e:
        print(f"error: file not found: {e.filename}", file=sys.stderr)
        return 2
    except RuleError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as e:
        print(f"error: invalid JSON: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
