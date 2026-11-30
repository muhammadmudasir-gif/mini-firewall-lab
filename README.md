# Mini Firewall Lab

Learn what a firewall rule actually does, by sending packets at a policy and watching first-match evaluation decide. Then export the same policy as real UFW commands.

**Live demo:** https://muhammadmudasir-gif.github.io/mini-firewall-lab/
**CLI:** `python fwlab.py`

## Why

Everyone memorises "sudo ufw allow 22" without learning the two things that actually matter:

1. **First match wins.** A `deny` placed after a broader `allow` never fires. Most accidental exposures are ordering mistakes, not missing rules.
2. **A rule is only as narrow as its source.** `allow tcp 3389 from any` is a ransomware invitation; the same rule from a VPN range is normal.

This lab makes both visible instead of theoretical.

## Policy syntax

```
allow tcp 22 from 10.0.0.0/8     # SSH from the office VPN only
allow tcp 443 from any           # HTTPS to the world
allow tcp 8000-8010 from 192.168.0.0/16
allow icmp any from any
deny  all any from any           # catch-all
```

`action proto port from source`, one per line, `#` comments, IPv4 and IPv6 CIDRs.

## Usage

```bash
python fwlab.py check    policy.rules --src 203.0.113.9 --port 22 --proto tcp
python fwlab.py simulate policy.rules packets.json --json
python fwlab.py ufw      policy.rules          # real ufw commands
python fwlab.py audit    policy.rules          # flag risky / dead rules
```

```
$ python fwlab.py simulate samples/web-server.rules samples/packets.json
tcp/22 from 203.0.113.9: DENY   (matched rule 4 (line 5): deny all any from any)
tcp/443 from 203.0.113.9: ALLOW (matched rule 2 (line 3): allow tcp 443 from any)
tcp/22 from 10.1.2.3: ALLOW    (matched rule 1 (line 2): allow tcp 22 from 10.0.0.0/8)
udp/53 from 8.8.8.8: DENY      (matched rule 4 (line 5): deny all any from any)
```

`check` exits 0 for allow, 1 for deny, 2 for an error, so it drops straight into a test script.

## The audit

```
[CRITICAL] rule 1: allows ALL traffic from anywhere, which disables the firewall
[HIGH    ] rule 2: port 3389 open to the internet: RDP exposed to the internet is a top ransomware entry point
[MEDIUM  ] rule 3: this deny is unreachable: an earlier broader allow already matches those packets
```

It flags: open-everything rules, named ports that should never face the internet (21, 23, 3389, 3306, 27017), very wide port ranges, denies that can never fire because of rule order, and a default-allow policy.

## UFW generation, honestly

The generator emits commands, not a claim that they were applied, and it refuses to invent invalid ones: `deny all any from any` is the default policy, so it becomes a comment rather than a bare `sudo ufw deny` (which is not a valid rule). Ranges become `8000:8010/tcp`, ICMP becomes `proto icmp`, single-host denies become `from <ip>`. Always review before running `sudo`.

## Tests

```bash
python -m unittest discover -s tests    # 44 tests
```

Covered: CIDR boundary arithmetic (`.0` and `.255` inclusive, neighbouring ranges excluded), `/32` hosts, IPv6 prefixes, protocol separation (TCP 53 allowed does not allow UDP 53), port range bounds, first-match ordering in both directions, ICMP without ports, invalid rules (bad action, bad protocol, port 0, port 70000, reversed range, `all` with a port, ICMP with a port, malformed CIDRs), packet validation, UFW output shape, audit severity, shadowed-deny detection, and CLI exit codes.

The browser demo and the CLI share one engine: a parity test runs **1,300 packets** through both and requires identical verdicts, identical rule indices, identical UFW output and identical audit findings.

## Scope and safety

Only apply firewall rules to systems you own or administer. This tool never touches a real firewall; it prints commands for you to review.
