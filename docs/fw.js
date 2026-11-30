// Browser port of fwlab.py: rule parsing, first-match evaluation, UFW generation, policy audit.
(function (root) {
  "use strict";
  const PROTOS = ["tcp", "udp", "icmp", "all"];

  class RuleError extends Error {}

  // ---------- IP / CIDR ----------
  function ipToBigInt(ip) {
    ip = String(ip).trim();
    if (ip.includes(":")) {
      // IPv6: expand "::"
      const [head, tail] = ip.split("::");
      const h = head ? head.split(":") : [];
      const t = tail !== undefined && tail !== "" ? tail.split(":") : [];
      if (ip.split("::").length > 2) throw new RuleError("Not a valid IP address: " + ip);
      const fill = 8 - h.length - t.length;
      if (fill < 0) throw new RuleError("Not a valid IP address: " + ip);
      const groups = [...h, ...Array(tail !== undefined ? fill : 0).fill("0"), ...t];
      if (groups.length !== 8) throw new RuleError("Not a valid IP address: " + ip);
      let v = 0n;
      for (const g of groups) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new RuleError("Not a valid IP address: " + ip);
        v = (v << 16n) + BigInt(parseInt(g, 16));
      }
      return { value: v, bits: 128 };
    }
    const parts = ip.split(".");
    if (parts.length !== 4) throw new RuleError("Not a valid IP address: " + ip);
    let v = 0n;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p)) throw new RuleError("Not a valid IP address: " + ip);
      const n = Number(p);
      if (n > 255) throw new RuleError("Not a valid IP address: " + ip);
      v = (v << 8n) + BigInt(n);
    }
    return { value: v, bits: 32 };
  }

  function parseNet(text) {
    text = String(text).trim();
    if (text === "any" || text === "*" || text === "0.0.0.0/0") return null;
    const slash = text.lastIndexOf("/");
    if (slash === -1) {
      const ip = ipToBigInt(text);
      return { value: ip.value, bits: ip.bits, prefix: ip.bits, text };
    }
    const addr = text.slice(0, slash), pre = text.slice(slash + 1);
    if (!/^\d{1,3}$/.test(pre)) throw new RuleError("Not a valid network or IP: " + text);
    const ip = ipToBigInt(addr);
    const prefix = Number(pre);
    if (prefix > ip.bits) throw new RuleError("Not a valid network or IP: " + text);
    const mask = ((1n << BigInt(ip.bits)) - 1n) ^ ((1n << BigInt(ip.bits - prefix)) - 1n);
    return { value: ip.value & mask, bits: ip.bits, prefix, text };
  }

  function inNet(ipStr, net) {
    if (!net) return true;
    let ip;
    try { ip = ipToBigInt(ipStr); } catch (e) { return false; }
    if (ip.bits !== net.bits) return false;
    const mask = ((1n << BigInt(ip.bits)) - 1n) ^ ((1n << BigInt(ip.bits - net.prefix)) - 1n);
    return (ip.value & mask) === net.value;
  }

  // ---------- ports ----------
  function parsePort(text) {
    if (text === "any" || text === "*") return null;
    if (String(text).includes("-")) {
      const [lo, hi] = String(text).split("-");
      if (!/^\d+$/.test(lo) || !/^\d+$/.test(hi)) throw new RuleError("Not a valid port range: " + text);
      const a = Number(lo), b = Number(hi);
      if (a < 1 || b > 65535 || a > b) throw new RuleError("Port range out of bounds or reversed: " + text);
      return [a, b];
    }
    if (!/^\d+$/.test(String(text))) throw new RuleError("Not a valid port: " + text);
    const p = Number(text);
    if (p < 1 || p > 65535) throw new RuleError("Port out of range (1-65535): " + text);
    return [p, p];
  }

  // ---------- rules ----------
  function parseRules(text) {
    const rules = [];
    String(text).split(/\r?\n/).forEach((raw, i) => {
      const lineNo = i + 1;
      const line = raw.split("#")[0].trim();
      if (!line) return;
      const parts = line.split(/\s+/);
      if (parts.length < 5 || parts[3] !== "from") {
        throw new RuleError("Line " + lineNo + ": expected 'allow|deny <proto> <port> from <source>' — got: " + raw.trim());
      }
      const action = parts[0].toLowerCase();
      if (action !== "allow" && action !== "deny") throw new RuleError("Line " + lineNo + ": action must be 'allow' or 'deny', not '" + parts[0] + "'");
      const proto = parts[1].toLowerCase();
      if (!PROTOS.includes(proto)) throw new RuleError("Line " + lineNo + ": protocol must be one of all, icmp, tcp, udp, not '" + parts[1] + "'");
      const port = parsePort(parts[2]);
      const sourceText = parts.slice(4).join(" ");
      const source = parseNet(sourceText);
      if (proto === "all" && port !== null) throw new RuleError("Line " + lineNo + ": 'all' means every protocol, so it cannot take a port — use tcp/udp or 'any'");
      if (proto === "icmp" && port !== null) throw new RuleError("Line " + lineNo + ": ICMP has no ports — use 'any' for the port");
      rules.push({ action, proto, port, source, sourceText, lineNo, raw: raw.trim() });
    });
    return rules;
  }

  function ruleMatches(r, pkt) {
    if (r.proto !== "all" && pkt.proto !== r.proto) return false;
    if (r.port !== null && r.proto !== "all" && r.proto !== "icmp") {
      if (pkt.port === null || pkt.port === undefined) return false;
      if (pkt.port < r.port[0] || pkt.port > r.port[1]) return false;
    }
    return inNet(pkt.src, r.source);
  }

  function ruleToDict(r) {
    return {
      action: r.action, proto: r.proto,
      port: r.port === null ? "any" : (r.port[0] === r.port[1] ? String(r.port[0]) : r.port[0] + "-" + r.port[1]),
      from: r.sourceText, line: r.lineNo,
    };
  }

  function normalizePacket(pkt) {
    if (!pkt || typeof pkt !== "object") throw new RuleError("Packet must be an object");
    const src = String(pkt.src === undefined ? "" : pkt.src).trim();
    ipToBigInt(src);
    const proto = String(pkt.proto === undefined ? "tcp" : pkt.proto).toLowerCase();
    if (!PROTOS.includes(proto)) throw new RuleError("Unknown protocol: " + proto);
    let port = pkt.port;
    if (port === "") port = null; // empty field means "no port", e.g. ICMP
    if (port === null || port === undefined) port = null;
    else {
      if (!/^\d+$/.test(String(port))) throw new RuleError("Not a valid port: " + port);
      port = Number(port);
      if (port < 1 || port > 65535) throw new RuleError("Port out of range (1-65535): " + port);
    }
    return { src, proto, port };
  }

  function evaluate(rules, pkt, def) {
    def = def || "deny";
    for (let i = 0; i < rules.length; i++) {
      const r = rules[i];
      if (ruleMatches(r, pkt)) {
        return { action: r.action, rule_index: i, rule: ruleToDict(r), reason: "matched rule " + (i + 1) + " (line " + r.lineNo + "): " + r.raw };
      }
    }
    return { action: def, rule_index: null, rule: null, reason: "no rule matched, default policy is '" + def + "'" };
  }

  function toUfw(rules) {
    const cmds = ["# generated by fwlab — review before running", "sudo ufw --force reset",
      "sudo ufw default deny incoming", "sudo ufw default allow outgoing"];
    for (const r of rules) {
      let cmd;
      if (r.proto === "all") {
        if (r.source === null) { cmds.push("# line " + r.lineNo + ": '" + r.raw + "' is the default policy, already set above — no rule emitted"); continue; }
        cmd = "sudo ufw " + r.action + " from " + r.sourceText;
      } else if (r.proto === "icmp") {
        cmd = "sudo ufw " + r.action + " proto icmp" + (r.source !== null ? " from " + r.sourceText : "");
      } else {
        let spec;
        if (r.port === null) spec = "proto " + r.proto;
        else if (r.port[0] === r.port[1]) spec = r.port[0] + "/" + r.proto;
        else spec = r.port[0] + ":" + r.port[1] + "/" + r.proto;
        cmd = "sudo ufw " + r.action + " " + spec + (r.source !== null ? " from " + r.sourceText : "");
      }
      cmds.push(cmd + "  # line " + r.lineNo);
    }
    cmds.push("sudo ufw --force enable");
    cmds.push("sudo ufw status numbered");
    return cmds;
  }

  const DANGEROUS = {
    21: "FTP sends credentials in clear text", 23: "Telnet is unencrypted",
    3389: "RDP exposed to the internet is a top ransomware entry point",
    3306: "MySQL should not face the internet", 27017: "MongoDB defaults to no auth",
  };

  function audit(rules, def) {
    def = def || "deny";
    const findings = [];
    rules.forEach((r, idx) => {
      const n = idx + 1;
      if (r.action === "allow" && r.source === null) {
        if (r.proto === "all") {
          findings.push({ severity: "critical", rule: n, issue: "allows ALL traffic from anywhere, which disables the firewall", fix: "allow only the specific ports you serve" });
          return;
        }
        if (r.port === null) {
          findings.push({ severity: "high", rule: n, issue: "allows every " + r.proto + " port from anywhere", fix: "name the ports you actually need" });
        } else {
          const [lo, hi] = r.port;
          if (hi - lo > 100) findings.push({ severity: "medium", rule: n, issue: "opens a wide port range (" + lo + "-" + hi + ") to the internet", fix: "narrow the range" });
          for (let p = lo; p <= Math.min(hi, 65535); p++) {
            if (DANGEROUS[p]) findings.push({ severity: "high", rule: n, issue: "port " + p + " open to the internet: " + DANGEROUS[p], fix: "restrict " + p + " to a VPN or a trusted CIDR" });
          }
        }
      }
      if (r.action === "deny" && r.source !== null) {
        const shadowed = rules.slice(0, idx).some(prev => {
          if (prev.action !== "allow") return false;
          if (!(prev.proto === r.proto || prev.proto === "all")) return false;
          if (prev.source === null) return true;
          if (r.source === null) return false;
          return prev.source.bits === r.source.bits && prev.source.prefix <= r.source.prefix &&
            (r.source.value & ((1n << BigInt(prev.source.bits)) - 1n) ^ ((1n << BigInt(prev.source.bits - prev.source.prefix)) - 1n)) === prev.source.value;
        });
        if (shadowed) findings.push({ severity: "medium", rule: n, issue: "this deny is unreachable: an earlier broader allow already matches those packets", fix: "move the deny above the allow (first match wins)" });
      }
    });
    if (def !== "deny") findings.push({ severity: "high", rule: 0, issue: "default policy is allow, so anything not matched is permitted", fix: "use a default-deny policy" });
    return findings;
  }

  root.FwEngine = { RuleError, parseRules, evaluate, normalizePacket, toUfw, audit, inNet, ipToBigInt };
})(typeof window !== "undefined" ? window : globalThis);
