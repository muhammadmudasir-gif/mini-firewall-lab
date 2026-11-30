import contextlib, io, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import fwlab as fw  # noqa: E402

POLICY = """
allow tcp 22 from 10.0.0.0/8
allow tcp 443 from any
deny  all any from any
"""


def rules(text=POLICY):
    return fw.parse_rules(text)


def verdict(text, src, port, proto="tcp"):
    return fw.evaluate(rules(text), fw.normalize_packet({"src": src, "port": port, "proto": proto}))


class TestParser(unittest.TestCase):
    def test_basic(self):
        r = rules()
        self.assertEqual(len(r), 3)
        self.assertEqual((r[0].action, r[0].proto, r[0].port, r[0].source_text), ("allow", "tcp", (22, 22), "10.0.0.0/8"))

    def test_comments_and_blanks(self):
        r = rules("# header\n\n  allow tcp 22 from any   # inline\n\n")
        self.assertEqual(len(r), 1)

    def test_port_range(self):
        r = rules("allow tcp 8000-8010 from any")
        self.assertEqual(r[0].port, (8000, 8010))

    def test_any_forms(self):
        for src in ("any", "*", "0.0.0.0/0"):
            self.assertIsNone(rules(f"allow tcp any from {src}")[0].source)

    def test_invalid_inputs(self):
        bad = [
            "permit tcp 22 from any",
            "allow ftp 22 from any",
            "allow tcp 70000 from any",
            "allow tcp 0 from any",
            "allow tcp 90-80 from any",
            "allow tcp 22",                      # missing from
            "allow tcp 22 from",                 # missing source
            "allow tcp 22 from 999.1.1.1",
            "allow tcp 22 from 10.0.0.0/33",
            "allow tcp abc from any",
            "allow all 80 from any",             # all + port
            "allow icmp 22 from any",            # icmp + port
        ]
        for line in bad:
            with self.assertRaises(fw.RuleError, msg=line):
                fw.parse_rules(line)

    def test_line_numbers_are_real(self):
        r = rules("# c\n\nallow tcp 22 from any\ndeny tcp 1 from any")
        self.assertEqual([x.line_no for x in r], [3, 4])


class TestMatching(unittest.TestCase):
    def test_first_match_wins(self):
        p = "allow tcp 22 from any\ndeny tcp 22 from 203.0.113.0/24\n"
        self.assertEqual(verdict(p, "203.0.113.9", 22)["action"], "allow")
        self.assertEqual(verdict(p, "203.0.113.9", 22)["rule_index"], 0)

    def test_order_matters_reversed(self):
        p = "deny tcp 22 from 203.0.113.0/24\nallow tcp 22 from any\n"
        self.assertEqual(verdict(p, "203.0.113.9", 22)["action"], "deny")
        self.assertEqual(verdict(p, "198.51.100.1", 22)["action"], "allow")

    def test_cidr_boundaries(self):
        p = "allow tcp 22 from 10.0.0.0/8\ndeny all any from any\n"
        self.assertEqual(verdict(p, "10.0.0.0", 22)["action"], "allow")
        self.assertEqual(verdict(p, "10.255.255.255", 22)["action"], "allow")
        self.assertEqual(verdict(p, "11.0.0.0", 22)["action"], "deny")
        self.assertEqual(verdict(p, "9.255.255.255", 22)["action"], "deny")

    def test_host_prefix(self):
        p = "allow tcp 22 from 192.168.1.5/32\ndeny all any from any\n"
        self.assertEqual(verdict(p, "192.168.1.5", 22)["action"], "allow")
        self.assertEqual(verdict(p, "192.168.1.6", 22)["action"], "deny")

    def test_ipv6(self):
        p = "allow tcp 443 from 2001:db8::/32\ndeny all any from any\n"
        self.assertEqual(verdict(p, "2001:db8::1", 443)["action"], "allow")
        self.assertEqual(verdict(p, "2001:db9::1", 443)["action"], "deny")

    def test_protocol_separation(self):
        p = "allow tcp 53 from any\ndeny all any from any\n"
        self.assertEqual(verdict(p, "8.8.8.8", 53, "tcp")["action"], "allow")
        self.assertEqual(verdict(p, "8.8.8.8", 53, "udp")["action"], "deny")

    def test_port_range_match(self):
        p = "allow tcp 8000-8010 from any\ndeny all any from any\n"
        for port, exp in ((7999, "deny"), (8000, "allow"), (8005, "allow"), (8010, "allow"), (8011, "deny")):
            self.assertEqual(verdict(p, "1.2.3.4", port)["action"], exp, f"port {port}")

    def test_port_any_rule(self):
        p = "allow udp any from any\ndeny all any from any\n"
        self.assertEqual(verdict(p, "1.2.3.4", 12345, "udp")["action"], "allow")

    def test_icmp_ignores_port(self):
        p = "allow icmp any from any\ndeny all any from any\n"
        r = fw.evaluate(rules(p), fw.normalize_packet({"src": "1.2.3.4", "proto": "icmp"}))
        self.assertEqual(r["action"], "allow")

    def test_all_proto_matches_everything(self):
        p = "deny all any from 203.0.113.0/24\nallow all any from any\n"
        for proto, port in (("tcp", 22), ("udp", 53), ("icmp", None)):
            self.assertEqual(verdict(p, "203.0.113.1", port, proto)["action"], "deny", proto)

    def test_default_policy_when_nothing_matches(self):
        r = fw.evaluate(rules("allow tcp 22 from any"), fw.normalize_packet({"src": "1.2.3.4", "port": 80}), "deny")
        self.assertEqual((r["action"], r["rule_index"]), ("deny", None))
        r = fw.evaluate(rules(""), fw.normalize_packet({"src": "1.2.3.4", "port": 80}), "allow")
        self.assertEqual(r["action"], "allow")

    def test_reason_names_the_rule(self):
        r = verdict(POLICY, "203.0.113.9", 22)
        self.assertIn("rule 3", r["reason"])
        self.assertIn("default policy" if False else "deny", r["reason"])


class TestPackets(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(fw.normalize_packet({"src": "1.2.3.4", "port": "80"}), {"src": "1.2.3.4", "proto": "tcp", "port": 80})

    def test_invalid_packets(self):
        for pkt in ({"src": "nope"}, {"src": "1.2.3.4", "proto": "sctp"}, {"src": "1.2.3.4", "port": "abc"},
                    {"src": "1.2.3.4", "port": 70000}, {"src": "1.2.3.4", "port": -1}, "notadict", {}):
            with self.assertRaises(fw.RuleError, msg=str(pkt)):
                fw.normalize_packet(pkt)

    def test_icmp_packet_needs_no_port(self):
        self.assertIsNone(fw.normalize_packet({"src": "1.2.3.4", "proto": "icmp"})["port"])

    def test_empty_port_string_means_no_port(self):
        # regression: an empty form field used to raise "Not a valid port"
        self.assertIsNone(fw.normalize_packet({"src": "1.2.3.4", "proto": "icmp", "port": ""})["port"])
        self.assertIsNone(fw.normalize_packet({"src": "1.2.3.4", "proto": "tcp", "port": ""})["port"])

    def test_empty_port_packet_is_evaluated_not_crashed(self):
        r = fw.evaluate(rules("allow icmp any from any\ndeny all any from any"),
                        fw.normalize_packet({"src": "1.2.3.4", "proto": "icmp", "port": ""}))
        self.assertEqual(r["action"], "allow")


class TestUfw(unittest.TestCase):
    def test_commands(self):
        cmds = fw.to_ufw(rules())
        joined = "\n".join(cmds)
        self.assertIn("sudo ufw default deny incoming", joined)
        self.assertIn("sudo ufw allow 22/tcp from 10.0.0.0/8", joined)
        self.assertIn("sudo ufw allow 443/tcp", joined)
        self.assertTrue(cmds[-1].startswith("sudo ufw status"))

    def test_catch_all_is_not_emitted_as_a_rule(self):
        joined = "\n".join(fw.to_ufw(rules()))
        self.assertNotIn("sudo ufw deny\n", joined + "\n")
        self.assertIn("default policy", joined)

    def test_range_and_icmp_and_ip_deny(self):
        joined = "\n".join(fw.to_ufw(rules("allow tcp 8000-8010 from any\nallow icmp any from any\ndeny all any from 198.51.100.7")))
        self.assertIn("sudo ufw allow 8000:8010/tcp", joined)
        self.assertIn("sudo ufw allow proto icmp", joined)
        self.assertIn("sudo ufw deny from 198.51.100.7", joined)

    def test_every_line_is_a_command_or_comment(self):
        for line in fw.to_ufw(rules()):
            self.assertTrue(line.startswith("#") or line.startswith("sudo ufw"), line)
            if line.startswith("sudo ufw"):
                body = line.split("  #")[0]
                self.assertNotIn("  ", body, line)
                self.assertFalse(body.rstrip().endswith("ufw deny"), "bare 'ufw deny' is not a valid rule: " + line)

    def test_ipv6_source_passes_through(self):
        self.assertIn("from 2001:db8::/32", "\n".join(fw.to_ufw(rules("allow tcp 443 from 2001:db8::/32"))))


class TestAudit(unittest.TestCase):
    def test_open_everything_is_critical(self):
        f = fw.audit(rules("allow all any from any"))
        self.assertEqual(f[0]["severity"], "critical")

    def test_risky_ports(self):
        for port in (21, 23, 3389, 3306, 27017):
            f = fw.audit(rules(f"allow tcp {port} from any"))
            self.assertTrue(any("open to the internet" in x["issue"] for x in f), f"port {port}")

    def test_risky_port_restricted_is_fine(self):
        self.assertEqual(fw.audit(rules("allow tcp 3389 from 10.0.0.0/8")), [])

    def test_wide_range_flagged(self):
        f = fw.audit(rules("allow tcp 1000-5000 from any"))
        self.assertTrue(any("wide port range" in x["issue"] for x in f))

    def test_shadowed_deny(self):
        f = fw.audit(rules("allow all any from any\ndeny tcp 22 from 203.0.113.0/24"))
        self.assertTrue(any("unreachable" in x["issue"] for x in f))

    def test_specific_deny_before_allow_is_not_shadowed(self):
        self.assertEqual([x for x in fw.audit(rules("deny tcp 22 from 203.0.113.0/24\nallow tcp 22 from any")) if "unreachable" in x["issue"]], [])

    def test_default_allow_flagged(self):
        self.assertTrue(any("default policy is allow" in x["issue"] for x in fw.audit(rules("allow tcp 22 from any"), default="allow")))

    def test_clean_policy_has_no_findings(self):
        self.assertEqual(fw.audit(rules("allow tcp 22 from 10.0.0.0/8\nallow tcp 443 from any")), [])


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = os.path.join(os.path.dirname(__file__), "_tmp_cli")
        os.makedirs(self.tmp, exist_ok=True)
        self.rf = os.path.join(self.tmp, "p.rules")
        open(self.rf, "w").write(POLICY)
        self.pf = os.path.join(self.tmp, "pk.json")
        json.dump([{"src": "10.1.1.1", "port": 22}, {"src": "203.0.113.9", "port": 22}], open(self.pf, "w"))

    def tearDown(self):
        import shutil; shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = fw.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_check_allow_and_deny_exit_codes(self):
        self.assertEqual(self.run_cli("check", self.rf, "--src", "10.1.1.1", "--port", "22")[0], 0)
        self.assertEqual(self.run_cli("check", self.rf, "--src", "203.0.113.9", "--port", "22")[0], 1)

    def test_check_json(self):
        code, out, _ = self.run_cli("check", self.rf, "--src", "10.1.1.1", "--port", "22", "--json")
        d = json.loads(out)
        self.assertEqual((d["action"], d["rule_index"]), ("allow", 0))

    def test_simulate_json(self):
        code, out, _ = self.run_cli("simulate", self.rf, self.pf, "--json")
        d = json.loads(out)
        self.assertEqual([x["action"] for x in d], ["allow", "deny"])

    def test_ufw_and_audit(self):
        self.assertEqual(self.run_cli("ufw", self.rf)[0], 0)
        self.assertEqual(self.run_cli("audit", self.rf)[0], 0)

    def test_audit_exit_1_when_findings(self):
        open(self.rf, "w").write("allow all any from any")
        self.assertEqual(self.run_cli("audit", self.rf)[0], 1)

    def test_missing_file(self):
        code, _, err = self.run_cli("check", os.path.join(self.tmp, "nope.rules"), "--src", "1.2.3.4")
        self.assertEqual(code, 2); self.assertIn("file not found", err)

    def test_bad_json_packets(self):
        open(self.pf, "w").write("{oops")
        self.assertEqual(self.run_cli("simulate", self.rf, self.pf)[0], 2)

    def test_syntax_error_exit_2(self):
        open(self.rf, "w").write("allow tcp\n")
        code, _, err = self.run_cli("check", self.rf, "--src", "1.2.3.4")
        self.assertEqual(code, 2); self.assertIn("expected", err)


if __name__ == "__main__":
    unittest.main()
