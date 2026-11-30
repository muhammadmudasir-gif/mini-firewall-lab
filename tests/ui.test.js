module.exports = async function ({ window, document, $, $$, click, type, test, assert }) {
  const eq = (a, b, m) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b), m || "values differ");
  const E = window.FwEngine;
  const setPkt = (src, proto, port) => { $("#src").value = src; $("#proto").value = proto; $("#port").value = port; };

  await test("page loads with the web-server policy and UFW output", async () => {
    assert.ok($("#rules").value.includes("allow tcp 443 from any"));
    assert.ok($("#ufw").textContent.includes("sudo ufw allow 443/tcp"));
    assert.ok($("#ufw").textContent.includes("sudo ufw default deny incoming"));
  });

  await test("SSH from the office VPN is allowed by rule 1", async () => {
    click($('[data-pkt="10.1.2.3|tcp|22"]'));
    assert.strictEqual($("#verdict").className, "allow");
    assert.ok($("#verdict .tag").textContent.includes("ALLOW"));
    assert.ok($("#verdict .why").textContent.includes("matched rule 1"));
  });

  await test("SSH from the internet falls through to the catch-all deny", async () => {
    click($('[data-pkt="203.0.113.9|tcp|22"]'));
    assert.strictEqual($("#verdict").className, "deny");
    assert.ok($("#verdict .why").textContent.includes("matched rule 4"));
  });

  await test("HTTPS is allowed from anywhere", async () => {
    click($('[data-pkt="203.0.113.9|tcp|443"]'));
    assert.strictEqual($("#verdict").className, "allow");
    assert.ok($("#verdict .why").textContent.includes("matched rule 2"));
  });

  await test("DNS over UDP is denied (no UDP rule)", async () => {
    click($('[data-pkt="8.8.8.8|udp|53"]'));
    assert.strictEqual($("#verdict").className, "deny");
  });

  await test("a bad IP shows a clear error, not a crash", async () => {
    setPkt("999.1.1.1", "tcp", "80");
    click($("#send"));
    assert.ok($("#verdict").textContent.includes("Bad packet"));
    assert.ok($("#verdict .why").textContent.includes("Not a valid IP"));
  });

  await test("an out-of-range port is rejected", async () => {
    setPkt("1.2.3.4", "tcp", "70000");
    click($("#send"));
    assert.ok($("#verdict .why").textContent.includes("Port out of range"));
  });

  await test("risky preset produces critical + high audit findings", async () => {
    click($('[data-preset="risky"]'));
    const txt = $("#audit").textContent;
    assert.ok(txt.includes("critical"), "critical finding");
    assert.ok(txt.includes("3389"), "RDP finding");
    assert.ok(txt.includes("unreachable"), "shadowed deny finding");
    assert.ok($$("#audit .finding").length >= 3);
  });

  await test("locked-down preset has no findings", async () => {
    click($('[data-preset="locked"]'));
    assert.ok($("#audit .okmsg"), "clean policy message");
    assert.strictEqual($$("#audit .finding").length, 0);
  });

  await test("a syntax error is reported inline and does not break the page", async () => {
    $("#rules").value = "allow tcp 22";
    window.__fwTest.refresh();
    assert.ok($("#parseErr").textContent.includes("expected"));
    assert.ok($("#ufw").textContent.includes("default deny incoming"), "still renders a header");
  });

  await test("comments and blank lines are ignored", async () => {
    $("#rules").value = "# just a comment\n\n   \nallow tcp 22 from any";
    window.__fwTest.refresh();
    assert.strictEqual($("#parseErr").textContent, "");
    eq(window.__fwTest.getRules().length, 1);
  });

  await test("first match wins: deny before allow blocks", async () => {
    $("#rules").value = "deny tcp 22 from 203.0.113.0/24\nallow tcp 22 from any";
    window.__fwTest.refresh();
    setPkt("203.0.113.9", "tcp", "22");
    click($("#send"));
    assert.strictEqual($("#verdict").className, "deny");
    setPkt("198.51.100.1", "tcp", "22");
    click($("#send"));
    assert.strictEqual($("#verdict").className, "allow");
  });

  await test("IPv6 source rules match", async () => {
    $("#rules").value = "allow tcp 443 from 2001:db8::/32\ndeny all any from any";
    window.__fwTest.refresh();
    setPkt("2001:db8::1", "tcp", "443");
    click($("#send"));
    assert.strictEqual($("#verdict").className, "allow");
    setPkt("2001:db9::1", "tcp", "443");
    click($("#send"));
    assert.strictEqual($("#verdict").className, "deny");
  });

  await test("port ranges match their bounds only", async () => {
    $("#rules").value = "allow tcp 8000-8010 from any\ndeny all any from any";
    window.__fwTest.refresh();
    const cases = [[8000, "allow"], [8010, "allow"], [7999, "deny"], [8011, "deny"]];
    for (const [p, exp] of cases) {
      setPkt("1.2.3.4", "tcp", String(p));
      click($("#send"));
      assert.strictEqual($("#verdict").className, exp, "port " + p);
    }
  });

  await test("ICMP needs no port and is allowed when a rule exists", async () => {
    $("#rules").value = "allow icmp any from any\ndeny all any from any";
    window.__fwTest.refresh();
    setPkt("1.2.3.4", "icmp", "");
    click($("#send"));
    assert.strictEqual($("#verdict").className, "allow");
  });

  await test("a rule comment with HTML is escaped in the UFW panel", async () => {
    $("#rules").value = "deny all any from any  # <img src=x onerror=alert(1)>";
    window.__fwTest.refresh();
    assert.strictEqual(document.querySelectorAll("#ufw img").length, 0);
    assert.ok($("#ufw").textContent.includes("<img"), "shown as text");
  });

  await test("engine: engine matches the Python reference on golden cases", async () => {
    const fs = require("fs");
    const cases = JSON.parse(fs.readFileSync(process.env.PARITY_FILE, "utf8"));
    let checked = 0;
    for (const c of cases) {
      const rules = E.parseRules(c.policy);
      for (const r of c.results) {
        const got = E.evaluate(rules, E.normalizePacket(r.pkt), "deny");
        checked++;
        assert.strictEqual(got.action, r.action, JSON.stringify(r.pkt));
        assert.strictEqual(got.rule_index, r.rule_index, JSON.stringify(r.pkt));
      }
      eq(E.toUfw(rules), c.ufw);
      eq(E.audit(rules, "deny"), c.audit);
    }
    assert.ok(checked > 1000, "checked " + checked + " packets");
  });
};
