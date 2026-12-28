import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { close, every, look, split } from "../site/doors.js";
import { address, files, isUser, like, MAIN, settings } from "../site/sshd.js";

const one = (text) => ({ [MAIN]: text });
const get = (all, key, who = {}) => { const s = settings(all, who); return s.stop ?? [].concat(s.set[key].value).join(" "); };
const D = "/etc/ssh/sshd_config.d";
const CLOUD = { [MAIN]: `Include ${D}/*.conf\nPasswordAuthentication no\nUsePAM yes\n`, [`${D}/50-cloud-init.conf`]: "PasswordAuthentication yes\n" };
const bin = fileURLToPath(new URL("../bin/stillopen.mjs", import.meta.url));
const run = (input, ...args) => spawnSync(process.execPath, [bin, "-", ...args], { input, encoding: "utf8" });

test("the first value counts", () => {
  assert.equal(get(one("PermitRootLogin no\nPermitRootLogin yes"), "permitrootlogin"), "no");
  assert.equal(get(CLOUD, "passwordauthentication"), "yes");
  assert.equal(get({ ...CLOUD, [MAIN]: `PasswordAuthentication no\nInclude ${D}/*.conf` }, "passwordauthentication"), "no");
});

test("a fitting Match block beats the general value, the first one first", () => {
  const all = one("X11Forwarding no\nMatch User bob\nX11Forwarding yes\nMatch User b*\nX11Forwarding no\nPermitTTY no");
  assert.equal(get(all, "x11forwarding", { user: "bob" }), "yes");
  assert.equal(get(all, "permittty", { user: "bob" }), "no");
  assert.equal(get(all, "x11forwarding", { user: "ann" }), "no");
});

test("lists add up, and a Match block replaces them", () => {
  const all = one("AllowUsers ann\nAllowUsers bob carl\nMatch Address 10.0.0.0/8\nAllowUsers dora");
  assert.equal(get(all, "allowusers"), "ann bob carl");
  assert.equal(get(all, "allowusers", { addr: "10.1.2.3" }), "dora");
});

test("a Match block in an included file ends with that file", () => {
  const all = { [MAIN]: `Include ${D}/*.conf\nPermitTTY no`, [`${D}/a.conf`]: "Match User bob\nPermitTTY yes" };
  assert.equal(get(all, "permittty", { user: "ann" }), "no");
});

test("spelling: = and quotes and remarks", () => {
  for (const t of ["PasswordAuthentication=no", "passwordauthentication = no", 'PasswordAuthentication "no"', "\tPASSWORDAUTHENTICATION  No # why", "ChallengeResponseAuthentication yes\nPasswordAuthentication no"])
    assert.equal(get(one(t), "passwordauthentication"), "no", t);
});

test("files that sshd refuses", () => {
  for (const [t, why] of [["PasswordAuthentification no", /does not know/], ["PermitTTY maybe", /cannot be/], ["Match User bob\nUsePAM yes", /cannot stand in a Match block/], ["PermitTTY", /nothing after/],
    ["Match Address 10.0.0.5/8", /bits/], ["PermitTTY yes no", /more than one/], ["AuthenticationMethods password\nPasswordAuthentication no", /switched off/]]) assert.match(settings(one(t)).stop ?? "", why, t);
});

test("a second AuthenticationMethods with any: 9.6 refuses it, 10.2 does not", () => {
  const all = one("AuthenticationMethods publickey\nAuthenticationMethods any");
  assert.match(settings(all, {}, MAIN, true).stop, /cannot follow/);
  assert.equal(get(all, "authenticationmethods"), "publickey");
  assert.equal(every(all).older.at.line, 2);
});

test("patterns, addresses and files", () => {
  assert.ok(like("backup", "b*p") && !like("backup", "b?p") && like("", "*"));
  assert.deepEqual(address("2001:db8::1"), address("2001:0DB8:0:0:0:0:0:1"));
  assert.equal(address("1.2.3.256"), null);
  assert.ok(isUser({ user: "bob", host: "10.0.0.5", addr: "10.0.0.5" }, "b*@10.0.0.0/24"));
  assert.deepEqual(files({ "/a/9.conf": "", "/a/10.conf": "", "/a/.x.conf": "", "/a/b/c.conf": "" }, "/a/*.conf"), ["/a/10.conf", "/a/9.conf"]);
});

test("the file from the hosting company is found, and closed", () => {
  const l = look(CLOUD);
  assert.equal(l.base.state, "password");
  assert.equal(l.base.why[0].at[0].file, `${D}/50-cloud-init.conf`);
  assert.equal(l.root.state, "key");
  const c = close(CLOUD);
  assert.deepEqual(c.steps.map((s) => s.file), [`${D}/00-no-passwords.conf`]);
  assert.ok(c.done && c.key && !look(c.all).open.length);
  assert.equal(every(CLOUD).lines[`${MAIN}:2`].kind, "late");
});

test("PAM asks for the password too", () => {
  assert.equal(look(one("PasswordAuthentication no\nUsePAM yes")).base.state, "password");
  assert.equal(look(one("PasswordAuthentication no\nUsePAM no")).base.state, "key");
  assert.equal(look(one("PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication no")).base.state, "key");
  assert.equal(look(one("AuthenticationMethods publickey,password")).base.state, "both");
});

test("people who fit two blocks at once", () => {
  const l = look(one("PasswordAuthentication no\nKbdInteractiveAuthentication no\nAllowUsers ann\nMatch Address 10.0.0.0/8\nPasswordAuthentication yes\nMatch Group ops\nAllowUsers *"));
  assert.ok(l.open.some((p) => p.who.groups.includes("ops") && p.who.addr.startsWith("10.")));
});

test("what was pasted", () => {
  const grep = "[sudo] password for me:\r\n/etc/ssh/sshd_config:1:# a: b\r\n/etc/ssh/sshd_config:3:UsePAM yes\r\n/etc/ssh/sshd_config.d/a.conf:1:PermitTTY no\r\nConnection to x closed.\r\n";
  assert.deepEqual(split(grep), { [MAIN]: "# a: b\n\nUsePAM yes", [`${D}/a.conf`]: "PermitTTY no" });
  assert.deepEqual(split("==> /etc/ssh/sshd_config <==\nUsePAM yes\n\n==> sshd_config.d/a.conf <==\nPermitTTY no\n"), { [MAIN]: "UsePAM yes\n", [`${D}/a.conf`]: "PermitTTY no\n" });
  assert.deepEqual(split("UsePAM yes"), one("UsePAM yes"));
  assert.deepEqual(split(" \n"), {});
});

test("the command line", () => {
  const paste = Object.entries(CLOUD).map(([f, t]) => `==> ${f} <==\n${t}`).join("\n");
  const open = run(paste, "--fix");
  assert.equal(open.status, 1);
  assert.match(open.stdout, /Still open[^]*50-cloud-init\.conf, line 1[^]*00-no-passwords\.conf/);
  assert.equal(run("PasswordAuthentication no\nKbdInteractiveAuthentication no").status, 0);
  assert.equal(run("Nonsense yes").status, 2);
  assert.equal(JSON.parse(run(paste, "--json").stdout).open, true);
  assert.equal(run("UsePAM yes\nMatch User \u001b[31mx\nPasswordAuthentication yes", "--all").stdout.includes("\u001b"), false);
});
