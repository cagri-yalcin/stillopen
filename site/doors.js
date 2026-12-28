// From the settings files to people: who gets in with a password, which line lets them, how to close it.
import { address, conditions, files as globbed, MAIN, reader, settings, SETTINGS, ways } from "./sshd.js";

/**
 * What was pasted, as { path: text }: from `grep -rn . file folder` (path:line:text), from `tail -n +1 file file…`
 * (==> path <==), or one file as it is.
 */
export function split(paste) {
  const text = paste.replace(/\r\n?/g, "\n").replace(/^\uFEFF/, "").replace(/^(tail|grep): .*$|^Connection to .+ closed\.$/gm, "");
  const found = [...text.matchAll(/^(\/[^:\n]+):(\d{1,6}):(.*)$/gm)];
  if (found.length && !/^==> .+ <==/m.test(text)) {
    const lines = {};
    for (const [, path, n, t] of found) (lines[path] ??= [])[n - 1] = t;
    return Object.fromEntries(Object.entries(lines).map(([p, l]) => [p, Array.from(l, (t) => t ?? "").join("\n")]));
  }
  const all = {};
  const parts = text.split(/^==> (.+) <==[ \t]*$/m);
  if (parts.length === 1) return text.trim() ? { [MAIN]: text } : {};
  for (let i = 1; i < parts.length; i += 2) {
    let path = parts[i].trim().replace(/^\.\//, "");
    if (path[0] !== "/") path = `/etc/ssh/${path}`;
    all[path] = parts[i + 1].replace(/^\n/, "").replace(/\n\n$/, "\n");
  }
  return all;
}

export const mainOf = (all) => (MAIN in all ? MAIN : Object.keys(all).find((f) => f.endsWith("/sshd_config")) ?? Object.keys(all)[0]);

const FAR = "203.0.113.50"; // an address for examples
const person = (more) => {
  const who = { user: "someone", groups: [], addr: FAR, laddr: null, lport: 22, ...more };
  if (!who.groups.length) who.groups = [who.user];
  return { host: who.addr, root: who.user === "root", ...who };
};

/** A name that fits the first pattern of a list which is not a "!" one. */
function sample(list, none = "someone") {
  const p = list.split(",").find((x) => x && x[0] !== "!");
  if (p === undefined) return none;
  return p.replaceAll("?", "x").replaceAll("*", "") || none;
}
function sampleNet(list) {
  const p = list.split(",").find((x) => x && x[0] !== "!");
  if (p === undefined) return FAR;
  const [net, bits] = p.split("/");
  if (address(net)) return bits === undefined || !/\.0$/.test(net) || Number(bits) > 30 ? net : net.replace(/0$/, "7");
  const parts = net.replace(/\*+/g, "7").replace(/\?/g, "7").split(".");
  while (parts.length < 4) parts.push("7");
  return address(parts.join(".")) ? parts.join(".") : FAR;
}

/** Another address of the same network, from its far end. */
function last(net) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(net);
  if (!m || Number(m[5]) > 30) return sampleNet(net);
  const n = ((((m[1] << 24) | (m[2] << 16) | (m[3] << 8) | m[4]) >>> 0) + 2 ** (32 - m[5]) - 2) % 2 ** 32;
  return [24, 16, 8, 0].map((b) => (n >>> b) & 255).join(".");
}

/** Someone whom this Match line fits. */
function fitting(text) {
  const who = {}, about = [];
  for (const [kind, arg] of conditions(text)) {
    if (kind === "user") { who.user = sample(arg); about.push(who.user === arg ? arg : `users ${arg}`); }
    if (kind === "group") { who.groups = [sample(arg)]; about.push(`group ${arg}`); }
    if (kind === "address") { who.addr = sampleNet(arg); about.push(`from ${arg}`); }
    if (kind === "host") { who.host = sample(arg, "host.example").toLowerCase(); about.push(`from ${arg}`); }
    if (kind === "localaddress") { who.laddr = sampleNet(arg); about.push(`to ${arg}`); }
    if (kind === "localport") { who.lport = Number(arg); about.push(`on port ${arg}`); }
    if (kind === "rdomain") { who.rdomain = sample(arg); about.push(`in ${arg}`); }
  }
  return { who, about: about.join(", ") };
}

const where = (at) => ({ file: at.file, line: at.line, text: at.text });

/** What this person needs to get in, and the lines that decide it. */
export function verdict(all, who, main = mainOf(all)) {
  const r = settings(all, who, main);
  if (r.stop) return { stop: r.stop, at: r.at };
  const w = ways(r.set, who), v = (k) => r.set[k].value;
  const why = [];
  const say = (key) => {
    const s = r.set[key];
    why.push({ key, name: SETTINGS[key].name, value: [].concat(s.value).join(" "), at: s.at.map(where), start: !!s.start, block: s.block });
  };
  if (w.out) say(w.out);
  else if (w.password) {
    if (w.plain) say("passwordauthentication");
    if (w.prompt) { say("kbdinteractiveauthentication"); say("usepam"); }
    if (who.root) say("permitrootlogin");
  } else {
    if (who.root && v("permitrootlogin") !== "yes") say("permitrootlogin");
    else {
      if (v("passwordauthentication") === "no") say("passwordauthentication");
      if (v("kbdinteractiveauthentication") === "no") say("kbdinteractiveauthentication");
      else if (v("usepam") === "no") say("usepam");
    }
  }
  if (!w.out && v("authenticationmethods")[0] !== "any") say("authenticationmethods");
  const state = w.password ? "password" : w.both && !w.key ? "both" : w.key ? "key" : w.forced ? "forced" : w.ways.length ? "other" : "none";
  return { state, ...w, why, empty: v("permitemptypasswords") === "yes" && w.password, set: r.set, lines: r.lines };
}

const MOST = 6000;

/** One person for every mix of the names, groups, addresses and ports that the files mention. */
function crowd(base) {
  const users = new Set(["someone", "root"]), groups = new Set(), addrs = new Set([FAR]), hosts = new Set([null]), laddrs = new Set([null]), ports = new Set([22]);
  const bare = (list) => list.split(",").map((p) => p.replace(/^!/, "")).filter(Boolean);
  const from = (list) => { for (const p of bare(list)) { if (/^[\d.:/*?a-f]+$/i.test(p) && !/^\*+$/.test(p)) { addrs.add(sampleNet(p)); addrs.add(last(p)); } else if (/[a-z]/i.test(p)) hosts.add(sample(p, "host.example").toLowerCase()); } };
  for (const l of base.lines) {
    if (l.pass !== 1) continue;
    if (l.key === "match") for (const [kind, arg] of conditions(l.text)) {
      if (kind === "user") for (const p of bare(arg)) users.add(sample(p));
      if (kind === "group") for (const p of bare(arg)) groups.add(sample(p));
      if (kind === "address" || kind === "host") from(arg);
      if (kind === "localaddress") for (const p of bare(arg)) laddrs.add(sampleNet(p));
      if (kind === "localport") { ports.add(Number(arg)); ports.add(arg === "2222" ? 22222 : 2222); }
    }
    if (!l.value) continue;
    if (l.key === "allowusers" || l.key === "denyusers") for (const p of l.value) { const [name, at] = p.split("@"); users.add(sample(name.replace(/^!/, ""))); if (at) from(at); }
    if (l.key === "allowgroups" || l.key === "denygroups") for (const p of l.value) groups.add(sample(p.replace(/^!/, "")));
  }
  const g = [...groups];
  let sets = [[]];
  if (g.length <= 6) for (const x of g) sets = sets.concat(sets.map((s) => [...s, x]));
  else sets = [[], ...g.map((x) => [x]), ...g.flatMap((x, i) => g.slice(i + 1).map((y) => [x, y])), g];
  const mixes = users.size * sets.length * addrs.size * hosts.size * laddrs.size * ports.size;
  const people = [];
  out: for (const lport of ports) for (const laddr of laddrs) for (const host of hosts) for (const addr of addrs) for (const s of sets) for (const user of users) {
    if (people.length >= MOST) break out;
    people.push(person({ user, groups: [user, ...s], addr, laddr, lport, ...(host && { host }) }));
  }
  return { people, all: mixes <= MOST && g.length <= 6 };
}

function describe(who) {
  const parts = [who.user === "someone" ? "" : who.user], groups = who.groups.filter((g) => g !== who.user);
  if (groups.length) parts.push(`in the group${groups.length > 1 ? "s" : ""} ${groups.join(" and ")}`);
  if (who.host !== who.addr) parts.push(`from ${who.host}`);
  else if (who.addr !== FAR) parts.push(`from ${who.addr}`);
  if (who.laddr) parts.push(`to ${who.laddr}`);
  if (who.lport !== 22) parts.push(`on port ${who.lport}`);
  const text = parts.filter(Boolean).join(", ");
  return who.user === "someone" ? `anyone ${text}`.trim() : text;
}

/** The plainest person who still gets in. */
function plainest(who, getsIn) {
  const g = who.groups.filter((x) => x !== who.user);
  const tries = [(w) => ({ ...w, host: w.addr }), (w) => ({ ...w, laddr: null }), (w) => ({ ...w, lport: 22 }), (w) => ({ ...w, addr: FAR, ...(w.host === w.addr && { host: FAR }) }),
    ...g.map((x) => (w) => ({ ...w, groups: w.groups.filter((y) => y !== x) })),
    (w) => (w.root ? w : { ...w, user: "someone", groups: ["someone", ...w.groups.filter((y) => y !== w.user)] })];
  for (const t of tries) { const next = t(who); if (getsIn(next)) who = next; }
  return who;
}

/** A person, tried again as a member of an allowed group if only that keeps them out. */
function tried(all, main, who, label) {
  let v = verdict(all, who, main);
  if (!v.stop && v.out === "allowgroups" && !who.asked) {
    const group = sample(v.set.allowgroups.value[0]);
    const member = { ...who, groups: [...who.groups, group] };
    const again = verdict(all, member, main);
    if (again.out !== "allowgroups") return { who: member, label: `${label}, if in the group ${group}`, ...again };
  }
  return { who, label, ...v };
}

const key = (w) => JSON.stringify([w.user, [...w.groups].sort(), w.addr, w.host, w.laddr, w.lport]);

/** Everyone whom the files treat in a way of their own. */
export function look(all, main = mainOf(all)) {
  const base = tried(all, main, person({}), "Anyone else");
  if (base.stop) return { stop: base.stop, at: base.at, people: [], unsure: [] };
  if (base.label !== "Anyone else") Object.assign(base, verdict(all, person({}), main), { who: person({}), label: "Anyone else" });
  const root = tried(all, main, person({ user: "root", root: true }), "root");
  const people = [root], unsure = [];
  const seen = new Set([JSON.stringify([root.who.user, root.who.groups, root.who.addr])]);
  const add = (p) => {
    const id = JSON.stringify([p.who.user, p.who.groups, p.who.addr, p.who.host, p.who.laddr, p.who.lport]);
    if (!seen.has(id)) { seen.add(id); people.push(p); }
  };
  const same = (a, b) => a.state === b.state && !!a.out === !!b.out;

  const blocks = new Map();
  for (const l of base.lines) if (l.key === "match") blocks.set(`${l.at.file}:${l.at.line}`, l);
  for (const b of blocks.values()) {
    const { who, about } = fitting(b.text);
    if (!about) continue; // Match all
    const active = (v) => v.lines?.some((l) => l.pass === 2 && l.key === "match" && l.active && l.at.file === b.at.file && l.at.line === b.at.line);
    const p = tried(all, main, person(who), about);
    if (!active(p)) { unsure.push(where({ ...b.at, text: b.text })); continue; }
    if (p.who.user !== "someone" || !same(p, base)) add(p);
    if (!who.user) {
      const boss = tried(all, main, person({ ...who, user: "root", root: true, groups: ["root", ...(who.groups ?? [])] }), `root, ${about}`);
      if (active(boss) && !same(boss, root)) add(boss);
    }
  }
  // People whom AllowUsers and AllowGroups let in.
  for (const l of base.lines) {
    if (l.pass !== 1 || !l.value) continue;
    if (l.key === "allowusers") for (const p of l.value) {
      const [name, from] = p.split("@");
      const who = person({ user: sample(name), ...(from && { addr: sampleNet(from) }) });
      if (from && !/^[\d.:/*?a-f,!]+$/i.test(from)) who.host = sample(from, "host.example").toLowerCase();
      if (p[0] !== "!") add(tried(all, main, who, p === sample(name) ? p : `users ${p}`));
    }
    if (l.key === "allowgroups") for (const g of l.value) add(tried(all, main, person({ groups: [sample(g)] }), `group ${g}`));
  }
  people.push(base);

  // Everyone else: all mixes of what the files mention.
  const read = reader(all, main), mixes = crowd(base);
  const getsIn = (who) => { const r = read(who, true); return !r.stop && ways(r.set, who).password; };
  const known = new Set(people.filter((p) => p.state === "password").map((p) => key(p.who)));
  for (const who of mixes.people) {
    if (!getsIn(who)) continue;
    const plain = plainest(who, getsIn);
    if (known.has(key(plain))) continue;
    known.add(key(plain));
    people.splice(-1, 0, { who: plain, label: describe(plain), ...verdict(all, plain, main) });
  }
  const open = people.filter((p) => p.state === "password");
  return { people, unsure, open, base, root, every: mixes.all };
}

export const myself = (user, groups, addr) => {
  const who = person({ user: user || "someone", groups: groups.length ? groups : [user || "someone"], addr: addr || FAR });
  return { ...who, asked: true };
};

/** What sshd does with each line of the files. */
export function every(all, main = mainOf(all)) {
  const r = settings(all, person({}), main);
  const out = {};
  for (const l of r.lines) {
    const id = `${l.at.file}:${l.at.line}`;
    if (l.pass === 2) { if (l.took && l.active && out[id] && out[id].kind === "late") out[id] = { kind: "counts" }; continue; }
    if (l.key === "match") out[id] = { kind: "match" };
    else if (l.key === "include") out[id] = { kind: "include", files: [...(out[id]?.files ?? []), ...l.found], selector: l.selector };
    else if (l.other) out[id] = { kind: "other" };
    else if (!l.active) out[id] = { kind: "some", block: l.block };
    else if (l.took) out[id] = { kind: "counts" };
    else out[id] = { kind: "late", by: l.by };
  }
  if (r.stop) out[`${r.at.file}:${r.at.line}`] = { kind: "stop", why: r.stop };
  const older = r.stop ? null : settings(all, person({}), main, true);
  const read = new Set([main, ...r.lines.filter((l) => l.key === "include").flatMap((l) => l.found)]);
  const missing = r.lines.filter((l) => l.pass === 1 && l.key === "include" && !l.found.length).map((l) => l.selector);
  return { lines: out, unread: r.stop ? [] : Object.keys(all).filter((f) => !read.has(f)), missing: [...new Set(missing)], stop: r.stop ? { why: r.stop, at: r.at } : null, older: older?.stop ? { why: older.stop, at: older.at } : null };
}

const OFF = "PasswordAuthentication no\nKbdInteractiveAuthentication no\n";

/** The changes after which nobody in look() gets in with a password alone. Every step is tried out first. */
export function close(all, main = mainOf(all)) {
  let now = { ...all };
  const steps = [];
  const open = () => look(now, main);
  let l = open();
  if (l.stop || !l.open.length) return null;
  const put = (text) => {
    for (const inc of settings(now, {}, main).lines.filter((x) => x.pass === 1 && x.key === "include" && x.active)) {
      const dir = inc.selector.slice(0, inc.selector.lastIndexOf("/") + 1);
      const path = `${dir[0] === "/" ? "" : "/etc/ssh/"}${dir}00-no-passwords.conf`;
      if (path in now || !globbed({ [path]: "" }, inc.selector[0] === "/" ? inc.selector : `/etc/ssh/${inc.selector}`).length) continue;
      const next = { ...now, [path]: text }, s = settings(next, {}, main);
      if (s.stop || (s.set.passwordauthentication.at[0]?.file === path && s.set.kbdinteractiveauthentication.at[0]?.file === path)) return { next, step: { kind: "new", file: path, text } };
    }
    return { next: { ...now, [main]: text + now[main] }, step: { kind: "top", file: main, text } };
  };
  let shift = 0, general = false;
  const switches = ["passwordauthentication", "kbdinteractiveauthentication"];
  for (let i = 0; i < 60; i++) {
    l = open();
    if (l.stop || !l.open.length) break;
    const why = l.open.flatMap((p) => p.why).filter((w) => switches.includes(w.key));
    if (!general && why.some((w) => !w.block)) {
      general = true;
      // Without a password, some files leave no way in at all. Then keys have to be switched on too.
      const tries = [OFF, `${OFF}PubkeyAuthentication yes\n`, `${OFF}PubkeyAuthentication yes\nAuthenticationMethods publickey\n`].map(put);
      const starts = tries.map(({ next }) => settings(next, {}, main));
      const n = starts.findIndex((s) => !s.stop && s.set.pubkeyauthentication.value === "yes");
      const good = tries[n >= 0 ? n : Math.max(0, starts.findIndex((s) => !s.stop))];
      now = good.next;
      steps.unshift(good.step);
      if (good.step.kind === "top") shift = good.step.text.split("\n").length - 1;
      continue;
    }
    const w = why.find((x) => x.value === "yes" && x.at.length && x.block);
    if (!w) break;
    const at = w.at[0], lines = now[at.file].split("\n"), text = `${/^\s*/.exec(lines[at.line - 1])[0]}${w.name} no`;
    steps.push({ kind: "line", file: at.file, line: at.line - (at.file === main ? shift : 0), old: lines[at.line - 1].trim(), text: text.trim() });
    lines[at.line - 1] = text;
    const next = { ...now, [at.file]: lines.join("\n") };
    if (look(next, main).stop) { steps.pop(); break; } // sshd would not start again after it
    now = next;
  }
  l = open();
  return { steps, done: !l.stop && !l.open.length, key: !l.stop && l.people.some((p) => p.key), all: now };
}
