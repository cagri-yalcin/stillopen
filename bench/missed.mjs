// "Nobody gets in with a password" is a strong thing to say. This looks for people whom look() misses:
// random files, and for each many random people. node bench/missed.mjs [cases] [seed]
import { close, look } from "../site/doors.js";
import { MAIN, settings, ways } from "../site/sshd.js";

const cases = Number(process.argv[2] ?? 3000);
let seed = Number(process.argv[3] ?? 1);
const next = () => { seed = (seed + 0x6d2b79f5) | 0; let t = Math.imul(seed ^ (seed >>> 15), 1 | seed); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const one = (a) => a[Math.floor(next() * a.length)];
const NAMES = ["ann", "bob", "deploy", "root", "backup"], GROUPS = ["staff", "ops", "ssh-users"], NETS = ["10.0.0.0/8", "10.0.5.0/24", "192.168.1.20", "10.0.*", "0.0.0.0/0"];
const ADDR = ["10.0.5.9", "10.0.9.9", "192.168.1.20", "203.0.113.50", "10.7.7.7"];

function rule() {
  const n = next();
  if (n < 0.6) return `${one(["PasswordAuthentication", "KbdInteractiveAuthentication", "PubkeyAuthentication"])} ${one(["yes", "no", "no"])}`;
  if (n < 0.75) return `PermitRootLogin ${one(["yes", "no", "prohibit-password"])}`;
  if (n < 0.85) return `${one(["AllowUsers", "DenyUsers"])} ${one([...NAMES, "b*", "ann bob", "*@10.0.0.0/8", "deploy@10.0.*"])}`;
  if (n < 0.93) return `${one(["AllowGroups", "DenyGroups"])} ${one([...GROUPS, "staff ops"])}`;
  return `AuthenticationMethods ${one(["any", "publickey", "publickey,password", "password"])}`;
}
function fits() {
  const kinds = { User: () => one([...NAMES, "b*", "ann,bob", "!root,*", "*,!ann"]), Group: () => one([...GROUPS, "staff,ops", "!ops,*"]), Address: () => one([...NETS, "!10.0.5.0/24,10.0.0.0/8"]), LocalPort: () => one(["22", "2222"]) };
  const k = Object.keys(kinds), a = one(k), b = one(k);
  return next() < 0.05 ? "all" : [...new Set(next() < 0.7 ? [a] : [a, b])].map((x) => `${x} ${kinds[x]()}`).join(" ");
}
function file() {
  const out = ["UsePAM yes"];
  for (let b = Math.floor(next() * 4), i = 0; i <= b; i++) {
    if (i) out.push(`Match ${fits()}`);
    for (let n = 1 + Math.floor(next() * 3); n > 0; n--) out.push(rule());
  }
  return out.join("\n");
}
const crowd = [];
for (const user of [...NAMES, "someone"]) for (const addr of ADDR) for (const lport of [22, 2222]) for (let g = 0; g < 8; g++)
  crowd.push({ user, root: user === "root", groups: [user, ...GROUPS.filter((_, i) => g & (1 << i))], addr, host: addr, laddr: null, lport });
const getsIn = (all) => crowd.find((who) => { const r = settings(all, who); return !r.stop && ways(r.set, who).password; });

let refused = 0, closed = 0, shut = 0, missed = 0, half = 0;
for (let i = 0; i < cases; i++) {
  const all = { [MAIN]: file() }, l = look(all);
  if (l.stop) { refused++; continue; }
  if (!l.open.length && !l.unsure.length) {
    closed++;
    const who = getsIn(all);
    if (who) { if (++missed <= 3) console.log("---- missed", JSON.stringify(who), "\n" + all[MAIN]); }
  } else if (l.open.length) {
    const c = close(all);
    if (!c.done) { half++; if (half <= 2) console.log("---- not closed", JSON.stringify(c.steps), "\n" + all[MAIN]); continue; }
    shut++;
    const who = getsIn(c.all);
    if (who && !look(c.all).unsure.length && ++missed <= 3) console.log("---- missed after the fix", JSON.stringify(who), "\n" + c.all[MAIN]);
  }
}
console.log(`${cases} files: ${refused} refused, ${closed} called closed, ${shut} closed by the fix, ${half} not closed, ${missed} people missed`);
process.exitCode = missed ? 1 : 0;
