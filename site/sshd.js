// How OpenSSH's server reads its settings. Written after servconf.c, match.c, addrmatch.c and
// auth2.c of OpenSSH 9.6, and compared with the real sshd in bench/.

const FLAG = { yes: "yes", no: "no" };
const TCP = { yes: "yes", all: "yes", no: "no", remote: "remote", local: "local" };
const ROOT = { "without-password": "prohibit-password", "prohibit-password": "prohibit-password", "forced-commands-only": "forced-commands-only", yes: "yes", no: "no" };

/** The settings this tool follows: how they are read, the value without any line, and if a Match block may set them. */
export const SETTINGS = {
  passwordauthentication: { name: "PasswordAuthentication", words: FLAG, start: "yes", match: true },
  kbdinteractiveauthentication: { name: "KbdInteractiveAuthentication", words: FLAG, start: "yes", match: true },
  pubkeyauthentication: { name: "PubkeyAuthentication", words: FLAG, start: "yes", match: true },
  hostbasedauthentication: { name: "HostbasedAuthentication", words: FLAG, start: "no", match: true },
  gssapiauthentication: { name: "GSSAPIAuthentication", words: FLAG, start: "no", match: true },
  kerberosauthentication: { name: "KerberosAuthentication", words: FLAG, start: "no", match: true },
  permitrootlogin: { name: "PermitRootLogin", words: ROOT, start: "prohibit-password", match: true },
  permitemptypasswords: { name: "PermitEmptyPasswords", words: FLAG, start: "no", match: true },
  usepam: { name: "UsePAM", words: FLAG, start: "no" },
  strictmodes: { name: "StrictModes", words: FLAG, start: "yes" },
  x11forwarding: { name: "X11Forwarding", words: FLAG, start: "no", match: true },
  allowtcpforwarding: { name: "AllowTcpForwarding", words: TCP, start: "yes", match: true },
  allowagentforwarding: { name: "AllowAgentForwarding", words: FLAG, start: "yes", match: true },
  disableforwarding: { name: "DisableForwarding", words: FLAG, start: "no", match: true },
  permittty: { name: "PermitTTY", words: FLAG, start: "yes", match: true },
  maxauthtries: { name: "MaxAuthTries", number: true, start: "6", match: true },
  allowusers: { name: "AllowUsers", list: true, start: [], match: true },
  denyusers: { name: "DenyUsers", list: true, start: [], match: true },
  allowgroups: { name: "AllowGroups", list: true, start: [], match: true },
  denygroups: { name: "DenyGroups", list: true, start: [], match: true },
  authenticationmethods: { name: "AuthenticationMethods", methods: true, start: ["any"], match: true },
};

const ALIAS = { challengeresponseauthentication: "kbdinteractiveauthentication", skeyauthentication: "kbdinteractiveauthentication" };

// The other words that sshd knows. Their values are not looked at.
const IN_MATCH = `loglevel logverbose rhostsrsaauthentication hostbasedusesnamefrompacketonly hostbasedacceptedalgorithms
hostbasedacceptedkeytypes rsaauthentication pubkeyacceptedalgorithms pubkeyacceptedkeytypes pubkeyauthoptions ignorerhosts
x11displayoffset x11uselocalhost rekeylimit gatewayports subsystem maxsessions banner clientaliveinterval clientalivecountmax
authorizedkeysfile authorizedkeysfile2 acceptenv setenv permittunnel permituserrc permitopen permitlisten forcecommand
chrootdirectory revokedkeys trustedusercakeys authorizedprincipalsfile ipqos authorizedkeyscommand authorizedkeyscommanduser
authorizedprincipalscommand authorizedprincipalscommanduser streamlocalbindmask streamlocalbindunlink allowstreamlocalforwarding
exposeauthinfo rdomain casignaturealgorithms requiredrsasize channeltimeout unusedconnectiontimeout refuseconnection
gssapienablek5users rsaminsize`.split(/\s+/);
const ONLY_GLOBAL = `pamauthenticationviakbdint port hostkey hostdsakey hostkeyagent pidfile modulifile serverkeybits logingracetime
keyregenerationinterval syslogfacility rhostsauthentication hostkeyalgorithms dsaauthentication kerberosorlocalpasswd
kerberosticketcleanup kerberosgetafstoken kerberostgtpassing afstokenpassing gssapicleanupcredentials gssapicleanupcreds
gssapistrictacceptorcheck gssapikeyexchange gssapistorecredentialsonrekey gssapikexalgorithms gssusesessionccache
gssapiusesessioncredcache checkmail listenaddress addressfamily printmotd printlastlog ignoreuserknownhosts xauthlocation
permitblacklistedkeys permituserenvironment uselogin compression tcpkeepalive keepalive ciphers macs protocol maxstartups
persourcemaxstartups persourcenetblocksize persourcepenalties persourcepenaltyexemptlist usedns verifyreversemapping
reversemappingcheck useprivilegeseparation hostcertificate kexalgorithms versionaddendum fingerprinthash securitykeyprovider
debianbanner sshdsessionpath sshdauthpath`.split(/\s+/);
const OTHER = new Map([...IN_MATCH.map((w) => [w, true]), ...ONLY_GLOBAL.map((w) => [w, false])]);

export const METHODS = ["publickey", "password", "keyboard-interactive", "hostbased", "gssapi-with-mic", "gssapi-keyex"];

class Stop extends Error {
  constructor(why, at) { super(why); this.at = at; }
}

// ------------------------------------------------------------------- words in a line

/** strdelim(): the next word, ending at a blank, one = or a quote. Returns [word, rest]; the word is null at a lone quote. */
function word(s) {
  if (s === null) return [null, null];
  const i = s.search(/[ \t\r\n"=]/);
  if (i < 0) return [s, null];
  if (s[i] === '"') {
    const end = s.indexOf('"', i + 1);
    return end < 0 ? [null, null] : [s.slice(0, i) + s.slice(i + 1, end), s.slice(end + 1).replace(/^[ \t\r\n]+/, "")];
  }
  let rest = s.slice(i + 1).replace(/^[ \t\r\n]+/, "");
  if (s[i] !== "=" && rest[0] === "=") rest = rest.slice(1).replace(/^[ \t\r\n]+/, "");
  return [s.slice(0, i), rest];
}

/** argv_split(): all words of the value, with '…', "…" and \ taken away, up to a #. Null if a quote is not closed. */
function words(s) {
  const out = [];
  for (let i = 0; i < s.length; i++) {
    if (s[i] === " " || s[i] === "\t") continue;
    if (s[i] === "#") break;
    let arg = "", quote = "";
    for (; i < s.length; i++) {
      const c = s[i];
      if (c === "\\") {
        const n = s[i + 1];
        if (n === "'" || n === '"' || n === "\\" || (!quote && n === " ")) arg += s[++i];
        else arg += c;
      } else if (!quote && (c === " " || c === "\t")) break;
      else if (!quote && (c === '"' || c === "'")) quote = c;
      else if (quote && c === quote) quote = "";
      else arg += c;
    }
    if (quote) return null;
    out.push(arg);
  }
  return out;
}

// ------------------------------------------------------------------- patterns and addresses

/** match_pattern(): * and ? */
export function like(s, pattern) {
  let i = 0, p = 0, star = -1, back = 0;
  while (i < s.length) {
    if (p < pattern.length && pattern[p] === "*") { star = p++; back = i; }
    else if (p < pattern.length && (pattern[p] === "?" || pattern[p] === s[i])) { i++; p++; }
    else if (star >= 0) { p = star + 1; i = ++back; }
    else return false;
  }
  while (pattern[p] === "*") p++;
  return p === pattern.length;
}

/** match_pattern_list(): 1 yes, 0 no, -1 a pattern with ! says no */
function inList(s, list, lower) {
  let yes = 0;
  if (list.endsWith(",")) list = list.slice(0, -1);
  for (let p of list.split(",")) {
    const not = p[0] === "!";
    if (not) p = p.slice(1);
    if (like(s, lower ? p.toLowerCase() : p)) { if (not) return -1; yes = 1; }
  }
  return yes;
}

/** An address as bytes, or null. */
export function address(s) {
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) {
    const b = s.split(".").map(Number);
    return b.every((x) => x < 256) ? b : null;
  }
  if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s)) return null;
  const tail = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(s);
  if (tail) {
    const v4 = address(tail[2]);
    if (!v4) return null;
    s = tail[1] + ((v4[0] << 8) | v4[1]).toString(16) + ":" + ((v4[2] << 8) | v4[3]).toString(16);
  }
  const half = s.split("::");
  if (half.length > 2) return null;
  const parts = half.map((h) => (h === "" ? [] : h.split(":")));
  const n = parts.flat().length;
  if (half.length === 1 ? n !== 8 : n > 7) return null;
  const all = half.length === 1 ? parts[0] : [...parts[0], ...Array(8 - n).fill("0"), ...parts[1]];
  if (!all.every((x) => /^[0-9a-f]{1,4}$/i.test(x))) return null;
  return all.flatMap((x) => [parseInt(x, 16) >> 8, parseInt(x, 16) & 255]);
}

const bit = (b, i) => (b[i >> 3] >> (7 - (i & 7))) & 1;

/** addr_match_list(): 1 yes, 0 no, -1 a ! entry says no, -2 a network that sshd refuses. Without addr only -2 matters. */
function inNets(addr, list) {
  const mine = addr === null ? null : address(addr);
  if (addr !== null && !mine) return 0;
  let yes = 0;
  for (let p of list.split(",")) {
    const not = p[0] === "!";
    if (not) p = p.slice(1);
    if (p === "") return -2;
    const m = /^([^/]*)(?:\/(\d+))?$/.exec(p);
    const net = m && !(m[2] !== undefined && Number(m[2]) > 128) ? address(m[1]) : null;
    let hit;
    if (net) {
      const len = m[2] === undefined ? net.length * 8 : Number(m[2]);
      if (len > net.length * 8) return -2;
      for (let i = len; i < net.length * 8; i++) if (bit(net, i)) return -2;
      hit = mine && mine.length === net.length;
      for (let i = 0; hit && i < len; i++) hit = bit(net, i) === bit(mine, i);
    } else hit = addr !== null && like(addr, p);
    if (hit) { if (not) return -1; yes = 1; }
  }
  return yes;
}

/** match_user(): a pattern of AllowUsers or DenyUsers, name or name@from */
export function isUser(who, pattern) {
  const at = pattern.indexOf("@");
  if (at < 0) return like(who.user, pattern);
  if (!like(who.user, pattern.slice(0, at))) return false;
  const from = pattern.slice(at + 1), net = inNets(who.addr, from);
  if (net === -1) return false;
  const name = inList(who.host.toLowerCase(), from, true);
  return name !== -1 && (name === 1 || net === 1);
}

/** glob() of an Include line: files in the order in which sshd reads them. */
export function files(all, selector) {
  let re = "^";
  for (let i = 0; i < selector.length; i++) {
    const c = selector[i], first = i === 0 || selector[i - 1] === "/";
    if (c === "*") re += (first ? "(?!\\.)" : "") + "[^/]*";
    else if (c === "?") re += (first ? "(?!\\.)" : "") + "[^/]";
    else if (c === "[" && selector.indexOf("]", i + 2) > 0) {
      const end = selector.indexOf("]", i + 2);
      re += "[" + selector.slice(i + 1, end).replace(/^!/, "^").replace(/[\\\]]/g, "\\$&") + "]";
      i = end;
    } else re += c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  }
  const m = new RegExp(re + "$");
  const plain = !/[*?[]/.test(selector);
  return Object.keys(all).filter((f) => (plain ? f === selector : m.test(f))).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The conditions of a Match line, as [["user", "bob"], …]. */
export function conditions(text) {
  let rest = word(text)[1], w;
  const out = [];
  for (;;) {
    [w, rest] = word(rest);
    if (!w || w[0] === "#") return out;
    let arg;
    [arg, rest] = word(rest);
    out.push([w.toLowerCase(), arg ?? ""]);
  }
}

// ------------------------------------------------------------------- the settings files

/** match_cfg_line(): does this Match line fit? who is null in the first pass, which only looks at the spelling. */
function matches(rest, who, at) {
  let fits = 1, count = 0, w;
  for (;;) {
    [w, rest] = word(rest);
    if (w === null || w === "" || w[0] === "#") break;
    count++;
    const kind = w.toLowerCase();
    let arg;
    [arg, rest] = word(rest);
    const none = arg === null || arg === "" || arg[0] === "#";
    if (kind === "all") {
      if (count > 1 || !none) throw new Stop("“all” cannot stand with other conditions on a Match line", at);
      return 1;
    }
    if (none) throw new Stop(`nothing after “${w}” on the Match line`, at);
    const has = (v) => who !== null && v !== null && v !== undefined;
    if (kind === "user") fits &= has(who?.user) && inList(who.user, arg) === 1;
    else if (kind === "group") {
      const r = has(who?.user) ? who.groups.map((g) => inList(g, arg)) : [];
      fits &= !r.includes(-1) && r.includes(1);
      // sshd stops at the first group that a ! names, wherever it stands: the same result
    } else if (kind === "host") fits &= has(who?.host) && inList(who.host.toLowerCase(), arg, true) === 1;
    else if (kind === "address" || kind === "localaddress") {
      const mine = kind === "address" ? who?.addr : who?.laddr;
      const r = inNets(has(mine) ? mine : null, arg);
      if (r === -2) throw new Stop(`“${arg}” is not a network: the bits after the / have to be 0`, at);
      fits &= has(mine) && r === 1;
    } else if (kind === "localport") {
      if (!/^\d+$/.test(arg) || Number(arg) < 1 || Number(arg) > 65535) throw new Stop(`“${arg}” is not a port`, at);
      fits &= has(who?.lport) && Number(arg) === who.lport;
    } else if (kind === "rdomain") fits &= has(who?.rdomain) && inList(who.rdomain, arg) === 1;
    else throw new Stop(`sshd does not know the condition “${w}” on a Match line`, at);
  }
  if (!count) throw new Stop("a Match line needs a condition", at);
  return fits ? 1 : 0;
}

/** One value, as sshd takes it. */
function value(key, args, at) {
  const s = SETTINGS[key];
  const bad = (why) => { throw new Stop(why, at); };
  if (s.words || s.number) {
    if (!args.length || args[0] === "") bad(`${s.name} has no value`);
    const v = s.number ? (/^\d{1,9}$/.test(args[0]) ? String(Number(args[0])) : undefined) : Object.hasOwn(s.words, args[0].toLowerCase()) ? s.words[args[0].toLowerCase()] : undefined;
    if (v === undefined) bad(`${s.name} cannot be “${args[0]}”`);
    if (args.length > 1) bad(`${s.name} has more than one value`);
    return v;
  }
  if (args.some((a) => a === "")) bad(`${s.name} has an empty entry`);
  if (s.methods) {
    if (!args.length) bad(`${s.name} has no value`);
    if (args.includes("any") && args.length > 1) bad("“any” has to stand alone in AuthenticationMethods");
    for (const list of args) if (list !== "any")
      for (const m of list.split(",")) if (!METHODS.includes(m.split(":")[0]) && m !== "none") bad(`sshd does not know the way in “${m}”`);
  } else if (key === "allowusers" || key === "denyusers") {
    for (const a of args) if (a.includes("@") && inNets(null, a.slice(a.indexOf("@") + 1)) === -2) bad(`“${a}” does not name a network that sshd takes`);
  }
  return args;
}

const MAX_DEPTH = 16;

/** One pass over the files. who is null in the first one. old: as OpenSSH 9.6 does it, where that differs from 10.2. Returns what was set, and calls see() for each line. */
function pass(all, main, who, see, old = false) {
  const set = {};
  const state = { active: who === null, block: null };
  const read = (file, flags, depth) => {
    if (depth > MAX_DEPTH) throw new Stop("too many files include each other", { file, line: 1 });
    const own = { ...flags };
    all[file].split("\n").forEach((raw, i) => {
      const at = { file, line: i + 1 };
      const text = raw.replace(/^[ \t\r]+/, "").replace(/(?!^)[ \t\r\n\f]+$/, "");
      if (text === "") return;
      let [w, rest] = word(text);
      if (w === "") [w, rest] = word(rest);
      if (!w || w[0] === "#") return;
      if (rest === null || rest === "") throw new Stop(`nothing after “${w}”`, at);
      const lower = w.toLowerCase(), key = ALIAS[lower] ?? lower;
      const known = SETTINGS[key] || key === "match" || key === "include" || OTHER.has(key);
      if (!known) throw new Stop(`sshd does not know the setting “${w}”`, at);
      const args = words(rest);
      if (!args) throw new Stop("a quote is not closed", at);
      const inMatch = key === "match" || key === "include" || (SETTINGS[key] ? SETTINGS[key].match : OTHER.get(key));
      if (!state.active && !inMatch) {
        if (who === null) throw new Stop(`${SETTINGS[key]?.name ?? w} cannot stand in a Match block`, at);
        return;
      }
      if (key === "match") {
        const fits = matches(rest, own.never ? null : who, at);
        state.active = own.never ? false : fits === 1;
        state.block = { ...at, text };
        own.only = false;
        see?.({ at, key, text, active: state.active });
        return;
      }
      if (key === "include") {
        if (!args.length) throw new Stop("Include has no file name", at);
        for (const a of args) {
          if (a === "") throw new Stop("Include has an empty file name", at);
          const before = { ...state };
          const found = files(all, a[0] === "/" || a[0] === "~" ? a : `/etc/ssh/${a}`);
          see?.({ at, key, text, active: state.active, found, selector: a });
          for (const f of found) {
            read(f, own.only ? { only: true } : { never: !before.active }, depth + 1);
            Object.assign(state, before);
          }
        }
        return;
      }
      if (OTHER.has(key)) { see?.({ at, key, text, active: state.active, other: true, block: state.block }); return; }
      const v = value(key, args, at);
      const s = SETTINGS[key], had = set[key];
      if (s.methods && had && v.includes("any") && state.active && old) throw new Stop("“any” cannot follow another AuthenticationMethods line", at);
      let took = false;
      if (state.active) {
        if (s.list) {
          if (v.length) { (set[key] ??= { value: [], at: [] }); set[key].value.push(...v); set[key].at.push({ ...at, text }); took = true; }
        } else if (!had) { set[key] = { value: v, at: [{ ...at, text }], block: state.block }; took = true; }
      }
      see?.({ at, key, text, active: state.active, took, value: v, by: !took && had ? had.at[0] : null, block: state.block });
    });
  };
  if (!(main in all)) throw new Stop("there is no such file", { file: main, line: 0 });
  read(main, { only: who !== null }, 0);
  return set;
}

export const MAIN = "/etc/ssh/sshd_config";

/**
 * The settings that sshd uses for one person, like `sshd -T -C user=…,addr=…`.
 * who: { user, groups, host, addr, laddr, lport }; what is missing fits no Match line.
 * Returns { set: { name: { value, at, start } }, lines } or { stop, at } if sshd refuses the files.
 */
export function settings(all, who = {}, main = MAIN, old = false) {
  return reader(all, main, old)(who);
}

/** settings() for many people: what does not depend on the person is read once. */
export function reader(all, main = MAIN, old = false) {
  const start = [];
  let first, stopped = null;
  const caught = (e, lines) => {
    if (!(e instanceof Stop)) throw e;
    return { stop: e.message, at: e.at, lines };
  };
  try {
    first = pass(all, main, null, (l) => start.push({ ...l, pass: 1 }), old);
    const lists = first.authenticationmethods;
    const on = (m) => (first[SWITCH[m]] ?? { value: SETTINGS[SWITCH[m]]?.start }).value === "yes";
    if (lists && lists.value[0] !== "any" && !lists.value.some((l) => l.split(",").every((s) => on(s.split(":")[0])))) {
      throw new Stop("AuthenticationMethods asks for a way in that is switched off", lists.at[0]);
    }
  } catch (e) { stopped = caught(e, start); }
  return (who, quiet = false) => {
    if (stopped) return stopped;
    const person = { user: null, groups: [], host: null, addr: null, laddr: null, lport: null, rdomain: null, ...who };
    const lines = quiet ? [] : [...start];
    try {
      const second = pass(all, main, person, quiet ? null : (l) => lines.push({ ...l, pass: 2 }), old);
      const set = {};
      for (const [key, s] of Object.entries(SETTINGS)) {
        const from = (s.match && second[key]) || first[key];
        set[key] = from ? { value: from.value, at: from.at, block: s.match && second[key] ? from.block ?? null : null } : { value: s.start, at: [], start: true };
      }
      return { set, lines };
    } catch (e) { return caught(e, lines); }
  };
}

// ------------------------------------------------------------------- who gets in

/** allowed_user(): the first list that keeps this person out, or null. */
function keptOut(set, who) {
  const v = (k) => set[k].value;
  if (v("denyusers").some((p) => isUser(who, p))) return "denyusers";
  if (v("allowusers").length && !v("allowusers").some((p) => isUser(who, p))) return "allowusers";
  const has = (list) => { // ga_match()
    return who.groups.some((g) => list.some((p) => like(g, p)));
  };
  if (v("denygroups").length && has(v("denygroups"))) return "denygroups";
  if (v("allowgroups").length && !has(v("allowgroups"))) return "allowgroups";
  return null;
}

const SWITCH = { publickey: "pubkeyauthentication", password: "passwordauthentication", "keyboard-interactive": "kbdinteractiveauthentication", hostbased: "hostbasedauthentication", "gssapi-with-mic": "gssapiauthentication", none: "permitemptypasswords" };
const SECRET = ["password", "keyboard-interactive"];

/**
 * How can this person get in? root: true for user number 0.
 * Returns { password, key, both, why, ways, out }: `password` is true when a password alone is enough.
 */
export function ways(set, who) {
  const v = (k) => set[k].value;
  const out = keptOut(set, who);
  const root = who.root ? v("permitrootlogin") : "yes";
  const on = (m) => SWITCH[m] !== undefined && v(SWITCH[m]) === "yes";
  const works = (step) => {
    const [m, sub] = step.split(":");
    if (!on(m) || m === "none") return false;
    if (m === "keyboard-interactive" && (v("usepam") !== "yes" || (sub && sub !== "pam"))) return false;
    if (m === "password" && sub) return false;
    if (root === "yes") return true;
    return root === "prohibit-password" && !SECRET.includes(m);
  };
  const lists = v("authenticationmethods");
  const any = lists.length === 1 && lists[0] === "any";
  const possible = (any ? Object.keys(SWITCH) : lists).map((l) => l.split(",")).filter((l) => l.every((s) => on(s.split(":")[0])) && l.every(works));
  const secret = (s) => SECRET.includes(s.split(":")[0]);
  return {
    out,
    ways: out ? [] : possible,
    password: !out && possible.some((l) => l.every(secret)),
    key: !out && possible.some((l) => l.every((s) => s === "publickey")),
    both: !out && possible.some((l) => l.some(secret) && !l.every(secret)),
    prompt: !out && possible.some((l) => l.every((s) => s.startsWith("keyboard-interactive"))),
    plain: !out && possible.some((l) => l.every((s) => s === "password")),
    forced: !out && root === "forced-commands-only" && on("publickey"),
  };
}
