#!/usr/bin/env node
import { readdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";
import { parseArgs } from "node:util";
import { close, every, look, split } from "../site/doors.js";
import { files as globbed, MAIN } from "../site/sshd.js";
import { headline, older, place, reasons, STATE, steps } from "../site/words.js";

const HELP = `stillopen [file]      who still gets in with a password, by the settings of sshd?

  stillopen                   read ${MAIN} and what it includes, on this computer
  stillopen saved.txt         read what this printed on your server, saved in a file ("-" for the standard input):
                              sudo grep -rn . /etc/ssh/sshd_config /etc/ssh/sshd_config.d
  --all      show also the people who do not get in
  --fix      show how to close it
  --json     print the result as JSON
  --help     show this

Nothing is changed. Exit code: 0 closed, 1 open for somebody, 2 could not tell`;

const clean = (t) => t.replace(/[\p{Cc}\p{Cf}]/gu, (c) => (c === "\n" || c === "\t" ? c : "?"));
class Stop extends Error {}
const get = (path) => {
  try { return readFileSync(path, "utf8").replace(/\r\n/g, "\n"); } catch (e) {
    throw new Stop(e.code === "EACCES" ? `may not read ${path}. Run it with sudo` : e.code === "ENOENT" ? `there is no file ${path}` : e.message);
  }
};

/** The main file and all files that Include lines name. */
function here() {
  const all = { [MAIN]: get(MAIN) }, asked = new Set();
  for (;;) {
    const next = [];
    for (const text of Object.values(all)) for (const line of text.split("\n")) {
      const m = /^\s*include[\s=]+(.*)$/i.exec(line);
      for (const w of m?.[1].match(/"[^"]*"|'[^']*'|[^\s"'#]+/g) ?? []) next.push(w.replace(/^["']|["']$/g, ""));
    }
    const fresh = next.map((s) => (s[0] === "/" ? s : `/etc/ssh/${s}`)).filter((s) => !asked.has(s));
    if (!fresh.length) return all;
    for (const s of fresh) {
      asked.add(s);
      const dir = dirname(s);
      if (/[*?[]/.test(dir)) throw new Stop(`cannot follow “Include ${s}”: a folder with a * in its name`);
      let names = [];
      try { names = readdirSync(dir); } catch (e) { if (e.code === "EACCES") throw new Stop(`may not read ${dir}. Run it with sudo`); }
      const there = Object.fromEntries(names.map((n) => [`${dir}/${n}`, ""]));
      for (const f of globbed(there, s)) all[f] ??= get(f);
    }
  }
}

try {
  const { values: o, positionals } = parseArgs({ allowPositionals: true, options: {
    all: { type: "boolean" }, fix: { type: "boolean" }, json: { type: "boolean" }, help: { type: "boolean", short: "h" } } });
  if (o.help) console.log(HELP);
  else {
    if (positionals.length > 1) throw new Stop("give one file at a time");
    const all = positionals.length ? split(positionals[0] === "-" ? readFileSync(0, "utf8") : get(positionals[0])) : here();
    if (!Object.keys(all).length) throw new Stop("there are no settings in it");
    const l = look(all), e = every(all);
    if (l.stop) throw new Stop(`sshd would not start with this. ${place(l.at)}: ${l.stop}`);
    const c = close(all), people = o.all ? [...l.open, ...l.people.filter((p) => p.state !== "password")] : l.open;
    const not = [...(e.older ? [older(e.older)] : []), ...(positionals.length ? e.missing : []).map((m) => `An Include line asks for ${m}. No such file was given.`),
      ...l.unsure.map((u) => `Not worked out: who fits “${u.text}” (${place(u)}).`),
      ...(l.every ? [] : ["The files name so many people and places that not every mix was tried."])];
    if (o.json) {
      console.log(JSON.stringify({ open: l.open.length > 0, people: l.people.map((p) => ({ who: p.label, password: p.password, key: p.key,
        because: reasons(p).map(([line, at]) => ({ line, at })) })), notes: not, ...(o.fix && c && { fix: steps(c), closes: c.done, keys: c.key }) }, null, 2));
    } else {
      console.log(clean(headline(l)));
      for (const p of people) {
        const [word, say] = STATE[p.state];
        console.log(clean(`\n  ${word.padEnd(7)} ${p.label}. ${say}`));
        for (const [text, at] of reasons(p)) console.log(clean(`          ${text}  (${at})`));
      }
      for (const n of not) console.log(clean(`\nNote: ${n}`));
      if (o.fix && c && !c.steps.length) console.log("\nNo change was found that closes it and lets sshd start. Look at AuthenticationMethods.");
      else if (o.fix && c) {
        console.log("\nTo close it (make sure first that you can log in with a key):");
        for (const s of steps(c)) console.log(clean(`\n${s.say}\n${s.text.trimEnd().replace(/^/gm, "    ")}`));
        if (!c.done) console.log("\nThis does not close it for everyone.");
        if (!c.key) console.log("\nStop: after this nobody could log in at all. These files let nobody in with a key.");
        console.log("\nThen: sudo sshd -t && sudo systemctl reload ssh");
      } else if (c) console.log("\n--fix shows how to close it.");
    }
    process.exitCode = l.open.length ? 1 : l.unsure.length || !l.every ? 2 : 0;
  }
} catch (e) {
  console.error(clean(`stillopen: ${e.message}`));
  process.exitCode = 2;
}
