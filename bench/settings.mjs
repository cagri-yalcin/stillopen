// Reads { cases: [{ all, main, who }], old } from the standard input and prints what the page says about each.
import { readFileSync } from "node:fs";
import { settings, ways } from "../site/sshd.js";
const { cases, old } = JSON.parse(readFileSync(0, "utf8"));
console.log(JSON.stringify(cases.map(({ all, main, who }) => {
  const r = settings(all, who, main, old);
  if (r.stop) return { stop: `${r.stop} (line ${r.at.line})` };
  return { set: Object.fromEntries(Object.entries(r.set).map(([k, v]) => [k, v.value])), ways: ways(r.set, who) };
})));
