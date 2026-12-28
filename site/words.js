// The sentences that the page and the command line share.
const short = (f) => f.replace(/^\/etc\/ssh\//, "");
export const place = (at) => `${short(at.file)}, line ${at.line}`;

export const STATE = {
  password: ["OPEN", "A password is enough."],
  both: ["CLOSED", "A password and a key together."],
  key: ["CLOSED", "Needs a key."],
  forced: ["CLOSED", "Only a key that is tied to one command."],
  other: ["CLOSED", "Not with a password. Kerberos or a trusted computer may do."],
  none: ["CLOSED", "No way in at all."],
};

/** The lines that decide it, in words: [text, place or null] */
export function reasons(p) {
  const out = [];
  for (const w of p.why) {
    const text = `${w.name} ${w.value}`;
    if (w.key === "usepam" && !w.at.length && w.value === "no") continue;
    if (w.start) out.push([text, "no line sets it, so this is what sshd takes"]);
    else out.push([w.at.length > 1 ? text : w.at[0].text.replace(/\s+/g, " "), place(w.at[0]) + (w.at.length > 1 ? ` and ${w.at.length - 1} more` : "")]);
  }
  return out;
}

export function headline(l) {
  if (l.stop) return "sshd would not start with this.";
  if (!l.open.length) return "Closed. Nobody gets in with just a password.";
  return l.base.state === "password" ? "Still open. Passwords work." : "Still open for some.";
}

export function steps(c) {
  return c.steps.map((s) => s.kind === "new" ? { say: `Make the file ${s.file} with this in it. sshd reads it before the others.`, text: s.text }
    : s.kind === "top" ? { say: `Put this at the very top of ${s.file}, above everything else.`, text: s.text }
      : { say: `In ${s.file}, change line ${s.line}, “${s.old}”, to this.`, text: s.text });
}
export const LAST = [
  { say: "Make sure that you can log in with a key, and keep that window open until you are done." },
  { say: "Let sshd look the files over. It prints nothing if they are fine. Then load them. On Red Hat and Fedora the service is called sshd.", text: "sudo sshd -t && sudo systemctl reload ssh" },
  { say: "Try it from another window. This has to end with “Permission denied”:", text: "ssh -o PubkeyAuthentication=no you@server" },
];

export const older = (o) => `OpenSSH 9.6 does not start with this, 10.2 does. ${place(o.at)}: ${o.why}.`;
