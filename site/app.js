import { close, every, look, mainOf, myself, split, verdict } from "./doors.js";
import { headline, LAST, older, place, reasons, STATE, steps } from "./words.js";

const $ = (id) => document.getElementById(id);
const make = (tag, text = "", kind = "") => {
  const e = document.createElement(tag);
  e.textContent = text;
  if (kind) e.className = kind;
  return e;
};

const EXAMPLES = {
  "A cloud server": `==> /etc/ssh/sshd_config <==
Include /etc/ssh/sshd_config.d/*.conf

PermitRootLogin no
PasswordAuthentication no
UsePAM yes
X11Forwarding no

==> /etc/ssh/sshd_config.d/50-cloud-init.conf <==
PasswordAuthentication yes
`,
  "Only one of the two": `==> /etc/ssh/sshd_config <==
PermitRootLogin prohibit-password
PasswordAuthentication no
UsePAM yes
`,
  "A line at the bottom": `==> /etc/ssh/sshd_config <==
PermitRootLogin no
UsePAM yes
KbdInteractiveAuthentication no

Match User backup
    X11Forwarding no
    AllowTcpForwarding no

# added later
PasswordAuthentication no
`,
  "Done right": `==> /etc/ssh/sshd_config <==
Include /etc/ssh/sshd_config.d/*.conf
PermitRootLogin no
UsePAM yes

==> /etc/ssh/sshd_config.d/00-no-passwords.conf <==
PasswordAuthentication no
KbdInteractiveAuthentication no
`,
};

function sign(p) {
  const li = make("li", "", p.state === "password" ? "open" : "shut");
  const [word, say] = STATE[p.state];
  const board = make("div", "", "board");
  board.append(make("h3", p.label === "root" || p.label[0] !== "r" ? p.label[0].toUpperCase().replace(/^R$/, "r") + p.label.slice(1) : p.label), make("p", word, "word"), make("p", say));
  const why = make("ul", "", "why");
  for (const [text, at] of reasons(p)) {
    const item = make("li");
    item.append(make("code", text), make("span", at));
    why.append(item);
  }
  li.append(board, why);
  return li;
}

function showLines(all) {
  const e = every(all), box = $("lines"), main = mainOf(all);
  box.replaceChildren();
  const say = (s) => s.kind === "counts" ? "counts" : s.kind === "late" ? `too late: ${place(s.by)} came first`
    : s.kind === "some" ? `only for “${s.block.text.replace(/\s+/g, " ")}”` : s.kind === "match" ? "from here on, only for these people"
      : s.kind === "include" ? (s.files.length ? `reads ${s.files.map((f) => f.split("/").at(-1)).join(", ")} here` : "none of these files were pasted") : s.kind === "stop" ? s.why : "";
  for (const f of [main, ...Object.keys(all).filter((x) => x !== main)]) {
    const part = make("div", "", "file");
    part.append(make("h3", f));
    if (e.unread.includes(f)) part.append(make("p", "No Include line that sshd gets to names this file. Nothing in it counts."));
    const list = make("ol");
    all[f].split("\n").forEach((text, i) => {
      if (!text.trim()) return;
      const s = e.lines[`${f}:${i + 1}`] ?? { kind: "" };
      const li = make("li", "", s.kind);
      li.value = i + 1;
      li.append(make("code", text), make("span", say(s)));
      list.append(li);
    });
    part.append(list);
    box.append(part);
  }
  return e;
}

let all = {};
function them() {
  const user = $("user").value.trim(), groups = $("groups").value.split(/[\s,]+/).filter(Boolean), from = $("from").value.trim();
  if (!user && !groups.length && !from) return $("them").replaceChildren();
  const who = myself(user, user ? [user, ...groups] : groups, from), v = Object.keys(all).length ? verdict(all, who) : { stop: "" };
  if (v.stop !== undefined) return $("them").replaceChildren();
  const [word, say] = STATE[v.state];
  $("them").replaceChildren(make("b", word, v.state === "password" ? "open" : ""), ` ${say} `, ...reasons(v).map(([t, at]) => { const s = make("span"); s.append(make("code", t), ` ${at}`); return s; }));
}

function show() {
  all = split($("files").value);
  const nothing = !Object.keys(all).length;
  for (const id of ["signs", "steps", "more"]) $(id).replaceChildren();
  $("ask").hidden = nothing;
  document.querySelectorAll("section").forEach((s, i) => { if (i < 3) s.hidden = nothing && i > 0; });
  $("closing").hidden = true;
  if (nothing) { $("answer").textContent = "Paste your settings."; $("lines").replaceChildren(); return them(); }
  const l = look(all), e = showLines(all);
  $("answer").textContent = headline(l);
  $("ask").hidden = !!l.stop;
  const more = [];
  if (l.stop) more.push(`${place(l.at)}: ${l.stop}.`);
  if (e.older) more.push(older(e.older));
  if (e.missing.length && !l.stop) more.push(`An Include line asks for ${e.missing.join(" and ")}. Nothing like it was pasted. If there are such files, they can change the answer.`);
  if (/Permission denied/.test($("files").value)) more.push("Some files could not be opened. Run the command with sudo.");
  if (l.unsure.length) more.push(`Not worked out: who fits “${l.unsure[0].text}” (${place(l.unsure[0])}). Ask about them below.`);
  if (!l.stop && !l.every) more.push("These files name so many people and places that not every mix was tried.");
  $("more").textContent = more.join(" ");
  if (l.stop) return them();
  const order = [...l.open, ...l.people.filter((p) => p.state !== "password")];
  $("signs").append(...order.slice(0, 12).map(sign));
  if (order.length > 12) $("more").append(` ${order.length - 12} more are not shown.`);
  const c = close(all);
  if (c?.steps.length) {
    $("closing").hidden = false;
    const list = [LAST[0], ...steps(c), ...LAST.slice(1)];
    if (!c.done) list.splice(-2, 0, { say: "This does not close it for everyone. The signs above name the lines that are left." });
    if (!c.key) list.unshift({ say: "Stop: after these changes nobody could log in at all, because these files let nobody in with a key. Sort that out first." });
    for (const s of list) { const li = make("li"); li.append(make("p", s.say)); if (s.text) li.append(make("pre", s.text.trimEnd())); $("steps").append(li); }
  }
  them();
}

for (const [name, text] of Object.entries(EXAMPLES)) {
  const b = make("button", name);
  b.type = "button";
  b.addEventListener("click", () => { $("files").value = text; show(); });
  $("examples").append(b);
}
$("files").value = EXAMPLES["A cloud server"];
$("files").addEventListener("input", show);
$("ask").addEventListener("input", them);
$("ask").addEventListener("submit", (e) => e.preventDefault());
$("copy").addEventListener("click", async () => {
  try { await navigator.clipboard.writeText($("command").textContent); $("copy").textContent = "Copied"; } catch { getSelection().selectAllChildren($("command")); $("copy").textContent = "Press Ctrl+C"; }
  setTimeout(() => { $("copy").textContent = "Copy"; }, 2000);
});
show();
