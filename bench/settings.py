"""Compares this tool with `sshd -T` on random settings files.

    sudo python bench/settings.py --cases 2000 [--seed 1]

Each case has a main file, some files that it includes, and a person. sshd prints the settings
that it would use for that person, or refuses the files. The tool has to say the same.
The users so_ann, so_bob and so_root and their groups are made with --users.
"""

import argparse
import concurrent.futures
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).parent
SSHD = "/usr/sbin/sshd"
GROUPS = {"so_ann": ["so_ann", "so_staff"], "so_bob": ["so_bob", "so_staff", "so_ops"], "so_root": ["so_root"]}
ADDR = ["10.0.0.5", "10.0.1.9", "192.168.1.20", "2001:db8::7", "203.0.113.4"]
HOST = ["pc.example.com", "Lab.example.com", "10.0.0.5", "gate.test"]
NETS = [
    "10.0.0.0/24",
    "10.0.0.0/8",
    "192.168.1.20",
    "2001:db8::/32",
    "!10.0.0.5",
    "10.0.*",
    "0.0.0.0/0",
    "::/0",
    "203.0.113.0/30",
]
NAMES = ["so_ann", "so_bob", "so_*", "*", "!so_bob", "so_?ob", "root", "SO_ANN", "so_root"]
FLAGS = [
    "PasswordAuthentication KbdInteractiveAuthentication ChallengeResponseAuthentication PubkeyAuthentication PermitEmptyPasswords",
    "HostbasedAuthentication X11Forwarding AllowAgentForwarding DisableForwarding PermitTTY KbdInteractiveAuthentication",
]
FLAGS = " ".join(FLAGS).split()


def users() -> None:
    for group in ("so_staff", "so_ops"):
        subprocess.run(["groupadd", "-f", group], check=True)
    for name, more in GROUPS.items():
        if subprocess.run(["id", name], capture_output=True).returncode:
            uid = ["-o", "-u", "0"] if name == "so_root" else []
            subprocess.run(["useradd", "-m", "-U", "-s", "/bin/sh", *uid, name], check=True)
        if more[1:]:
            subprocess.run(["usermod", "-aG", ",".join(more[1:]), name], check=True)


def some(r: random.Random, things: list, most: int = 3) -> list:
    return [r.choice(things) for _ in range(r.randint(1, most))]


def fits(r: random.Random) -> str:
    if r.random() < 0.12:
        return r.choice(["all"] * 12 + ["All", "User", "all User so_ann", "Colour red", "Address 10.0.0.5/8"])
    kinds = {
        "User": lambda: ",".join(some(r, NAMES)),
        "Group": lambda: ",".join(some(r, ["so_staff", "so_ops", "so_*", "!so_ops", "wheel"], 2)),
        "Address": lambda: ",".join(some(r, NETS)),
        "Host": lambda: ",".join(some(r, ["*.example.com", "lab.*", "!pc.*", "GATE.test", "10.0.0.5"], 2)),
        "LocalAddress": lambda: ",".join(some(r, NETS, 1)),
        "LocalPort": lambda: r.choice(["22", "2222"]),
    }
    chosen = r.sample(list(kinds), r.choice([1, 1, 1, 2]))
    return " ".join(f"{r.choice([k, k, k.lower()])} {kinds[k]()}" for k in chosen)


def setting(r: random.Random) -> str:
    n = r.random()
    if n < 0.55:
        key, value = r.choice(FLAGS), r.choice(["yes", "no", "no", "yes", "Yes", "NO"])
    elif n < 0.65:
        key, value = (
            "PermitRootLogin",
            r.choice(["yes", "no", "prohibit-password", "without-password", "forced-commands-only"]),
        )
    elif n < 0.8:
        key = r.choice(["AllowUsers", "DenyUsers"])
        value = " ".join(
            r.choice(NAMES) + r.choice(["", "", "", "@10.0.0.*", "@10.0.0.0/8", "@*.example.com"])
            for _ in range(r.randint(1, 3))
        )
    elif n < 0.86:
        key, value = (
            r.choice(["AllowGroups", "DenyGroups"]),
            " ".join(some(r, ["so_staff", "so_ops", "wheel", "so_*"], 2)),
        )
    elif n < 0.91:
        key = "AuthenticationMethods"
        value = r.choice(
            ["any", "publickey", "publickey,password", "publickey password", "publickey,keyboard-interactive:pam"] * 3
            + ["any publickey"]
        )
    elif n < 0.95:
        key, value = "MaxAuthTries", r.choice(["3", "6", "03", "4", "2", "x"])
    elif n < 0.98:
        key, value = r.choice(
            [
                ("AllowTcpForwarding", "local"),
                ("AllowTcpForwarding", "all"),
                ("LogLevel", "VERBOSE"),
                ("Banner", "none"),
            ]
        )
    else:
        key, value = r.choice(
            [("PasswordAuthentification", "no"), ("PermitTTY", "maybe"), ("PermitTTY", "yes no"), ("PermitTTY", "")]
            + [("PermitTTY", "no")] * 12
        )
    if r.random() < 0.05:
        value = f'"{value}"' if r.random() < 0.9 else value + '"'
    key = r.choice([key, key, key, key.lower(), key.upper()])
    line = (
        key
        + r.choice([" ", " ", " ", "=", " = ", "\t", "  "])
        + value
        + r.choice(["", "", "", "", " ", " # why", "\r"])
    )
    return r.choice(["", "", "", "  ", "\t", "#"]) + line


def alone(r: random.Random) -> str:
    return r.choice(["UsePAM yes", "UsePAM no", "StrictModes no", "TCPKeepAlive yes", "PrintMotd no"])


def file(r: random.Random, includes: list) -> str:
    out = [alone(r) for _ in range(r.choice([0, 1, 1, 2]))]
    blocks = r.choice([0, 0, 1, 1, 2, 3])
    for b in range(blocks + 1):
        if b:
            out.append(r.choice(["Match ", "match ", "Match  "]) + fits(r))
        for _ in range(r.choice([0, 1, 2, 3, 4])):
            out.append(setting(r))
        if b and r.random() < 0.03:
            out.append(alone(r))
        if includes and r.random() < 0.6:
            out.insert(r.randint(0, len(out)), "Include " + includes.pop())
    if r.random() < 0.1:
        out.insert(r.randint(0, len(out)), "")
    return "\n".join(out) + r.choice(["\n", "\n", ""])


def case(r: random.Random, d: str) -> dict:
    main = f"{d}/main"
    n = r.choice([0, 1, 2, 3])
    names = r.sample(
        ["10-a.conf", "50-cloud-init.conf", "99-z.conf", "5.conf", "B.conf", ".hidden.conf", "note.txt"], n
    )
    includes = [f"{d}/more/*.conf"] if n else []
    if n and r.random() < 0.2:
        includes.append(r.choice([f"{d}/more/[0-5]*.conf", f"{d}/more/none*", f"{d}/more/??-*.conf {d}/more/*.txt"]))
    every = {main: file(r, includes)}
    for x in names:
        every[f"{d}/more/{x}"] = file(r, [])
    user = r.choice(list(GROUPS))
    who = {"user": user, "groups": GROUPS[user], "root": user == "so_root"}
    who |= {"host": r.choice(HOST), "addr": r.choice(ADDR), "laddr": "10.0.0.1", "lport": r.choice([22, 2222])}
    return {"all": every, "main": main, "who": who}


def real(c: dict) -> dict:
    for path, text in c["all"].items():
        pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
        pathlib.Path(path).write_text(text, newline="")
    w = c["who"]
    spec = f"user={w['user']},host={w['host']},addr={w['addr']},laddr={w['laddr']},lport={w['lport']}"
    key = str(HERE / "key")
    r = subprocess.run([SSHD, "-T", "-f", c["main"], "-h", key, "-C", spec], capture_output=True, text=True)
    if r.returncode:
        return {"stop": r.stderr.strip()[-300:]}
    out: dict = {}
    for line in r.stdout.splitlines():
        k, _, v = line.partition(" ")
        out.setdefault(k, []).append(v)
    return {"set": out}


def differ(have: dict, want: dict) -> list:
    if ("stop" in have) != ("stop" in want):
        return ["stop"]
    if "stop" in have:
        return []
    bad = []
    for k, v in have["set"].items():
        got = want["set"].get(k)
        if isinstance(v, list):
            got, v = " ".join(got or []), " ".join(v)
        elif got is None:
            continue  # this sshd was built without it
        else:
            got = got[0].replace("without-password", "prohibit-password")
        if got != v:
            bad.append(k)
    return bad


def old() -> bool:
    """Is this an sshd before version 10? It refuses a second AuthenticationMethods line that says "any"."""
    said = subprocess.run([SSHD, "-V"], capture_output=True, text=True).stderr
    return int(said.split("OpenSSH_")[1].split(".")[0]) < 10


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=500)
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--users", action="store_true", help="make the users first")
    a = p.parse_args()
    if a.users:
        users()
    os.makedirs("/run/sshd", exist_ok=True)
    if not (HERE / "key").exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(HERE / "key")], check=True)
    r = random.Random(a.seed)
    with tempfile.TemporaryDirectory() as d:
        cases = [case(r, f"{d}/{i}") for i in range(a.cases)]
        with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
            want = list(pool.map(real, cases))
    done = subprocess.run(
        ["node", HERE / "settings.mjs"],
        input=json.dumps({"cases": cases, "old": old()}),
        capture_output=True,
        text=True,
        check=True,
    )
    have = json.loads(done.stdout)
    wrong = 0
    for c, h, w in zip(cases, have, want, strict=True):
        bad = differ(h, w)
        if bad:
            wrong += 1
            if wrong <= 6:
                print("----", bad, json.dumps(c["who"]))
                for f, t in c["all"].items():
                    print(f"==> {f}\n{t}")
                print("here:", h.get("stop") or {k: h["set"][k] for k in bad if k in h["set"]})
                print("real:", w.get("stop") or {k: w["set"].get(k) for k in bad})
    refused = sum("stop" in w for w in want)
    print(f"{a.cases - wrong} of {a.cases} agree ({refused} of them refused by sshd), seed {a.seed}")
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
