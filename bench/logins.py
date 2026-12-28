"""Lets the real sshd decide who gets in, and compares that with what this tool says.

    sudo python bench/logins.py --cases 100 [--seed 1]

For every random settings file an sshd starts on 127.0.0.1. Three test users, one of them with user
number 0 like root, then log in with their right password, and once more with their key. The users come from
`settings.py --users`; this file gives them a random password for the run. Use a machine that you
can throw away.
"""

import argparse
import concurrent.futures
import json
import os
import pathlib
import random
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time

import settings as s

HERE = pathlib.Path(__file__).parent
WHO = list(s.GROUPS)


def prepare(d: str) -> str:
    password = secrets.token_hex(12)
    subprocess.run(["chpasswd"], input="".join(f"{u}:{password}\n" for u in WHO), text=True, check=True)
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", f"{d}/id"], check=True)
    for u in WHO:
        home = pathlib.Path(f"/home/{u}/.ssh")
        home.mkdir(mode=0o700, exist_ok=True)
        shutil.copy(f"{d}/id.pub", home / "authorized_keys")
        shutil.chown(home, u)
        shutil.chown(home / "authorized_keys", u)
    ask = pathlib.Path(d, "ask")
    ask.write_text(f"#!/bin/sh\necho {password}\n")
    ask.chmod(0o700)
    return password


def config(r: random.Random, port: int) -> str:
    def rule() -> str:
        n = r.random()
        if n < 0.6:
            names = ["Password", "KbdInteractive", "ChallengeResponse", "Pubkey"]
            return f"{r.choice(names)}Authentication {r.choice(['yes', 'no', 'no'])}"
        if n < 0.75:
            return "PermitRootLogin " + r.choice(["yes", "yes", "no", "prohibit-password", "forced-commands-only"])
        if n < 0.87:
            pick = [
                r.choice(s.NAMES) + r.choice(["", "", "@127.0.0.*", "@10.0.0.0/8", "@127.0.0.0/8"])
                for _ in range(r.randint(1, 3))
            ]
            return r.choice(["AllowUsers ", "DenyUsers "]) + " ".join(pick)
        if n < 0.93:
            return r.choice(
                ["AllowGroups so_*", "DenyGroups so_ops", "AllowGroups so_staff wheel", "DenyGroups so_root"]
            )
        methods = "any publickey password publickey,password keyboard-interactive publickey,keyboard-interactive:pam password,publickey"
        return "AuthenticationMethods " + r.choice(
            [*methods.split(), "publickey password", "password,keyboard-interactive"]
        )

    out = [f"UsePAM {r.choice(['yes', 'yes', 'no'])}"] + [rule() for _ in range(r.randint(1, 5))]
    for _ in range(r.choice([0, 1, 1, 2])):
        user = f"User {','.join(s.some(r, s.NAMES, 2))}"
        out.append(
            "Match "
            + r.choice(
                [user, user, "Address 127.0.0.0/8", "Address 10.0.0.0/8", "all", "Group so_staff", f"LocalPort {port}"]
            )
        )
        out += ["  " + rule() for _ in range(r.randint(1, 3))]
    return "\n".join(out) + "\n"


def one(d: str, i: int, port: int, text: str) -> dict | None:
    f = pathlib.Path(d, f"c{i}")
    f.write_text(text)
    base = [
        s.SSHD,
        "-f",
        str(f),
        "-h",
        str(HERE / "key"),
        "-p",
        str(port),
        "-o",
        "ListenAddress=127.0.0.1",
        "-o",
        f"PidFile={d}/p{i}",
    ]
    for more in ("PerSourcePenalties=no", "MaxStartups=100"):  # the first is not known to older ones
        if subprocess.run([*base, "-o", more, "-t"], capture_output=True).returncode == 0:
            base += ["-o", more]
    if subprocess.run([*base, "-t"], capture_output=True).returncode:
        return None
    server = subprocess.Popen([*base, "-D", "-e"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    out = {}
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                time.sleep(0.05)
        for u in WHO:
            tries = {
                "password": [
                    "-o",
                    "PubkeyAuthentication=no",
                    "-o",
                    "PreferredAuthentications=password,keyboard-interactive",
                ],
                "key": ["-i", f"{d}/id", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey"],
            }
            out[u] = {}
            for way, options in tries.items():
                quiet = [
                    "-F",
                    "none",
                    "-o",
                    "StrictHostKeyChecking=no",
                    "-o",
                    "UserKnownHostsFile=/dev/null",
                    "-o",
                    "LogLevel=ERROR",
                ]
                r = subprocess.run(
                    [
                        "ssh",
                        *quiet,
                        "-o",
                        "NumberOfPasswordPrompts=1",
                        *options,
                        "-p",
                        str(port),
                        f"{u}@127.0.0.1",
                        "echo in",
                    ],
                    env={**os.environ, "SSH_ASKPASS": f"{d}/ask", "SSH_ASKPASS_REQUIRE": "force", "SSH_AUTH_SOCK": ""},
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                out[u][way] = r.stdout.strip() == "in"
    finally:
        server.terminate()
        server.wait()
    return out


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--cases", type=int, default=50)
    p.add_argument("--seed", type=int, default=1)
    a = p.parse_args()
    r = random.Random(a.seed)
    os.makedirs("/run/sshd", exist_ok=True)
    with tempfile.TemporaryDirectory() as d:
        prepare(d)
        texts = [config(r, 23000 + i) for i in range(a.cases)]
        with concurrent.futures.ThreadPoolExecutor(8) as pool:
            want = list(pool.map(lambda i: one(d, i, 23000 + i, texts[i]), range(a.cases)))
    ask = []
    for i, text in enumerate(texts):
        for u in WHO:
            who = {"user": u, "groups": s.GROUPS[u], "root": u == "so_root", "host": "127.0.0.1", "addr": "127.0.0.1"}
            ask.append({"all": {"/c": text}, "main": "/c", "who": who | {"laddr": "127.0.0.1", "lport": 23000 + i}})
    done = subprocess.run(
        ["node", HERE / "settings.mjs"],
        input=json.dumps({"cases": ask, "old": s.old()}),
        capture_output=True,
        text=True,
        check=True,
    )
    have = iter(json.loads(done.stdout))
    same = wrong = got_in = refused = 0
    for text, w in zip(texts, want, strict=True):
        refused += w is None
        for u in WHO:
            h = next(have)
            if w is None or "stop" in h:
                if (w is None) != ("stop" in h):
                    wrong += 1
                    print(f"---- refused by one of them only: {h}\n{text}")
                continue
            for way in ("password", "key"):
                got_in += w[u][way]
                if w[u][way] == h["ways"][way]:
                    same += 1
                else:
                    wrong += 1
                    print(f"---- {u} {way}: real {w[u][way]}, here {h['ways']}\n{text}")
    print(
        f"{same} of {same + wrong} logins agree ({got_in} got in), {a.cases} settings files, {refused} refused by sshd, seed {a.seed}"
    )
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
