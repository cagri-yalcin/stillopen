# StillOpen

[![tests](https://github.com/cagri-yalcin/stillopen/actions/workflows/tests.yml/badge.svg)](https://github.com/cagri-yalcin/stillopen/actions/workflows/tests.yml)

**You turned SSH passwords off. Are they?**

An SSH server reads several files and keeps the **first** value it finds. On many cloud servers, a file such as `sshd_config.d/50-cloud-init.conf` says `PasswordAuthentication yes` and is read before your own `PasswordAuthentication no`. Yours is ignored, and nothing tells you.

StillOpen reads the files the way `sshd` does and says who still gets in with a password, which line lets them, and how to close it.

**[Try it in your browser](https://cagri-yalcin.github.io/stillopen/)**. Nothing is sent anywhere.

![Settings, a red sign that says OPEN and a white one that says CLOSED, and the steps to close it](docs/demo.png)

## Check a server

Run this on your own computer and paste what it prints into the page:

```
ssh -t you@server sudo grep -rn . /etc/ssh/sshd_config /etc/ssh/sshd_config.d
```

Or use the command line. It needs Node.js 20 or newer. Save what the line above printed in a file:

```console
$ npx github:cagri-yalcin/stillopen saved.txt
Still open. Passwords work.

  OPEN    Anyone else. A password is enough.
          PasswordAuthentication yes  (sshd_config.d/50-cloud-init.conf, line 1)
          KbdInteractiveAuthentication yes  (no line sets it, so this is what sshd takes)
          UsePAM yes  (sshd_config, line 5)

--fix shows how to close it.
```

Without a file name it reads the settings of the computer it runs on. `--all` also shows who does not get in, `--json` is for other programs. Nothing is changed. The exit code is 1 when it is open for somebody.

## Four ways to be wrong about it

- **Your line came second.** The first value counts, not the last.
- **There are two password settings.** With `UsePAM yes`, `KbdInteractiveAuthentication` asks for the password too. `PasswordAuthentication no` alone does not close the door.
- **Your line fell into a `Match` block.** A block goes on to the end of the file. A line added at the bottom counts only for the people in the last block.
- **A `Match` block opens it again.** What stands in a fitting block beats the general setting. A list such as `AllowUsers` is replaced there, not added to.

One more that surprised me: a second `AuthenticationMethods` line is ignored, but if it says `any`, OpenSSH 9.6 does not start at all. 10.2 does.

## How it is checked

The rules follow OpenSSH's own source code. Three programs in `bench/` then look for mistakes:

- `settings.py` writes random settings files with drop-ins, `Match` blocks and typing errors, and asks the real `sshd -T` for the values. In the largest run so far, 20,000 of 20,000 were the same, among them 5,147 that sshd refuses.
- `logins.py` starts a real sshd on 127.0.0.1 for each file and lets three test users log in with their password and with their key. 2,778 of 2,778 logins ended as this tool said.
- `missed.mjs` looks for people whom the answer forgets. The first version of this tool missed some who fit two `Match` blocks at once. Now it tries every mix of the names, groups, addresses and ports in the files. In 12,000 files, nobody was missed.

Every push does all three again with new files.

## Limits

- It reads files. It does not know if an account has a password, what PAM asks for, or if sshd was started again after the last change. `sudo sshd -T` on the server shows the values it would use.
- Only the settings about logging in and forwarding are followed, 21 of them. The values of others, such as `Ciphers`, are not looked at.
- Command line options of sshd (`-o`) are not in the files, so they are not seen.
- Written after OpenSSH 9.6 (Ubuntu 24.04) and checked with 9.6 and 10.2. Other versions can differ.

## Before this

`sshd -T` prints the settings in use and is the best check if you are on the server; with `Match` blocks you have to ask it about one person at a time. [sshd-conf-lint](https://github.com/simplestringdev/sshd-conf-lint) warns about lines that come too late, and other linters compare a file with hardening guides. [ssh-audit](https://github.com/jtesta/ssh-audit) looks at the encryption of a running server.

The fonts are Gabarito and Martian Mono (OFL).

## Türkçe özet

SSH sunucusu birden çok ayar dosyası okur ve bir ayarın **ilk** gördüğü değerini kullanır. Bulut sunucularında `50-cloud-init.conf` gibi bir dosya `PasswordAuthentication yes` diyorsa, senin yazdığın `no` hiç dikkate alınmaz ve kimse uyarmaz. StillOpen, ayar dosyalarını `sshd` gibi okur; kimin hâlâ yalnız şifreyle girebildiğini, buna hangi satırın izin verdiğini ve nasıl kapatılacağını gösterir. Sonuçlar gerçek `sshd` ile ve test kullanıcılarının gerçek girişleriyle karşılaştırılarak doğrulandı.

## Licence

MIT. Developed with Claude (AI) by İbrahim Çağrı Yalçın.
