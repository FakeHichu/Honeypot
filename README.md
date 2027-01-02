<div align="center">

# 🍯 Honeypot

**A server that exists only to be broken into.**

<img src="docs/images/session.svg" width="760" alt="A fake shell session. It answers whoami, id and cat notes.txt like a real server">

<sub>Nothing above is real. There is no admin, no Apache and no to-do list.</sub>

</div>

Leave a door open and see who tries it. This project pretends to be a poorly kept Linux server. When someone connects, it plays along and writes down everything they do, so you can learn how attacks work without risking a real machine.

> [!WARNING]
> **For authorised security research only.** Run it on an isolated machine or network that you have permission to use, and never beside anything important. Read the [security notes](SECURITY.md) first.

## How the trap works

```mermaid
flowchart LR
  A([Visitor]) --> B[Fake SSH<br>port 2222]
  A --> C[Fake website<br>port 8080]
  B --> D[Pretend shell<br>and files]
  C --> E[Pretend logins<br>and leaks]
  D --> F[(Recorded<br>session)]
  E --> F
  F --> G[Detection<br>and alerts]
```

| Part | What a visitor sees | What is really there |
| --- | --- | --- |
| **Shell** | A Linux prompt that answers | A program that reads commands and never runs them |
| **Files** | `/etc/passwd`, notes, logs | Invented text held in memory |
| **Website** | Admin pages, a leaked `.env` | Bait |
| **You** | Nothing | Sessions, warnings and live metrics |

It looks out for repeated password guessing, snooping and suspicious commands, and can send a message to a webhook when something serious happens.

## Try it on your own computer

You need Docker.

```bash
git clone https://github.com/FakeHichu/Honeypot.git
cd Honeypot
docker build -t honeypot .
docker run --rm -p 127.0.0.1:2222:2222 -p 127.0.0.1:8080:8080 honeypot
```

Only your own computer can reach it this way. In a second window, break in with the password `admin123`:

```bash
ssh -p 2222 admin@localhost
```

## Good to know

- Visitor input is never run on the host. That is the one rule everything else is built around.
- It has not had a formal security audit. Keep it isolated, because no single safeguard is enough.
- It is still being worked on. 13 of its 120 tests currently fail, mostly in the SSH part.
- It imitates SSH and websites only.

Settings, deployment, logs and tests are in the [setup and reference guide](docs/development.md).

You are responsible for using this lawfully.
