# AuditWard agent

Your web server just started a shell. This agent tells you while it's still running.

![A Node server starts a shell, the shell downloads a file into /tmp, the file runs and writes to authorized_keys. AuditWard flags all three steps.](docs/process-tree.svg)

It's one static binary for Linux, x86_64 and arm64. It watches programs start through eBPF, and it lists the installed packages for [AuditWard](https://auditward.com) to check against known vulnerabilities. You need a Pro or Custom workspace to use it.

## Download

In AuditWard, open your project's Hosts tab, click Manage enrollment token and copy the token. Then, on the server:

```sh
curl -fsSLO --proto '=https' --proto-redir '=https' https://github.com/AuditWard/auditward-agent/releases/latest/download/install.sh && sudo sh install.sh
```

The script asks for the token without showing it, checks the signature on everything it downloads, and starts a systemd service. Proxies and manual setup are in [Setup](docs/setup.md).

Or take the files yourself:

| | |
|---|---|
| Binary | [x86_64](https://github.com/AuditWard/auditward-agent/releases/latest/download/auditward-agent-linux-amd64) or [arm64](https://github.com/AuditWard/auditward-agent/releases/latest/download/auditward-agent-linux-arm64) |
| deb and rpm | on the [release page](https://github.com/AuditWard/auditward-agent/releases/latest) |
| apt | `https://auditward.github.io/auditward-agent/apt`, suite `stable`, component `main` |
| yum | `https://auditward.github.io/auditward-agent/yum/x86_64` or `/yum/aarch64` |
| Signing key | `https://auditward.github.io/auditward-agent/auditward-agent.asc` |

A package doesn't start the agent by itself. [Setup](docs/setup.md#with-a-package) has the two steps left.

## What sets it off

| Rule | Severity | For example |
|---|---|---|
| `network_service_shell` | High | `node` listens on port 3000 and starts `sh`, or a shell has a network socket as its input |
| `crypto_miner` | High | `xmrig` starts, or a program connects to a public address on a port used mostly by mining pools |
| `credential_file_write` | High | something writes to `/etc/shadow`, `/etc/sudoers` or an `authorized_keys` file |
| `exec_from_temp` | Medium | a program runs from `/tmp` or `/dev/shm`, or its file was deleted before it ran |
| `unexpected_listener` | Medium | a program opens a port that nothing at its path has listened on before |

A shell from an SSH login, a cron job or a container started the usual way isn't reported. A package manager can run programs from `/tmp` and change credential files without an alert. [Detection rules](docs/detection.md) has the exact conditions.

## Try it

Run a harmless program from `/tmp`:

```sh
cp /bin/sleep /tmp/auditward-test && /tmp/auditward-test 5
rm /tmp/auditward-test
```

AuditWard opens an issue named "Program run from a temporary or deleted file on" your server's name, with the command and the processes that led to it. If the copy won't run, `/tmp` is mounted `noexec`. If nothing shows up, run `journalctl -u auditward-agent`. The agent logs why it couldn't start detection.

## What it can't do to you

You're about to run somebody else's code on your server, so here is what to check.

- **It takes no commands.** AuditWard can change how often the agent reports, switch a rule off, or have it skip a program. [`config.go`](internal/client/config.go) holds the whole list.
- **It doesn't run as root.** The script and the packages set it up as its own user with two capabilities, `CAP_BPF` and `CAP_PERFMON`. It gives both up once the sensor is loaded. On kernels before 5.19 a [small helper](docs/internals.md#giving-up-privileges) with no network code keeps `CAP_BPF`.
- **It opens no port.** It connects out to AuditWard over HTTPS. The one other address it asks is the EC2 metadata service, which stays inside the host.
- **It never sends file contents, environment variables or logs.** It does send the command line of a program that sets off a rule. Before that, on your server, it replaces what looks like a password, token or key. [`redact`](internal/redact) is the code, so check what it catches.
- **It runs one other program:** `rpm`, to list packages. It writes only to its own folder, `/var/lib/auditward-agent`.

[What leaves the server](docs/data.md) lists every field.

## Where it works

| | |
|---|---|
| Packages | Debian, Ubuntu, RHEL, Rocky, Alma and Amazon Linux |
| Detection | kernels with BTF and the BPF ring buffer: Linux 5.8 or later on most distributions, such as Ubuntu 22.04, Debian 11 and Amazon Linux 2023 |
| CPU | x86_64 and arm64 |

The agent tests the kernel when it starts. If something is missing it logs what, and still reports packages, open ports and the number of admin accounts.

It detects, and doesn't block. It never kills a process or closes a port. Someone who is already root can stop it, and AuditWard then shows the server as silent.

## Check a download

The [release page](https://github.com/AuditWard/auditward-agent/releases/latest) has the binaries, the packages, `SHA256SUMS` and its signature, with the commands to verify them. The [signing key](https://auditward.github.io/auditward-agent/auditward-agent.asc) has this fingerprint:

```
95B4 D244 116D CF6C 455B  DB9B E3F5 27AE 9C2D 4C2A
```

## Remove it

```sh
sudo sh install.sh --uninstall
```

For a package, use `apt purge` or `dnf remove`. Then remove the server on the Hosts tab too. [Setup](docs/setup.md#uninstall) covers what each of them leaves behind.

## Build it

With Go 1.25 or later:

```sh
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o auditward-agent ./cmd/auditward-agent
```

Use `GOARCH=arm64` for arm64. [How the sensor works](docs/internals.md) explains the eBPF side.

This repository is a published copy of the source, so we don't take pull requests here. Report a security problem through https://auditward.com/security-disclosure.

[Apache License 2.0](LICENSE)
