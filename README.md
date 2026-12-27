# AuditWard agent

The AuditWard agent runs on a Linux server and tells AuditWard which operating system packages are installed on it, so AuditWard can match them against known vulnerabilities. It is a single static binary for x86_64 and arm64 that needs no other library on the server.

## Download

The [latest release](https://github.com/AuditWard/auditward-agent/releases/latest) has every file, with the commands to install and verify it.

| What | Where |
|---|---|
| Install script | [install.sh](https://github.com/AuditWard/auditward-agent/releases/latest/download/install.sh), see [Setup](#setup) |
| Binary for x86_64 | [auditward-agent-linux-amd64](https://github.com/AuditWard/auditward-agent/releases/latest/download/auditward-agent-linux-amd64) |
| Binary for arm64 | [auditward-agent-linux-arm64](https://github.com/AuditWard/auditward-agent/releases/latest/download/auditward-agent-linux-arm64) |
| deb and rpm packages | on the [release page](https://github.com/AuditWard/auditward-agent/releases/latest), for both CPUs |
| apt repository | `https://auditward.github.io/auditward-agent/apt`, suite `stable`, component `main` |
| yum repository | `https://auditward.github.io/auditward-agent/yum/x86_64` and `https://auditward.github.io/auditward-agent/yum/aarch64` |

Both repositories are signed with the key named under [Setup](#with-installsh). A package does not start the agent. Put the enrollment token in `/etc/auditward-agent/enrollment-token` first, as a file with mode 0600 that belongs to the user `auditward-agent`, then run `sudo systemctl enable --now auditward-agent`.

## What it sends

When it enrolls, the agent sends these facts about the host:

- the hostname
- the distribution and release from `/etc/os-release` (or `/usr/lib/os-release`)
- the running kernel version
- the CPU architecture
- the agent version

On EC2 it also sends the instance identity document and its signature, at enrollment and at each check-in, so AuditWard can link the host to the AWS account you connected. AWS signs that document; it names the account, the region and availability zone, the instance id and type, the image id and the instance's private IP address. The agent reads it from the instance metadata service with IMDSv2 only: it asks for a session token first and never falls back to a plain IMDSv1 request. It connects to `169.254.169.254` directly, never through a proxy, and gives up after 2 seconds. Off EC2 it skips this without logging a warning.

After that it checks in once an hour with its version and the sockets the host listens on: each TCP socket in the LISTEN state and each bound UDP socket that is not connected, read from `/proc/net/tcp`, `tcp6`, `udp` and `udp6`, as the protocol, the local address and the port (at most 512). Where the eBPF sensor runs, each port also names the program that owns it, and loopback ports are left out. It sends the package list every 6 hours, and also at the first check-in after the package database changes. The list holds, for each installed package, its name, version, source package (with the source's own version where it differs) and architecture. It comes from `/var/lib/dpkg/status` on Debian and Ubuntu, and from `rpm -qa` on RHEL, Rocky, Alma and Amazon Linux. Installed kernel packages are part of it.

Where the eBPF sensor runs (see below), each check-in also carries the names and versions of the packages whose programs or libraries were loaded in the last 7 days.

It also carries the programs run in the last 7 days, newest first and at most 4096. For each program it holds its full path, which can contain a user name, when it was last run (to the second) and the number of the mount namespace it ran in. All runtime facts of a check-in share 48 KiB, and when they do not fit, the programs that ran longest ago are left out first.

Each check-in also carries how many accounts have admin rights: the accounts with uid 1000 or higher and a login shell in the `sudo`, `wheel` or `google-sudoers` group, plus any account besides `root` with uid 0. The agent counts them from `/etc/passwd` and `/etc/group`. Where the eBPF sensor runs, it adds how many of them used those rights in the last 90 days, and for how many seconds it has been watching (at most 90 days). It leaves both out when an account besides `root` has uid 0, because the two look alike. An account used its rights when `sudo`, `su`, `doas` or `pkexec` started a program as root for it. An account outside those groups counts too once it opens a root shell that way, and if the host's own files don't list that account, the check-in says so with a yes. Only these numbers and that yes are sent, never a name or a uid. A file on the host, `/var/lib/auditward-agent/admin-history` (mode 0600), keeps the name and uid of each account that started a program as root in those 90 days (at most 1,024 accounts), the last day it did, the last day it opened a root shell from outside those groups, and when the agent began watching and last checked in. That file is never sent. The agent doesn't read `/etc/shadow`, `/etc/sudoers` or anyone's SSH keys for this. So it can't tell a locked account or a shared login, it misses a right given another way (such as in a sudoers file) until the account opens a root shell, and it takes `sudo bash script.sh` for one.

Where the eBPF sensor runs, the agent also runs its detection rules on the host and sends a hit to AuditWard as soon as one fires. Each hit holds:

- the rule's name: `exec_from_temp` (a program run from `/tmp`, `/var/tmp` or `/dev/shm`, from a memfd, or from a file deleted before it ran) or `crypto_miner` (a program whose file name is a known miner's, such as `xmrig`, `t-rex` or `lolminer`, or whose command line carries a stratum pool address, a miner-only flag such as `--donate-level`, or a pool `host:port` with a wallet or a coin in the same command, or a program that opens a TCP connection to a public address on a port that mining pools publish and other server software rarely uses, such as 14444 or 20128; the list is `PoolPorts` in `internal/rules/pool.go`) or `network_service_shell` (a shell such as `sh`, `bash` or `dash`, or an interpreter such as `python3`, `perl`, `ruby`, `php`, `node` or `lua`, started by a process that holds a listening TCP or UDP socket or that descends from one within 3 levels, or started with a TCP or UDP socket on its stdin or stdout) or `unexpected_listener` (a program that starts listening on a TCP port, on an address other than loopback, that no program with the same path listened on since the agent started; see below) or `credential_file_write` (a program that opens for writing, renames a file onto or away from, or makes a symbolic or hard link named as `shadow`, `gshadow`, `sudoers`, `passwd` or `group` in a folder named `etc`, a file sudo reads from `etc/sudoers.d`, or in any `.ssh` folder `authorized_keys`, `authorized_keys2` or a private key named `id_*`, or that links or renames a `.ssh` or `etc/sudoers.d` folder; the match is on the end of the path, so the host's `/etc` bind mounted elsewhere or a container's `/etc` counts too)
- when it fired, and how many times the same rule fired for the same program, parent and remote IP address (on any port) in the 10 minutes after the first
- the process chain: the detected process first, then up to 7 of its ancestors, each as its pid, executable path and user name
- for a `network_service_shell` hit whose shell has a socket on its stdin or stdout, that connection's remote IP address and port, and for a `crypto_miner` hit on a connection, the pool's IP address and port, and for an `unexpected_listener` hit, the address and port the program listens on, and for a `credential_file_write` hit, the path of the file written
- the detected process's command line, read from `/proc/<pid>/cmdline` when the program starts, with secrets replaced by `[redacted]` and then cut to 1,000 characters

Redaction runs on the host before anything is sent, first on each argument and then on the whole line. It replaces the values after flags, assignments, bare words and headers named like password, secret, token, key, auth or credential, the user name and password in a URL or after `-u` and `--user`, AWS access key ids, known token formats, bearer and `Authorization:` values, the short password flags of `mysql`, `mariadb`, `mongo`, `mongosh`, `redis-cli` and `sshpass`, and long random-looking strings. For `exec_from_temp`, programs started by `dpkg`, `apt`, `apt-get`, `aptitude`, `rpm`, `dnf`, `yum`, `microdnf`, `zypper` or `unattended-upgrade` running as root, at any depth, are not reported. For `network_service_shell`, the walk up the ancestors stops at pid 1 and at `sshd`, `sshd-session`, `sshd-auth`, `login`, `cron`, `crond`, `systemd` and its helpers, `containerd`, `containerd-shim` and its variants, `runc`, `crun`, `dockerd`, `conmon`, `crio`, the DHCP clients `dhclient` and `dhcpcd`, and postfix's `master`, but only when they run as root from a system folder such as `/usr/sbin` or `/usr/lib` in the host's mount namespace, so ssh logins, cron jobs, services and containers started the usual way are not reported, while a program a container names `sshd` is. A worker that runs with its listening parent's own executable, such as a uvicorn or Node cluster worker, is not reported either. A shell with a socket on stdin or stdout whose parent is pid 1 is reported unless pid 1 listens on that socket's local port, as systemd does for a socket unit that starts one service per connection. A program whose path is too deep for the sensor to read is named from `/proc/<pid>/exe`, or else from its own first argument followed by `(path too deep)`. For `unexpected_listener`, the agent reads the eBPF socket iterator every 30 seconds and keeps each program path with the TCP ports it listened on (at most 4,096 pairs). The first 15 minutes of watching only learn what listens. The agent saves what it learned in `/var/lib/auditward-agent/listener-baseline` (mode 0600, at most 1 MB, shortest paths first when long ones do not fit), so after a restart it goes on from there instead of learning again; the file never leaves the host. A file that cannot be read, is damaged, is a symbolic link, belongs to another user or can be written by group or others is logged and replaced, and the rule learns for 15 minutes again. Turning the rule off removes the file. UDP sockets and loopback addresses are left out, the excluded root services above are not reported, and all ports in the kernel's ephemeral range (`/proc/sys/net/ipv4/ip_local_port_range`) count as one port per program. The command line in an `unexpected_listener` hit is read at the poll that finds the listener, not when the program started, so a program that rewrote its arguments since shows the rewritten ones. On a host with more sockets than one read of the iterator holds (4 MB), the agent checks the sockets read before the cap and logs that it did. For `credential_file_write`, programs run by root `dpkg`, `apt`, `rpm`, `dnf`, `yum`, `zypper` or the other package managers above, and the programs they start, are not reported when all of them run in the host's mount namespace (a package manager in a container is), and neither is the agent itself; `passwd`, `useradd`, `visudo` and `ssh-keygen` are, since a changed password, account, sudo rule or key is what the rule looks for. Files in `/etc/sudoers.d` whose name holds a dot or ends in `~` are skipped, because sudo skips them too. The kernel passes on one write per process and file in each 10 minutes, so a loop of writes is one hit with a count of 1. A file renamed or linked into place is named from the root of its file system, so on a host whose `/home` is a separate file system a key shows as `/alice/.ssh/authorized_keys`. A credential file written, linked or renamed through another name, such as a hard link to `/etc/shadow` made in `/tmp`, is reported with the credential file's own path when the agent can reach that file; under the shipped unit (`ProtectHome=yes`, no file capability) that is `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/group` and `/etc/sudoers`, and keys in home folders and files in `/etc/sudoers.d` match by name only. The rule uses the kernel's BPF trampolines where it has them (every supported x86_64 kernel, and arm64 from Linux 6.4) and kprobes on older arm64 kernels; where the kernel refuses both the agent logs that `credential_file_write` does not run and every other rule keeps running. Hits wait in memory (at most 1,000 hits or 5 MB, oldest dropped first) while AuditWard cannot be reached, and are lost if the agent restarts.

That is all. The agent reads the command line of each program it sees start, except its own children, to look for miner flags, and keeps it in memory only for that check; it sends only the command line of a process a rule flags. For each program that starts, the eBPF sensor checks whether its stdin or stdout is a TCP or UDP socket and, if so, notes the socket's local port and remote address and port; the agent keeps these in memory and sends the remote end only in a hit on a shell or interpreter. Where the sensor did not note a socket, it reads where a shell's or interpreter's stdin and stdout point (`/proc/<pid>/fd/0` and `1`), only to tell a socket from a pipe or terminal, and for a TCP or UDP socket it reads the matching `/proc/<pid>/net` socket table of that process (at most 16 MB of it) to find the connection's remote end. The sensor also sees each outgoing TCP connection attempt, and the kernel drops it at once unless its remote port is on the pool list; the kernel also drops it when the address is a loopback, private, link-local or unspecified one. For the rest the agent reads the program's command line and sends a hit. A port scanner that probes a public host on these ports also fires the rule, once per scanned address in each 10 minutes. The sensor also sees each open for writing, each rename and each new link; the kernel drops it at once unless the file and its folder are named like one of the `credential_file_write` files or the file is one of them under another name. For that the agent reads the device and inode of each credential file it can reach (never their contents) at start, every minute and after each such write, and for the rest the agent reads the writing program's command line. It never reads or sends file contents, environment variables, logs or user data.

## What it never does

- It opens no listening socket. Every connection is an outbound HTTPS request to the API address.
- It takes no commands. The server's answer to enrollment and to each check-in can change four things only: how often the agent checks in (between 15 minutes and 24 hours), how often it sends packages (between 1 hour and 7 days), which detection rules are off, and which programs a rule skips. Interval values outside those ranges are clamped. Rules are listed by the names above; names the agent does not know are ignored. A rule that is off stops running at once, along with the reads only it needs (with `network_service_shell` off, no listener, stdin or stdout lookups), and its hits still waiting to be sent are dropped. A rule left out of a later answer runs again. The list is not saved, so after a restart every rule runs until the first check-in answers. AuditWard sends the rules a workspace admin turned off on a host page, so a rule turned off there stops on each host at its next check-in. A skipped program is named by its exact path: for `exec_from_temp` the program's path, for `network_service_shell` the parent's path and the shell's path together, for `unexpected_listener` the listening program's path, for `credential_file_write` the writing program's path. `crypto_miner` takes none, and entries the agent cannot apply are ignored. A skip holds only for a file that still exists and runs in the host's mount namespace, its parent included, so a program in a container is never skipped. Any local user can create a file in `/tmp` first, so a skipped temp path covers whoever puts a program there. AuditWard sends the exceptions an admin keeps on the project's Hosts tab, and like the rule list they are not saved across a restart. Anything else in the answer is ignored.
- It runs no program except `rpm`, and only to list packages. It takes `rpm` from `/usr/bin/rpm` or `/bin/rpm`, never from a search of the `PATH`.
- It changes nothing on the host apart from its own state directory.

## Setup

### With install.sh

`packaging/install.sh` installs the agent as a systemd service. Run it as root and type the project's enrollment token when it asks. The terminal does not show what you type:

```
sudo sh install.sh
```

Or put the token in a file that only root can read (mode 0600) and name it:

```
sudo AUDITWARD_TOKEN_FILE=/root/auditward-token sh install.sh
```

A token piped on standard input works too. The script refuses a token file that group or others can read, and it never takes the token from the command line or an environment variable, because `ps`, the sudo log and shell history would keep it.

It downloads `SHA256SUMS`, its signature `SHA256SUMS.sig`, the binary for the host's CPU and the unit file, over https only (redirects included). It checks the signature with `gpgv` against the release key written into the script, checks that the first line of `SHA256SUMS` names the release version written into the script, so an older signed release cannot be passed off as the current one, checks both files against `SHA256SUMS`, and stops without installing anything if a check fails. Then it creates the system user `auditward-agent`, installs the binary at `/usr/local/bin/auditward-agent` and the unit at `/etc/systemd/system/auditward-agent.service`, writes the token to `/etc/auditward-agent/enrollment-token` (mode 0600, owned by `auditward-agent`), and enables and restarts the service. It needs `curl`, `gpgv`, `sha256sum` and `base64`.

Behind a proxy, pass `HTTPS_PROXY` (and `NO_PROXY` if you need it) on the same command line. The script downloads through it and writes both to `/etc/auditward-agent/environment` (mode 0600) for the service.

Releases are at `https://auditward.github.io/auditward-agent/releases/<version>/`. They are signed with the key at `https://auditward.github.io/auditward-agent/auditward-agent.asc`, whose fingerprint is:

```
95B4 D244 116D CF6C 455B  DB9B E3F5 27AE 9C2D 4C2A
```

The script carries that key, so it does not download it.

### The systemd unit

`packaging/auditward-agent.service` runs the agent as `auditward-agent` with only `CAP_BPF` and `CAP_PERFMON` (for the eBPF sensor), the `bpf` system call added to `@system-service`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes` and a private `/tmp`. systemd creates `/var/lib/auditward-agent` for it with mode 0700. The unit restarts the agent when it fails, except after exit status 3 (`RestartPreventExitStatus=3`), which means the server refused the token or the host's credential and a restart cannot help.

### By hand

Each project in AuditWard has an enrollment token. Put it in a file that only root can read. The second command waits for you to paste the token; press Ctrl-D after it, so the token stays out of your shell history:

```
sudo install -d -m 0700 /etc/auditward-agent
sudo sh -c 'umask 077; cat > /etc/auditward-agent/enrollment-token'
```

Then start the agent (as root here; the unit above runs it as its own user):

```
auditward-agent
```

On its first start it enrolls the host and stores the host's own credential in `/var/lib/auditward-agent/credential` (mode 0600, in a directory with mode 0700). The agent refuses to start when the state directory or the credential file is a symbolic link, when the directory belongs to another user, or when group or others can write to it. From then on it uses that credential and no longer needs the token. Neither the token nor the credential is ever written to the log.

Flags:

| Flag | Default | Meaning |
|---|---|---|
| `-token-file` | `/etc/auditward-agent/enrollment-token` | file with the enrollment token |
| `-state-dir` | `/var/lib/auditward-agent` | where the host credential is kept |
| `-api` | `https://platform-api.auditward.com` | API address, https only |
| `-version` | | print the version and exit |

The agent logs to standard error.

## Uninstall

Use the way that matches how you installed the agent. Then remove the host in AuditWard too: open the project's Hosts tab and click Remove host. Uninstalling the agent does not tell AuditWard to do that.

If you used `install.sh`, or installed by hand, run the script again with `--uninstall`. It needs no network:

```
sudo sh install.sh --uninstall
```

It stops and disables the service, then removes the unit, `/usr/local/bin/auditward-agent`, `/etc/auditward-agent` (with the enrollment token), `/var/lib/auditward-agent` (with the host's credential) and the system user `auditward-agent`. Parts that are already gone are skipped. An agent you started by hand in a terminal is not a service, so stop it first. The exit status is 0 when the agent is gone, 1 when something failed (if the service does not stop, nothing is removed), 2 for an argument the script does not know, and 3 when the agent came from a package. In that last case the script changes nothing and prints the package command.

For the deb package on Debian and Ubuntu:

```
sudo apt purge auditward-agent
```

`apt remove` also stops the agent, but keeps the token and the credential until you purge.

For the rpm package on RHEL, Rocky, Alma and Amazon Linux, `dnf remove` stops the agent and keeps both folders, so delete them yourself:

```
sudo dnf remove auditward-agent
sudo rm -rf /etc/auditward-agent /var/lib/auditward-agent
```

Both packages leave the system user `auditward-agent`, which cannot log in. `sudo userdel auditward-agent` removes it.

To install the agent again later, follow the setup steps above. You need an enrollment token again.

## Networking

The agent reads `HTTPS_PROXY` and `NO_PROXY` from its environment and trusts the system's certificate store. It does not pin certificates, so a proxy that inspects TLS works as long as its certificate authority is in that store. If `HTTPS_PROXY` is set but is not a valid URL, every request fails with an error that names the setting without repeating its value, rather than going around the proxy. Each request gives up after 60 seconds.

When a request fails, the agent tries again after 10 seconds, then waits twice as long each time, up to 5 minutes between tries and 8 tries in all. A `Retry-After` header from the server is respected.

## When the server says stop

If the workspace cannot take data for now (for example, it has no plan, or the host's project was archived), the server answers with a stop and a reason. The agent logs the reason and waits: one check-in interval at first, then twice as long after each further stop, up to 6 hours. It sends no packages until the server takes data again.

If the host was removed in AuditWard or its credential revoked, the agent logs that, stops and exits with status 3. To enroll the host again, delete `/var/lib/auditward-agent/credential` and start the agent. A refused enrollment token also ends with status 3. Any other error ends with status 1.

## Building

You need Go 1.25 or later.

```
go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o auditward-agent ./cmd/auditward-agent
```

Set `GOARCH=arm64` for arm64 servers.

## Contributing and security

This repository is a published copy of the agent's source. We do not take pull requests here. To report a security problem, follow https://auditward.com/security-disclosure.

## License

Apache License 2.0. See [LICENSE](LICENSE).

## eBPF sensor

At start the agent checks the kernel for BTF and the BPF ring buffer. With both, it loads `internal/sensor/bpf/exec.c`, which reports process exec and exit with the parent pid chain. For an exec the kernel resolves the file itself (symlinks followed, path as the process's mount namespace sees it, with inode, device and mount namespace), and flags a deleted file or memfd and a path too deep or too long to read. The agent keeps the set of executables run in the last 7 days on the host, with counts of events the kernel could not queue and of executables dropped from a full set. The agent maps the lost events counter into its own memory at load time, so it still reads it after dropping its capabilities on kernels before 5.19. The detection rules run on these events. To name a hit's ancestors, the agent keeps the processes it saw start and reads `/proc/<pid>/exe` for older ones; the unit gives it no `CAP_SYS_PTRACE`, so another user's process it did not see start shows as its name in brackets, such as `[sshd]`. For `network_service_shell` the agent learns which processes listen from the eBPF socket iterator (`internal/sensor/bpf/sockets.c`), read at most once every 5 seconds and only while shells or interpreters start, so a listener in a container counts too. The exec program also reads the new process's file descriptors 0 and 1 in the kernel and records an inet socket there (protocol, family, remote address and port, local port), so the socket on stdin or stdout check works under the shipped unit, which cannot read other users' `/proc/<pid>/fd`; the `/proc` reading remains only for events that carry no socket.

It also loads `internal/sensor/bpf/mappings.c`, a `task_vma` iterator, before it drops its capabilities. Every 5 minutes it reads the iterator, which lists each file a process has mapped as code (programs and shared libraries), with the path the kernel resolved, inode, device, uid, mount namespace and a deleted flag. It keeps only files mapped in the host's own mount namespace, at most 8192 of them from the last 7 days and 2048 per user, and counts the ones it had to drop. One scan tracks at most 32768 distinct files and 2048 per user other than root, and counts the files past those limits as skipped. A file that was deleted while still mapped, such as an old library after an update, is counted and left out, because its path now names the new file. The agent looks up the package that owns each kept file in the dpkg file lists or with `rpm -qa`, and the check-in carries those package names and versions (at most 2048) under `loaded_packages`. Paths are not sent for these files, only the packages.

To tell a package nobody loaded from one that holds no program or library at all, the agent also checks which installed packages own an ELF executable or shared object. It goes through the same file lists and reads only the first 18 bytes (the ELF header's magic and file type) of regular files in the usual program and library folders (`/bin`, `/sbin`, `/lib*`, `/usr/bin`, `/usr/sbin`, `/usr/lib*`, `/usr/libexec` and `/opt`), stopping at each package's first ELF file and after 32768 files in all. It opens each file without following links or waiting, checks on the open file that it is a regular file on a local filesystem before reading, and never touches files on FUSE or network mounts. The pass runs beside the check-in. The check-in that starts it waits for it at most 30 seconds, and later check-ins go out at once while it still runs, so a filesystem that never answers cannot stop the agent from checking in. It skips relocatable objects and the kernel module, firmware, boot and debug symbol folders, and never counts a kernel, firmware, boot loader or microcode package, since no process maps those. It reads them again only after the package database changes. The check-in carries the name and version of each such package that owns no loaded file (at most 4096) under `unloaded_elf_packages`, and `mapping_iterator`, which says whether the mapping iterator loaded and has finished a scan. Without it, the loaded packages come from the programs run alone.

In the executable set, each user's cap applies per mount namespace, so root in a container is capped like any other user. Only root in the host's mount namespace is exempt.

Right after it tries to load the sensor, the agent gives up `CAP_BPF` and `CAP_PERFMON` on every thread and clears its ambient capabilities, so neither it nor the package manager commands it runs keep them. That needs a build without cgo, which is how the agent ships.

Kernels before 5.19 with unprivileged BPF disabled (the default on Ubuntu 22.04, Debian 11 and RHEL 8) refuse to open the socket and mapping iterators without `CAP_BPF`. On those kernels the agent first starts a second copy of itself, shown as `auditward-iterator-helper`, that keeps only `CAP_BPF`. Its one job is to open a new read of the iterators the agent loaded and pass it back over a private socket pair. It has no network code, runs no other program, cannot be traced by the agent and exits when the agent does. Newer kernels need no helper.

The generated `internal/sensor/*_bpfel.go` and `*_bpfel.o` files are committed, so a build needs no clang. After changing the C code, run `go -C agent generate ./internal/sensor` with clang and llvm-strip installed. To check the program against a real kernel, run `CGO_ENABLED=0 go -C agent test -tags kerneltest -run Kernel ./tests/` as root.
