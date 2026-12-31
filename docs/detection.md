# Detection rules

Five rules run on the server itself, on events from the [eBPF sensor](internals.md). A hit goes to AuditWard as soon as a rule fires. [What leaves the server](data.md#when-a-rule-fires-a-hit) lists what a hit holds.

## `network_service_shell`

A shell such as `sh`, `bash` or `dash`, or an interpreter such as `python3`, `perl`, `ruby`, `php`, `node` or `lua`, that:

- was started by a process that holds a listening TCP or UDP socket, or that descends from one within 3 levels, or
- was started with a TCP or UDP socket on its stdin or stdout.

**Not reported:** ssh logins, cron jobs, services and containers started the usual way. The walk up the ancestors stops at pid 1 and at `sshd`, `sshd-session`, `sshd-auth`, `login`, `cron`, `crond`, `systemd` and its helpers, `containerd`, `containerd-shim` and its variants, `runc`, `crun`, `dockerd`, `conmon`, `crio`, the DHCP clients `dhclient` and `dhcpcd`, and postfix's `master`. It stops there only when they run as root from a system folder such as `/usr/sbin` or `/usr/lib` in the host's mount namespace, so a program that a container names `sshd` is still reported.

A worker that runs with its listening parent's own executable, such as a uvicorn or Node cluster worker, isn't reported either. A shell with a socket on stdin or stdout whose parent is pid 1 is reported unless pid 1 listens on that socket's local port, as systemd does for a socket unit that starts one service per connection.

## `crypto_miner`

Any of these:

- the program's file name is a known miner's, such as `xmrig`, `t-rex` or `lolminer`
- its command line carries a stratum pool address, a miner-only flag such as `--donate-level`, or a pool `host:port` with a wallet or a coin in the same command
- it opens a TCP connection to a public address on a port that mining pools publish and other server software rarely uses, such as 14444 or 20128. The list is `PoolPorts` in [`pool.go`](../internal/rules/pool.go).

**Expect a false alarm** from a port scanner that probes a public host on these ports: one hit per scanned address in each 10 minutes.

## `credential_file_write`

A program that opens one of these for writing, renames a file onto or away from it, or makes a symbolic or hard link named like it:

- `shadow`, `gshadow`, `sudoers`, `passwd` or `group` in a folder named `etc`
- a file sudo reads from `etc/sudoers.d`
- `authorized_keys`, `authorized_keys2` or a private key named `id_*` in any `.ssh` folder

Linking or renaming a `.ssh` or `etc/sudoers.d` folder counts too. The match is on the end of the path, so the host's `/etc` bind mounted elsewhere and a container's `/etc` both count.

**Reported on purpose:** `passwd`, `useradd`, `visudo` and `ssh-keygen`, since a changed password, account, sudo rule or key is what the rule looks for.

**Not reported:** the agent itself, and root's package managers with the programs they start, when all of them run in the host's mount namespace. A package manager in a container is reported. Files in `/etc/sudoers.d` whose name holds a dot or ends in `~` are skipped, because sudo skips them too.

Good to know when you read a hit:

- The kernel passes on one write per process and file in each 10 minutes, so a loop of writes is one hit with a count of 1.
- A file renamed or linked into place is named from the root of its file system. On a host whose `/home` is a separate file system, a key shows as `/alice/.ssh/authorized_keys`.
- A credential file changed through another name, such as a hard link to `/etc/shadow` made in `/tmp`, is reported with its own path when the agent can reach that file. Under the shipped unit (`ProtectHome=yes`, no file capability) that is `/etc/shadow`, `/etc/gshadow`, `/etc/passwd`, `/etc/group` and `/etc/sudoers`. Keys in home folders and files in `/etc/sudoers.d` match by name only.
- The rule uses the kernel's BPF trampolines where it has them (every supported x86_64 kernel, and arm64 from Linux 6.4) and kprobes on older arm64 kernels. Where the kernel refuses both, the agent logs that this rule doesn't run, and the others keep running.

## `exec_from_temp`

A program run from `/tmp`, `/var/tmp` or `/dev/shm`, from a memfd, or from a file deleted before it ran.

**Not reported:** programs started, within 7 levels, by `dpkg`, `apt`, `apt-get`, `aptitude`, `rpm`, `dnf`, `yum`, `microdnf`, `zypper` or `unattended-upgrade` running as root.

## `unexpected_listener`

A program that starts listening on a TCP port, on an address other than loopback, that no program with the same path has listened on before.

- The first 15 minutes of watching only learn what listens. After that the agent looks every 30 seconds and keeps each program path with its TCP ports (at most 4,096 pairs).
- It saves what it learned in `/var/lib/auditward-agent/listener-baseline` (mode 0600, at most 1 MB, shortest paths first when long ones don't fit), so a restart doesn't start over. The file never leaves the host.
- A file that can't be read, is damaged, is a symbolic link, belongs to another user or can be written by group or others is logged and replaced, and the rule learns for 15 minutes again. Turning the rule off removes the file.
- All ports in the kernel's ephemeral range (`/proc/sys/net/ipv4/ip_local_port_range`) count as one port per program.
- The command line in the hit is read when the agent finds the listener, not when the program started. A program that rewrote its arguments since shows the rewritten ones.

**Not reported:** UDP sockets, loopback addresses, and the root services that `network_service_shell` stops at. On a host with more sockets than one read holds (4 MB), the agent checks the sockets it read before the cap and logs that it did.

## How a program is named

A program whose path is too deep for the sensor to read is named from `/proc/<pid>/exe`, or else from its own first argument followed by `(path too deep)`. An ancestor the agent didn't see start, and whose process belongs to another user, shows as its name in brackets, such as `[sshd]`.

## Turn a rule off

A workspace admin does this on a host's page in AuditWard, and each host follows at its next check-in. The rule stops at once, along with the reads only it needs (with `network_service_shell` off, no listener, stdin or stdout lookups), and its hits still waiting to be sent are dropped. Turned back on, it runs again from the next check-in.

The list isn't saved on the host, so after a restart every rule runs until the first check-in answers. Names the agent doesn't know are ignored.

## Skip a program

An admin keeps these on the project's Hosts tab. A skipped program is named by its exact path:

| Rule | What you name |
|---|---|
| `network_service_shell` | the parent's path and the shell's path together |
| `credential_file_write` | the writing program's path |
| `exec_from_temp` | the program's path |
| `unexpected_listener` | the listening program's path |
| `crypto_miner` | takes none |

A skip holds only for a file that still exists and runs in the host's mount namespace, its parent included, so a program in a container is never skipped. Like the rule list, skips aren't saved across a restart, and entries the agent can't apply are ignored.

Be careful with a path in `/tmp`. Any local user can create that file first, so the skip covers whoever puts a program there.
