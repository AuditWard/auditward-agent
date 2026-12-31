# What leaves the server

The agent sends four things: facts about the host, a check-in, the package list and detection hits.

## When it enrolls

- the hostname
- the distribution and release from `/etc/os-release` (or `/usr/lib/os-release`)
- the running kernel version
- the CPU architecture
- the agent version
- whether the kernel has BTF and the BPF ring buffer, and if detection can't run, why

On EC2 it also sends the instance identity document and its signature, then and at each check-in, so AuditWard can link the host to the AWS account you connected. AWS signs that document. It names the account, the region and availability zone, the instance id and type, the image id and the instance's private IP address.

The agent reads it with IMDSv2 only: it asks for a session token first and never falls back to a plain IMDSv1 request. It connects to `169.254.169.254` directly, never through a proxy, and gives up after 2 seconds. Off EC2 it skips this without logging a warning.

## Once an hour, at the check-in

- The agent version, and again whether detection can run and why not.
- The sockets the host listens on, as protocol, local address and port (at most 512): each TCP socket in the LISTEN state and each bound UDP socket that isn't connected, from `/proc/net/tcp`, `tcp6`, `udp` and `udp6`. Loopback ports are left out. Where the eBPF sensor runs, each port also names the program that owns it, the number of its mount namespace, the installed package it belongs to, and whether its file was deleted.
- How many accounts have [admin rights](#admin-accounts).

Where the eBPF sensor runs, also:

- The names and versions of the packages whose programs or libraries were loaded in the last 7 days (`loaded_packages`, at most 2,048), and of those that hold a program or library nobody loaded (`unloaded_elf_packages`, at most 4,096).
- `mapping_iterator`, which says whether the sensor's scan of loaded files works.
- Which rules the kernel refused to run, and why.
- The number of the host's own mount namespace, and how many seconds of the 7 days the agent has watched so far.
- Counters of what the sensor dropped, skipped or had no room for, how many deleted files are still loaded, how many packages and programs there were before the caps, and whether anything was left out.
- The programs run in the last 7 days, newest first and at most 4096: the full path, which can contain a user name, when it was last run (to the second), and the number of its mount namespace.

All runtime facts of a check-in share 48 KiB. When they don't fit, the programs that ran longest ago are left out first.

## Every 6 hours, the package list

It also goes out at the first check-in after the package database changes. It names the distribution, its release, the running kernel and the package manager. For each installed package, kernels included, it holds the name, version, architecture and source package (with the source's own version where it differs). It comes from `/var/lib/dpkg/status` on Debian and Ubuntu, and from `rpm -qa` on RHEL, Rocky, Alma and Amazon Linux. The agent takes `rpm` from `/usr/bin/rpm` or `/bin/rpm`, never from a search of the `PATH`.

## When a rule fires, a hit

- the rule's name
- when it fired, and how many times the same rule fired for the same program, parent, written file and remote IP address (on any port) in the 10 minutes after the first
- the process chain: the detected process, then up to 7 of its ancestors, each as pid, executable path and user name
- the detected process's command line from `/proc/<pid>/cmdline`, [redacted](#redaction) and then cut to 1,000 characters. It's empty when the program had already ended.
- for `network_service_shell` with a socket on the shell's stdin or stdout, that connection's remote IP address and port
- for `crypto_miner` on a connection, the pool's IP address and port
- for `unexpected_listener`, the address and port the program listens on
- for `credential_file_write`, the path of the file written

Hits that aren't sent yet wait in `/var/lib/auditward-agent/detection-spool` (mode 0600), at most 1,000 hits or 5 MB, oldest dropped first. They hold the redacted command line, and they're sent after a restart too. If that file can't be used, they wait in memory only and a restart loses them.

## Redaction

It happens on the host, before anything is sent, first on each argument and then on the whole line. It works by pattern, so a secret that looks like an ordinary word can get through. `[redacted]` replaces:

- the values after flags, assignments, bare words and headers named like password, secret, token, key, auth or credential
- the user name and password in a URL, or after `-u` and `--user`
- AWS access key ids and other known token formats
- bearer and `Authorization:` values
- the short password flags of `mysql`, `mariadb`, `mongo`, `mongosh`, `redis-cli` and `sshpass`
- long random-looking strings

## Admin accounts

An admin account has uid 1000 or higher and a login shell and is in the `sudo`, `wheel` or `google-sudoers` group. Any account besides `root` with uid 0 and a login shell counts too. The agent counts them from `/etc/passwd` and `/etc/group`.

Where the eBPF sensor runs, it adds how many of them used those rights in the last 90 days, and for how many seconds it has been watching (at most 90 days). It leaves both out when an account besides `root` has uid 0, because the two look alike. An account used its rights when `sudo`, `su`, `doas` or `pkexec` started a program as root for it. An account outside those groups counts too once it opens a root shell that way, and if the host's own files don't list that account, the check-in says so with a yes.

**Only these numbers and that yes are sent, never a name or a uid.**

A file on the host, `/var/lib/auditward-agent/admin-history` (mode 0600), keeps the name and uid of each account that started a program as root in those 90 days (at most 1,024 accounts), the last day it did, the last day it opened a root shell from outside those groups, and when the agent began watching and last checked in. That file is never sent.

The count has limits, because the agent doesn't read `/etc/shadow`, `/etc/sudoers` or anyone's SSH keys for it. It can't tell a locked account or a shared login. It misses a right given another way, such as in a sudoers file, until the account opens a root shell. And it takes `sudo bash script.sh` for a root shell.

## What it reads and keeps to itself

- **Command lines.** The agent reads the command line of each program it sees start, except its own children, to look for miner flags, and keeps it in memory only for that check. It sends only the command line of a process a rule flags.
- **stdin and stdout.** For each program that starts, the sensor checks whether its stdin or stdout is a TCP or UDP socket and, if so, notes the socket's local port and remote address and port. The agent keeps these in memory and sends the remote end only in a hit on a shell or interpreter. Where the sensor noted no socket, the agent reads where a shell's or interpreter's stdin and stdout point (`/proc/<pid>/fd/0` and `1`), only to tell a socket from a pipe or terminal. For a TCP or UDP socket it then reads the matching `/proc/<pid>/net` socket table of that process (at most 16 MB of it) to find the connection's remote end.
- **Outgoing connections.** The sensor sees each outgoing TCP connection attempt. The kernel drops it at once unless its remote port is on the [pool list](../internal/rules/pool.go), and also when the address is a loopback, private, link-local or unspecified one. For the rest, the agent reads the program's command line and sends a hit.
- **File writes.** The sensor sees each open for writing, each rename and each new link. The kernel drops it at once unless the file and its folder are named like one of the `credential_file_write` files, or the file is one of them under another name. For that the agent reads the device and inode of each credential file it can reach, at start, every minute and after each such write. For the writes that remain it reads the writing program's command line.

The agent reads `/etc/passwd` and `/etc/group` to count admins, name users and find home folders, and never sends their contents. It never reads the contents of the other credential files, and never collects environment variables, logs or user data.

## What comes back

The server's answer to enrollment and to each check-in can change four things:

- how often the agent checks in, between 15 minutes and 24 hours
- how often it sends packages, between 1 hour and 7 days
- which detection rules are off
- which programs a rule [skips](detection.md#skip-a-program)

Values outside those ranges are clamped, and anything else in the answer is ignored.
