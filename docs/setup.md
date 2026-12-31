# Setup

## With install.sh

[`install.sh`](../packaging/install.sh) installs the agent as a systemd service. Run it as root and type the project's enrollment token when it asks. The terminal does not show what you type:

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

## With a package

The [release page](https://github.com/AuditWard/auditward-agent/releases/latest) has deb and rpm files for both CPUs. There are repositories too, signed with the key under [With install.sh](#with-installsh):

| | |
|---|---|
| apt | `https://auditward.github.io/auditward-agent/apt`, suite `stable`, component `main` |
| yum | `https://auditward.github.io/auditward-agent/yum/x86_64` and `https://auditward.github.io/auditward-agent/yum/aarch64` |

A package doesn't start the agent. Put the enrollment token in `/etc/auditward-agent/enrollment-token` first, as a file with mode 0600 that belongs to the user `auditward-agent`. Then run:

```
sudo systemctl enable --now auditward-agent
```

## The systemd unit

[`auditward-agent.service`](../packaging/auditward-agent.service) runs the agent as `auditward-agent` with only `CAP_BPF` and `CAP_PERFMON` (for the eBPF sensor), the `bpf` system call added to `@system-service`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes` and a private `/tmp`. systemd creates `/var/lib/auditward-agent` for it with mode 0700. The unit restarts the agent when it fails, except after exit status 3 (`RestartPreventExitStatus=3`), which means the server refused the token or the host's credential and a restart cannot help.

## By hand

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

Use the way that matches how you installed the agent. Then remove the server in AuditWard too: open the project's Hosts tab and click Remove server. Uninstalling the agent does not tell AuditWard to do that.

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

If the host was removed in AuditWard or its credential revoked, the agent logs that, stops and exits with status 3. To enroll the host again, delete `/var/lib/auditward-agent/credential` and start the agent. A refused enrollment token also ends with status 3. A wrong flag or API address ends with status 2, and any other error with status 1.
