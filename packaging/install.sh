#!/bin/sh
# Installs the AuditWard agent as a systemd service. Run it as root and type the project's enrollment token when it
# asks (the terminal does not echo it):
#
#   sudo sh install.sh
#
# or keep the token in a file only root can read and name it:
#
#   sudo AUDITWARD_TOKEN_FILE=/root/auditward-token sh install.sh
#
# The token is never taken from the command line or the environment, where ps, the sudo log and shell history keep it.
# A token piped on stdin works too. Behind a proxy, also pass HTTPS_PROXY (and NO_PROXY if needed); the script
# downloads through it and hands it to the service. It downloads the release's SHA256SUMS over https only, checks its
# OpenPGP signature against the release key below and that it is for the version below, checks the binary and the
# unit against it, and installs nothing unless every check passes.
#
# AUDITWARD_DRY_RUN=1 with AUDITWARD_ROOT=<dir> writes the files under <dir> and prints the commands that need root
# (useradd, chown, systemctl) instead of running them. Only a dry run honours AUDITWARD_TEST_ALLOW_HTTP=1, which lets
# the tests download from a plain http server.

set -eu

AGENT_VERSION="${AUDITWARD_AGENT_VERSION:-0.1.0}"
DOWNLOAD_BASE="${AUDITWARD_DOWNLOAD_BASE:-https://auditward.github.io/auditward-agent/releases/$AGENT_VERSION}"
SIGNING_KEY="${AUDITWARD_SIGNING_KEY:-mDMEay2qchYJKwYBBAHaRw8BAQdA7qbcEC1rRL2sgDe63XhitBMSoIGCcvk11J9HGFEjP5+0GEF1ZGl0V2FyZCBhZ2VudCBwYWNrYWdlc4i1BBMWCgBdFiEElbTSRBFtz2xFW9ub4/UnrpwtTCoFAmstqnIbFIAAAAAABAAObWFudTIsMi41KzEuMTIsMCwzAhsDBQkJZgGABQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJEOP1J66cLUwqqIgBAOdPwpzRuYhoBb9FDxAYkuxQpw4YPPPemQvR5ZcpLWzIAP9CTMjYImoKKCyFIj7nGWkb7H2EVmV/4a6qQTz5qjxZDA==}"
TOKEN_FILE="${AUDITWARD_TOKEN_FILE:-}"
DRY_RUN="${AUDITWARD_DRY_RUN:-}"
ROOT=""
PROTOCOLS="=https"
if [ -n "$DRY_RUN" ]; then
	ROOT="${AUDITWARD_ROOT:-}"
	if [ -n "${AUDITWARD_TEST_ALLOW_HTTP:-}" ]; then
		PROTOCOLS="=http,https"
	fi
fi
TOKEN_BYTES=512

AGENT_USER="auditward-agent"
STATE_DIR="/var/lib/auditward-agent"
CONFIG_DIR="/etc/auditward-agent"
TOKEN_PATH="$CONFIG_DIR/enrollment-token"
ENV_PATH="$CONFIG_DIR/environment"
BIN_PATH="/usr/local/bin/auditward-agent"
UNIT_NAME="auditward-agent.service"
UNIT_PATH="/etc/systemd/system/$UNIT_NAME"
PROXY="${HTTPS_PROXY:-${https_proxy:-}}"
NOPROXY="${NO_PROXY:-${no_proxy:-}}"
NEWLINE='
'

fail() {
	printf 'install.sh: %s\n' "$1" >&2
	exit 1
}

run() {
	if [ -n "$DRY_RUN" ]; then
		printf 'would run: %s\n' "$*"
	else
		"$@"
	fi
}

if [ -n "${AUDITWARD_TOKEN:-}" ]; then
	fail "AUDITWARD_TOKEN is not read, because ps, the sudo log and shell history keep it. Put the token in a file only root can read and pass AUDITWARD_TOKEN_FILE=<file>, or type it when asked"
fi

read_token_file() {
	[ -f "$TOKEN_FILE" ] && [ -r "$TOKEN_FILE" ] || fail "AUDITWARD_TOKEN_FILE ($TOKEN_FILE) is not a readable regular file"
	[ "$(stat -c %u "$TOKEN_FILE")" = "$(id -u)" ] || fail "AUDITWARD_TOKEN_FILE ($TOKEN_FILE) belongs to another user"
	case "$(stat -c %a "$TOKEN_FILE")" in
	*00) ;;
	*) fail "AUDITWARD_TOKEN_FILE ($TOKEN_FILE) can be read by group or others; make it mode 0600" ;;
	esac
	TOKEN="$(head -c "$((TOKEN_BYTES + 1))" "$TOKEN_FILE")"
}

read_token_terminal() {
	trap 'stty echo; exit 1' INT TERM
	stty -echo
	printf 'Enrollment token: ' >&2
	IFS= read -r TOKEN || TOKEN=""
	stty echo
	trap - INT TERM
	printf '\n' >&2
}

TOKEN=""
if [ -n "$TOKEN_FILE" ]; then
	read_token_file
elif [ -t 0 ]; then
	read_token_terminal
else
	IFS= read -r TOKEN || true
fi
case "$TOKEN" in
"") fail "no enrollment token: type it when asked, pipe it on stdin or name a root-only file in AUDITWARD_TOKEN_FILE" ;;
*[!A-Za-z0-9_-]*) fail "the enrollment token holds a character an enrollment token never has" ;;
esac
if [ "${#TOKEN}" -gt "$TOKEN_BYTES" ]; then
	fail "the enrollment token is longer than an enrollment token can be"
fi
case "$PROXY$NOPROXY" in
*"$NEWLINE"*) fail "HTTPS_PROXY or NO_PROXY holds a line break" ;;
esac
if [ -z "$DRY_RUN" ] && [ "$(id -u)" != "0" ]; then
	fail "run this script as root"
fi
for tool in curl gpgv sha256sum base64 install stat; do
	command -v "$tool" >/dev/null 2>&1 || fail "$tool is needed but not installed"
done
case "$(uname -m)" in
x86_64 | amd64) ARCH="amd64" ;;
aarch64 | arm64) ARCH="arm64" ;;
*) fail "this CPU architecture ($(uname -m)) has no agent build" ;;
esac
BINARY="auditward-agent-linux-$ARCH"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ -n "$PROXY" ]; then
	export HTTPS_PROXY="$PROXY" https_proxy="$PROXY"
fi
download() {
	curl --proto "$PROTOCOLS" --proto-redir "$PROTOCOLS" --fail --silent --show-error --location --retry 3 --connect-timeout 20 \
		--output "$WORK/$1" "$DOWNLOAD_BASE/$1" || fail "could not download $1 from $DOWNLOAD_BASE"
}
for file in SHA256SUMS SHA256SUMS.sig "$BINARY" "$UNIT_NAME"; do
	download "$file"
done

printf '%s' "$SIGNING_KEY" | base64 -d >"$WORK/release-key.gpg" 2>/dev/null || fail "the release signing key is not valid base64"
mkdir -m 0700 "$WORK/gnupg"
GNUPGHOME="$WORK/gnupg" gpgv --keyring "$WORK/release-key.gpg" "$WORK/SHA256SUMS.sig" "$WORK/SHA256SUMS" >/dev/null 2>&1 ||
	fail "the signature of SHA256SUMS does not verify against the release key"
RELEASE="$(head -n 1 "$WORK/SHA256SUMS")"
if [ "$RELEASE" != "version $AGENT_VERSION" ]; then
	fail "SHA256SUMS is signed for another release (${RELEASE#version }), not version $AGENT_VERSION, which this script installs"
fi
for file in "$BINARY" "$UNIT_NAME"; do
	want="$(awk -v name="$file" '$2 == name || $2 == "*" name { print $1; exit }' "$WORK/SHA256SUMS")"
	got="$(sha256sum "$WORK/$file" | awk '{ print $1 }')"
	if [ -z "$want" ] || [ "$want" != "$got" ]; then
		fail "$file does not match SHA256SUMS"
	fi
done

if ! id -u "$AGENT_USER" >/dev/null 2>&1; then
	NOLOGIN="$(command -v nologin || echo /bin/false)"
	run useradd --system --user-group --home-dir "$STATE_DIR" --no-create-home --shell "$NOLOGIN" "$AGENT_USER"
fi

install -d -m 0750 "$ROOT$CONFIG_DIR"
run chgrp "$AGENT_USER" "$ROOT$CONFIG_DIR"
(
	umask 077
	printf '%s\n' "$TOKEN" >"$ROOT$TOKEN_PATH.new"
)
chmod 0600 "$ROOT$TOKEN_PATH.new"
run chown "$AGENT_USER:$AGENT_USER" "$ROOT$TOKEN_PATH.new"
mv -f "$ROOT$TOKEN_PATH.new" "$ROOT$TOKEN_PATH"

if [ -n "$PROXY" ]; then
	(
		umask 077
		printf 'HTTPS_PROXY=%s\n' "$PROXY" >"$ROOT$ENV_PATH.new"
		if [ -n "$NOPROXY" ]; then
			printf 'NO_PROXY=%s\n' "$NOPROXY" >>"$ROOT$ENV_PATH.new"
		fi
	)
	chmod 0600 "$ROOT$ENV_PATH.new"
	mv -f "$ROOT$ENV_PATH.new" "$ROOT$ENV_PATH"
fi

install -D -m 0755 "$WORK/$BINARY" "$ROOT$BIN_PATH"
install -D -m 0644 "$WORK/$UNIT_NAME" "$ROOT$UNIT_PATH"

run systemctl daemon-reload
run systemctl enable "$UNIT_NAME"
run systemctl restart "$UNIT_NAME"
printf 'The AuditWard agent is installed and running. Follow it with: journalctl -u %s\n' "$UNIT_NAME"
