#!/bin/sh
set -eu
# Only dpkg --purge passes "purge", so an upgrade or a plain removal keeps the token and the credential. An agent that
# install.sh put in /usr/local/bin uses the same folders, so they stay while it is there.
if [ "${1:-}" = purge ] && [ ! -e /usr/local/bin/auditward-agent ]; then
	rm -rf -- /etc/auditward-agent /var/lib/auditward-agent
fi
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi
