#!/bin/sh
set -eu
# The service starts once the enrollment token is in place (install.sh, or by hand as the README shows), so a fresh
# install only reloads systemd. An upgrade restarts a running agent on the new binary.
install -d -m 0750 -o root -g auditward-agent /etc/auditward-agent
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
	systemctl try-restart auditward-agent.service
fi
