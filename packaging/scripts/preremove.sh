#!/bin/sh
set -eu
# dpkg passes "remove" (or "upgrade"), rpm the number of versions left after the change.
case "${1:-}" in
remove | 0)
	if [ -d /run/systemd/system ]; then
		systemctl disable --now auditward-agent.service
	fi
	;;
esac
