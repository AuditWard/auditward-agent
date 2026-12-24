#!/bin/sh
set -eu
if ! getent passwd auditward-agent >/dev/null; then
	useradd --system --user-group --home-dir /var/lib/auditward-agent --no-create-home \
		--shell "$(command -v nologin || echo /bin/false)" auditward-agent
fi
