#!/bin/sh
# Start dockerd, bring up the lab compose project, then run sshd in the foreground.
dockerd-entrypoint.sh dockerd >/var/log/dockerd.log 2>&1 &
i=0; until docker info >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 120 ] && echo "dockerd did not start" && exit 1; sleep 1; done
docker compose -f /opt/app/compose.yaml up -d >/var/log/compose-up.log 2>&1
exec /usr/sbin/sshd -D -e
