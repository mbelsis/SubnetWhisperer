#!/bin/sh
dockerd-entrypoint.sh dockerd >/var/log/dockerd.log 2>&1 &
exec /usr/sbin/sshd -D -e
