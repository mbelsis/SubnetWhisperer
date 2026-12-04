#!/bin/bash
# Lab database host: the three servers with their package defaults, then SSH
service postgresql start >/dev/null 2>&1
service mariadb start >/dev/null 2>&1
service redis-server start >/dev/null 2>&1
exec /usr/sbin/sshd -D
