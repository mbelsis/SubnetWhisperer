#!/bin/sh
# Java app (heap 96 MB, its output in a log file) and the gunicorn app, both as user "app";
# a loop sends requests that fail; then sshd in the foreground.
cd /opt/javaapp && setpriv --reuid=app --regid=app --init-groups \
  java -Xmx96m -XX:+UseSerialGC -Ddb.password=Lab-Secret-1 -cp /opt/javaapp Lab >/var/log/javaapp/app.log 2>&1 &
cd /opt/pyapp && setpriv --reuid=app --regid=app --init-groups \
  /opt/pyapp/venv/bin/gunicorn --workers 2 --timeout 5 --bind 127.0.0.1:8000 \
  --error-logfile /var/log/pyapp/error.log --capture-output app:app >/dev/null 2>&1 &
( sleep 5; n=0; while true; do
    curl -s -o /dev/null "http://127.0.0.1:8000/order/$n"; curl -s -o /dev/null http://127.0.0.1:8000/stock
    [ $((n % 6)) = 0 ] && curl -s -m 40 -o /dev/null http://127.0.0.1:8000/report
    n=$((n + 1)); sleep 10
  done ) &
exec /usr/sbin/sshd -D -e
