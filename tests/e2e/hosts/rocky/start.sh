#!/bin/bash
# A fresh certificate per container, expiring in 10 days (the certificate tests renew it)
if [ ! -s /etc/pki/tls/private/shop.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 10 -subj /CN=shop.lab -addext subjectAltName=DNS:shop.lab \
    -keyout /etc/pki/tls/private/shop.key -out /etc/pki/tls/certs/shop.crt 2>/dev/null
  chmod 600 /etc/pki/tls/private/shop.key
fi
/usr/sbin/httpd -k start
exec /usr/sbin/sshd -D
