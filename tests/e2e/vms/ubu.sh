set -e
export DEBIAN_FRONTEND=noninteractive
id ops >/dev/null 2>&1 || useradd -m -s /bin/bash ops; echo "ops:Ops-Login-Pw1" | chpasswd
echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops; chmod 440 /etc/sudoers.d/ops
printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' > /etc/ssh/sshd_config.d/00-lab.conf; systemctl restart ssh
apt-get update -q; apt-get install -y -q nginx openssl logrotate rsyslog bind9-dnsutils >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 10 -subj /CN=ubu.lab -addext subjectAltName=DNS:ubu.lab \
  -keyout /etc/ssl/private/ubu-web.key -out /etc/ssl/certs/ubu-web.crt 2>/dev/null; chmod 600 /etc/ssl/private/ubu-web.key
printf 'server {\n    listen 8443 ssl;\n    server_name ubu.lab;\n    ssl_certificate /etc/ssl/certs/ubu-web.crt;\n    ssl_certificate_key /etc/ssl/private/ubu-web.key;\n    location / { return 200 "ok\\n"; }\n}\n' > /etc/nginx/conf.d/tls.conf
systemctl reload nginx
echo 'deb [trusted=yes] http://old-mirror.invalid/repo ./' > /etc/apt/sources.list.d/old.list
mkdir -p /opt/billing/logs; echo start > /opt/billing/logs/billing.log
