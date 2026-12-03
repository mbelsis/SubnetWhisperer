set -e
id ops >/dev/null 2>&1 || useradd -m -s /bin/bash ops; echo "ops:Ops-Login-Pw1" | chpasswd
echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops; chmod 440 /etc/sudoers.d/ops
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/00-lab.conf; systemctl restart sshd
sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config; setenforce 1 || true
dnf -y -q install httpd mod_ssl openssl logrotate rsyslog bind-utils chrony >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 10 -subj /CN=rockyvm.lab -addext subjectAltName=DNS:rockyvm.lab \
  -keyout /etc/pki/tls/private/vm-shop.key -out /etc/pki/tls/certs/vm-shop.crt 2>/dev/null; chmod 600 /etc/pki/tls/private/vm-shop.key
# mod_ssl's default site needs localhost.crt; the box may not have it
[ -s /etc/pki/tls/certs/localhost.crt ] || openssl req -x509 -newkey rsa:2048 -nodes -days 365 -subj /CN=localhost \
  -keyout /etc/pki/tls/private/localhost.key -out /etc/pki/tls/certs/localhost.crt 2>/dev/null
restorecon -R /etc/pki/tls
printf 'Listen 8443 https\n<VirtualHost _default_:8443>\n    ServerName rockyvm.lab\n    SSLEngine on\n    SSLCertificateFile /etc/pki/tls/certs/vm-shop.crt\n    SSLCertificateKeyFile /etc/pki/tls/private/vm-shop.key\n</VirtualHost>\n' > /etc/httpd/conf.d/vm-shop.conf
restorecon /etc/httpd/conf.d/vm-shop.conf
systemctl enable --now httpd rsyslog chronyd
printf '[lab-app]\nname=lab app\nbaseurl=http://old-mirror.invalid/repo/lab\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/lab-app.repo
printf '#\n# Certificate-Based Repositories\n# Managed by (rhsm) subscription-manager\n#\n[rhel-9-lab-rpms]\nname = lab rhsm repo\nbaseurl = http://old-mirror.invalid/rhsm/lab\nenabled = 0\ngpgcheck = 0\n' > /etc/yum.repos.d/redhat.repo
restorecon /etc/yum.repos.d/*.repo
mkdir -p /opt/billing/logs; echo start > /opt/billing/logs/billing.log
getenforce
