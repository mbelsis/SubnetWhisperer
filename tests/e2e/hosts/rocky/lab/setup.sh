set -e
# Local package repository, served by Apache on :8088 as the "internal mirror"
mkdir -p /opt/repo/lab && cd /opt/repo/lab
createrepo_c -q /opt/repo/lab
# Replace the internet repositories: one local file repo, and one http repo on a dead mirror
rm -f /etc/yum.repos.d/*.repo
printf '[lab-local]\nname=lab local\nbaseurl=file:///opt/repo/lab\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/lab-local.repo
printf '[lab-app]\nname=lab app\nbaseurl=http://old-mirror.invalid/repo/lab\nenabled=1\ngpgcheck=0\n\n[lab-extras]\nname=lab extras (mirrorlist)\nmirrorlist=http://old-mirror.invalid/mirrorlist\nenabled=0\ngpgcheck=0\n' > /etc/yum.repos.d/lab-app.repo
# Apache: repo on 8088, HTTPS site on 8443 (start.sh creates its certificate, valid 10 days)
cat > /etc/httpd/conf.d/ssl.conf <<'CONF'
Listen 8443 https
SSLPassPhraseDialog exec:/usr/libexec/httpd-ssl-pass-dialog
SSLSessionCache shmcb:/run/httpd/sslcache(512000)
<VirtualHost _default_:8443>
    ServerName shop.lab
    SSLEngine on
    SSLCertificateFile /etc/pki/tls/certs/shop.crt
    SSLCertificateKeyFile /etc/pki/tls/private/shop.key
</VirtualHost>
CONF
printf 'Listen 8088\n<VirtualHost *:8088>\n    Alias /repo/ /opt/repo/\n    <Directory /opt/repo>\n        Options Indexes\n        Require all granted\n    </Directory>\n</VirtualHost>\n' > /etc/httpd/conf.d/repo.conf
echo ServerName rocky.lab > /etc/httpd/conf.d/servername.conf
mkdir -p /opt/billing/logs && echo start > /opt/billing/logs/billing.log
