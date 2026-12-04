FROM debian:12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo procps iproute2 rsyslog cron inetutils-telnetd netcat-openbsd \
      nginx-light chrony tzdata ca-certificates openssl bind9-dnsutils logrotate doas \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && useradd -m -s /bin/bash plain && echo "plain:Plain-Login-Pw1" | chpasswd \
 && echo "root:Root-Lab-Pw1" | chpasswd \
 && echo "permit nopass plain as root" > /etc/doas.conf && chmod 400 /etc/doas.conf \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && useradd -o -u 0 -g 0 -M -s /bin/bash toor \
 && useradd -m -s /bin/bash nopass && passwd -d nopass \
 && printf '%s\n' 'PermitRootLogin yes' 'PasswordAuthentication yes' 'AllowUsers ops plain' > /etc/ssh/sshd_config.d/lab.conf \
 && echo '*.* @@logs.example.internal:514' > /etc/rsyslog.d/90-forward.conf \
 && mkdir -p /srv/share && chmod 777 /srv/share \
 && echo '*/5 * * * * root /usr/local/bin/backup.sh' > /etc/cron.d/backup \
 && echo 'DAEMON_OPTS="-F 1 -x"' > /etc/default/chrony \
 && ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime && echo Etc/UTC > /etc/timezone \
 && mkdir -p /run/sshd
COPY lab /opt/lab
RUN sh /opt/lab/fakes.sh \
 && printf 'server {\n    listen 8443 ssl;\n    server_name web.lab;\n    ssl_certificate /etc/ssl/certs/lab-web.crt;\n    ssl_certificate_key /etc/ssl/private/lab-web.key;\n    location / { return 200 "ok\\n"; }\n}\n' > /etc/nginx/conf.d/tls.conf \
 && printf 'server {\n    listen 8088;\n    location /repo/ { alias /opt/repo/; }\n}\n' > /etc/nginx/conf.d/repo.conf \
 && echo 'deb [trusted=yes] http://old-mirror.invalid/repo ./' > /etc/apt/sources.list.d/old.list
COPY start.sh /start.sh
CMD ["bash", "/start.sh"]
