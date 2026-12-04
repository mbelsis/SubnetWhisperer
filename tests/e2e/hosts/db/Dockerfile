# Database host for the health checks: PostgreSQL, MariaDB and Redis from the Debian packages
FROM debian:12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo procps iproute2 postgresql mariadb-server redis-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && printf '%s\n' 'PasswordAuthentication yes' 'AllowUsers ops' > /etc/ssh/sshd_config.d/lab.conf \
 && mkdir -p /run/sshd
COPY start.sh /start.sh
CMD ["bash", "/start.sh"]
