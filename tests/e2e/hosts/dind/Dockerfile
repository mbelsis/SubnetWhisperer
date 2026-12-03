FROM docker:27-dind
RUN apk upgrade --no-cache && apk add --no-cache openssh sudo bash procps \
 && adduser -D -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && ssh-keygen -A \
 && printf '%s\n' 'PasswordAuthentication yes' 'PermitRootLogin no' 'AllowUsers ops' > /etc/ssh/sshd_config \
 && mkdir -p /opt/app/html && echo hello > /opt/app/html/index.html \
 && ln -s /etc/shadow /var/log/shadowlink
COPY compose.yaml /opt/app/compose.yaml
COPY start.sh /start.sh
RUN chmod 755 /start.sh
ENTRYPOINT []
CMD ["/start.sh"]
