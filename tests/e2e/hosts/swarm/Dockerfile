# Docker-in-Docker node for the Swarm lab (the e2e script creates the swarm and its services)
FROM docker:27-dind
RUN apk upgrade --no-cache && apk add --no-cache openssh sudo bash procps \
 && adduser -D -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && ssh-keygen -A \
 && printf '%s\n' 'PasswordAuthentication yes' 'PermitRootLogin no' 'AllowUsers ops' > /etc/ssh/sshd_config
COPY start.sh /start.sh
RUN chmod 755 /start.sh
ENTRYPOINT []
CMD ["/start.sh"]
