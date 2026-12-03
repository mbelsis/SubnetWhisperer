FROM rockylinux:9
RUN dnf -y install openssh-server sudo procps-ng iproute httpd mod_ssl openssl logrotate createrepo_c findutils diffutils \
 && dnf clean all \
 && useradd -m -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && printf '%s\n' 'PasswordAuthentication yes' 'AllowUsers ops' > /etc/ssh/sshd_config.d/00-lab.conf \
 && ssh-keygen -A
COPY lab /opt/lab
RUN sh /opt/lab/setup.sh
COPY start.sh /start.sh
CMD ["bash", "/start.sh"]
