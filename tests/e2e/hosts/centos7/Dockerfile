FROM centos:7
RUN sed -i -e 's/^mirrorlist=/#mirrorlist=/' -e 's|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|' /etc/yum.repos.d/CentOS-*.repo \
 && yum -y install openssh-server sudo iproute logrotate createrepo openssl httpd && yum clean all \
 && useradd -m -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && echo 'AllowUsers ops' >> /etc/ssh/sshd_config && ssh-keygen -A \
 && mkdir -p /opt/repo/lab && createrepo -q /opt/repo/lab \
 && rm -f /etc/yum.repos.d/*.repo \
 && printf '[lab-local]\nname=lab local\nbaseurl=file:///opt/repo/lab\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/lab-local.repo \
 && printf '[lab-app]\nname=lab app\nbaseurl=http://old-mirror.invalid/repo/lab\nenabled=1\ngpgcheck=0\n' > /etc/yum.repos.d/lab-app.repo
CMD ["/usr/sbin/sshd", "-D"]
