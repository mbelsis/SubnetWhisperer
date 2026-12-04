# Debian 12 with a misbehaving Java app and a misbehaving Python (gunicorn) app, for the
# java_* and python_* actions. Both run as the unprivileged user "app".
FROM debian:12-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server sudo procps iproute2 curl ca-certificates openjdk-17-jdk-headless python3 python3-venv \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash ops && echo "ops:Ops-Login-Pw1" | chpasswd \
 && echo "ops ALL=(ALL) ALL" > /etc/sudoers.d/ops && chmod 440 /etc/sudoers.d/ops \
 && useradd -m -s /bin/bash app \
 && printf '%s\n' 'PasswordAuthentication yes' 'PermitRootLogin no' 'AllowUsers ops' > /etc/ssh/sshd_config.d/lab.conf \
 && mkdir -p /run/sshd /opt/javaapp /opt/pyapp /var/log/javaapp /var/log/pyapp \
 && chown app:app /var/log/javaapp /var/log/pyapp
# Python app in a virtualenv; requests without its dependencies, so "pip check" finds a problem
RUN python3 -m venv /opt/pyapp/venv \
 && /opt/pyapp/venv/bin/pip install --no-cache-dir flask==3.0.3 gunicorn==23.0.0 \
 && /opt/pyapp/venv/bin/pip install --no-cache-dir --no-deps requests==2.32.3 \
 && python3 -m venv /opt/tools && /opt/tools/bin/pip install --no-cache-dir py-spy && ln -s /opt/tools/bin/py-spy /usr/local/bin/py-spy
COPY Lab.java /opt/javaapp/Lab.java
COPY app.py /opt/pyapp/app.py
RUN cd /opt/javaapp && javac Lab.java && rm Lab.java
COPY start.sh /start.sh
RUN chmod 755 /start.sh
CMD ["/start.sh"]
