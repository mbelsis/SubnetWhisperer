#!/bin/bash
# Lab host start. COMPROMISE=1 plants signs of a break-in (fake, harmless) for the IR tests.
# A fresh certificate per container, expiring in 10 days (the certificate tests renew it)
if [ ! -s /etc/ssl/private/lab-web.key ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 10 -subj /CN=web.lab \
    -addext subjectAltName=DNS:web.lab -keyout /etc/ssl/private/lab-web.key -out /etc/ssl/certs/lab-web.crt 2>/dev/null
  chmod 600 /etc/ssl/private/lab-web.key
fi
rsyslogd; cron; nginx; service chrony start >/dev/null 2>&1
# Operations lab: Wazuh agent on every host except NO_WAZUH=1; Defender (fake) when MDATP=good|bad
if [ "$NO_WAZUH" = 1 ]; then dpkg --purge wazuh-agent >/dev/null 2>&1; else service wazuh-agent start; fi
if [ -n "$MDATP" ]; then
  mkdir -p /etc/opt/microsoft/mdatp && cp /opt/lab/mdatp-$MDATP.conf /etc/opt/microsoft/mdatp/lab.conf
  install -m 755 /opt/lab/mdatp /usr/bin/mdatp
  [ "$MDATP" = good ] && echo '0 2 * * 6 root /usr/bin/mdatp scan quick >/dev/null 2>&1' > /etc/cron.d/mdatp-weekly
fi
sleep 1
auth() { logger -p authpriv.info -t "$1" "$2"; }
# The same outside user and address on every IR host within minutes (login spread)
auth 'sshd[2101]' 'Accepted password for deploy from 203.0.113.50 port 50122 ssh2'
if [ "$COMPROMISE" = 1 ]; then
  # brute force that worked
  for i in 1 2 3 4 5 6 7; do auth 'sshd[2200]' "Failed password for root from 198.51.100.7 port 4100$i ssh2"; done
  auth 'sshd[2201]' 'Accepted password for root from 198.51.100.7 port 41010 ssh2'
  # backdoor account in the sudo group
  useradd -m -u 1500 -s /bin/bash sysupd && usermod -aG sudo sysupd
  # planted SSH key for root
  mkdir -p /root/.ssh && chmod 700 /root/.ssh
  ssh-keygen -q -t ed25519 -N '' -C attacker@kali -f /tmp/k && cat /tmp/k.pub >> /root/.ssh/authorized_keys && rm -f /tmp/k /tmp/k.pub
  # implant: a listener disguised as a kernel thread, running from a deleted file in /var/tmp (Docker mounts /dev/shm noexec)
  cp "$(command -v nc)" /var/tmp/.k
  (exec -a '[kworker/u8:2]' /var/tmp/.k -lk 4444 >/dev/null 2>&1 &)
  sleep 1; rm -f /var/tmp/.k
  # persistence
  mkdir -p /etc/systemd/system
  printf '[Service]\nExecStart=/var/tmp/.k -lk 4444\n[Install]\nWantedBy=multi-user.target\n' > /etc/systemd/system/dbus-helper.service
  echo '@reboot root /var/tmp/.k -lk 4444' > /etc/cron.d/sysupd
  # trojaned program, history hidden
  printf '\0' >> /usr/bin/w
  ln -sf /dev/null /root/.bash_history
fi
exec /usr/sbin/sshd -D
