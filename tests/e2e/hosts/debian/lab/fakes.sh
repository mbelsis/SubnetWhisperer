#!/bin/sh
# Lab fakes: a Wazuh agent package (4.7.0-1 installed, 4.8.1-1 in a local apt repository)
# and a Defender for Endpoint command whose answers come from a per-host file.
set -e
mk() {
  v=$1; d=/tmp/pkg-$v
  mkdir -p $d/DEBIAN $d/var/ossec/bin $d/etc/init.d
  printf 'Package: wazuh-agent\nVersion: %s\nArchitecture: all\nMaintainer: lab <lab@example.invalid>\nDescription: fake Wazuh agent for the lab\n' "$v" > $d/DEBIAN/control
  cat > $d/var/ossec/bin/wazuh-agentd <<'A'
#!/bin/sh
# fake agent: "connected" when the manager address in ossec.conf is an IP address
while :; do
  a=$(sed -n 's|.*<address>\(.*\)</address>.*|\1|p' /var/ossec/etc/ossec.conf)
  case $a in ''|*[!0-9.]*) s=disconnected;; *) s=connected;; esac
  mkdir -p /var/ossec/var/run
  printf "status='%s'\nlast_keepalive='%s'\n" "$s" "$(date '+%F %T')" > /var/ossec/var/run/wazuh-agentd.state
  sleep 2
done
A
  cat > $d/etc/init.d/wazuh-agent <<'A'
#!/bin/sh
P=/var/run/wazuh-agentd.pid
case $1 in
start) if [ -f $P ] && kill -0 "$(cat $P)" 2>/dev/null; then exit 0; fi
       setsid /var/ossec/bin/wazuh-agentd </dev/null >/dev/null 2>&1 & echo $! > $P;;
stop) [ -f $P ] && kill "$(cat $P)" 2>/dev/null; rm -f $P /var/ossec/var/run/wazuh-agentd.state;;
restart) $0 stop; sleep 1; $0 start;;
status) [ -f $P ] && kill -0 "$(cat $P)" 2>/dev/null;;
*) echo "usage: $0 start|stop|restart|status"; exit 2;;
esac
A
  chmod 755 $d/var/ossec/bin/wazuh-agentd $d/etc/init.d/wazuh-agent
  dpkg-deb --build $d /tmp/wazuh-agent_${v}_all.deb >/dev/null
}
mk 4.7.0-1; mk 4.8.1-1
dpkg -i /tmp/wazuh-agent_4.7.0-1_all.deb
mkdir -p /opt/repo /var/ossec/etc
mv /tmp/wazuh-agent_4.8.1-1_all.deb /opt/repo/
f=wazuh-agent_4.8.1-1_all.deb
printf 'Package: wazuh-agent\nVersion: 4.8.1-1\nArchitecture: all\nMaintainer: lab <lab@example.invalid>\nFilename: ./%s\nSize: %s\nSHA256: %s\nDescription: fake Wazuh agent for the lab\n\n' \
  "$f" "$(stat -c %s /opt/repo/$f)" "$(sha256sum /opt/repo/$f | cut -d' ' -f1)" > /opt/repo/Packages
(cd /opt/repo && gzip -kf Packages && { echo 'Origin: lab'; echo 'Label: lab'; echo 'Suite: ./'; echo "Date: $(date -Ru)"; echo 'SHA256:';
  for f in Packages Packages.gz; do echo " $(sha256sum $f | cut -d' ' -f1) $(stat -c %s $f) $f"; done; } > Release)
echo 'deb [trusted=yes] file:/opt/repo ./' > /etc/apt/sources.list.d/lab.list
rm -f /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list
printf '<ossec_config>\n  <client>\n    <server>\n      <address>wazuh-old.invalid</address>\n      <port>1514</port>\n    </server>\n  </client>\n</ossec_config>\n' > /var/ossec/etc/ossec.conf
rm -rf /tmp/pkg-* /tmp/*.deb
