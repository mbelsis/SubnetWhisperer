"""
Operations starter actions: NGINX configuration, monitoring and security agents,
Microsoft Defender for Endpoint health, and fleet-wide configuration changes
(DNS, time servers, timezone, syslog forwarding target, trusted CA certificates,
/etc/hosts entries, package mirror and proxy, service TLS certificates, kernel
settings, log rotation, login banners).

Write actions follow one pattern so an agent can roll a change out to hundreds of
servers safely: back up what they change (under /var/backups/subnet-whisperer/ or
next to the file), validate, apply, verify, and undo the change themselves when
the verification fails. Read actions print OK/WARN/FAIL/INFO lines and REC records
(see ir_analysis.py), so analyze_batches can show, for example, which servers still
use the old DNS servers or an old agent version.

The scripts are written below as readable shell, one command per line ending in
';' (or a keyword such as then/do/else/in, or a pipe). _sh() joins them into the
one-line template form, doubles literal braces and turns <<name>> into {name}.
"""

def _sh(raw, *params):
    lines = [line.strip() for line in raw.strip().splitlines()]
    text = ' '.join(line for line in lines if line and not line.startswith('#'))
    text = text.replace('{', '{{').replace('}', '}}')
    for name in params:
        assert f'<<{name}>>' in text, name
        text = text.replace(f'<<{name}>>', '{' + name + '}')
    assert '<<' not in text and '\n' not in text, text[:80]
    return text


_BACKUP = 'bd=/var/backups/subnet-whisperer; mkdir -p "$bd"; ts=$(date +%Y%m%d%H%M%S);'

# Service control that also works without systemd (SysV init scripts, OpenRC)
_SVC = r'''
svc() { if [ -d /run/systemd/system ]; then systemctl "$1" "$2"; elif command -v rc-service >/dev/null 2>&1; then rc-service "$2" "$1"; else service "$2" "$1"; fi; };
rst() { if [ -d /run/systemd/system ]; then systemctl restart "$1"; else svc stop "$1" >/dev/null 2>&1; j=0;
while [ $j -lt 15 ] && svc status "$1" >/dev/null 2>&1; do [ $j = 5 ] && [ -n "$2" ] && pkill -x "$2"; sleep 1; j=$((j + 1)); done; svc start "$1"; fi; };
'''

# ---------------------------------------------------------------------------
# NGINX
# ---------------------------------------------------------------------------

_NGINX_RELOAD = r'''
command -v nginx >/dev/null 2>&1 || { echo "FAIL nginx is not installed"; exit 1; };
rl() { if [ -d /run/systemd/system ]; then systemctl reload nginx; else nginx -s reload; fi; };
'''

_NGINX_SITES = _sh(r'''
command -v nginx >/dev/null 2>&1 || { echo "INFO nginx is not installed"; exit 0; };
echo "== version: $(nginx -v 2>&1 | sed 's/.*version: //')";
echo "== configuration test"; nginx -t 2>&1 | tail -n 3;
echo "== sites-enabled"; ls -l /etc/nginx/sites-enabled/ 2>/dev/null | tail -n +2 | awk '{print $9, $10, $11}';
echo "== conf.d"; ls -1 /etc/nginx/conf.d/ 2>/dev/null;
echo "== servers (file: listen, server_name, location, proxy_pass, root, upstream servers)";
nginx -T 2>/dev/null | awk '/^# configuration file / {f = $4; sub(/:$/, "", f); next}
{sub(/#.*/, ""); gsub(/[{}]/, ";"); n = split($0, d, ";"); for (i = 1; i <= n; i++) {l = d[i]; sub(/^[[:space:]]+/, "", l); sub(/[[:space:]]+$/, "", l);
if (l ~ /^(listen|server_name|proxy_pass|root|alias|return|ssl_certificate|upstream|location)[[:space:]]/ || l ~ /^server[[:space:]]+[^[:space:]]/) printf "%s: %s\n", f, l}}' | head -n 400;
true
''')

_NGINX_WRITE = _sh(_NGINX_RELOAD + r'''
f=<<file>>; t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT; cat > "$t";
[ -d "$(dirname -- "$f")" ] || { echo "FAIL folder $(dirname -- "$f") does not exist on this server (some only use conf.d)"; exit 1; };
b=""; if [ -e "$f" ]; then b="$f.bak-$(date +%Y%m%d%H%M%S)"; cp -p -- "$f" "$b" || exit 1; fi;
cat -- "$t" > "$f" && chmod 644 -- "$f";
if o=$(nginx -t 2>&1); then
rl; sleep 1; echo "OK saved $f${b:+ (previous version: $b)} and reloaded nginx";
if [ -d /run/systemd/system ]; then echo "INFO nginx $(systemctl is-active nginx)"; elif pgrep -x nginx >/dev/null 2>&1; then echo "INFO nginx running"; else echo "WARN nginx is not running"; fi;
else
echo "FAIL nginx -t rejected the new configuration; change undone:"; echo "$o" | tail -n 5;
if [ -n "$b" ]; then cat -- "$b" > "$f"; rm -f -- "$b"; else rm -f -- "$f"; fi; exit 1;
fi
''', 'file')

_NGINX_ENABLE = _sh(_NGINX_RELOAD + r'''
s=<<site>>; a="/etc/nginx/sites-available/$s"; e="/etc/nginx/sites-enabled/$s";
[ -f "$a" ] || { echo "FAIL no such site: $a"; exit 1; };
[ -e "$e" ] && { echo "OK already enabled: $s"; exit 0; };
ln -s -- "$a" "$e" || exit 1;
if o=$(nginx -t 2>&1); then rl; echo "OK enabled $s and reloaded nginx"; else rm -f -- "$e"; echo "FAIL nginx -t failed, $s not enabled:"; echo "$o" | tail -n 5; exit 1; fi
''', 'site')

_NGINX_DISABLE = _sh(_NGINX_RELOAD + r'''
s=<<site>>; e="/etc/nginx/sites-enabled/$s";
if [ ! -e "$e" ] && [ ! -L "$e" ]; then echo "OK not enabled: $s"; exit 0; fi;
[ -L "$e" ] || { echo "FAIL $e is a file, not a link; not changed"; exit 1; };
t=$(readlink -- "$e"); rm -f -- "$e";
if o=$(nginx -t 2>&1); then rl; echo "OK disabled $s and reloaded nginx (the file stays in sites-available)"; else ln -s -- "$t" "$e"; echo "FAIL nginx -t failed after disabling, link restored:"; echo "$o" | tail -n 5; exit 1; fi
''', 'site')

_SITE = {'name': 'site', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',
         'description': 'Site file name in /etc/nginx/sites-available/, e.g. shop.conf'}

NGINX_ACTIONS = [
    dict(name='nginx_sites', title='NGINX sites and ports', category='NGINX', use_sudo=True,
         command_template=_NGINX_SITES,
         description='nginx version, configuration test, enabled sites, and for every configuration file '
                     'its listen ports, server names, proxy_pass targets, roots and upstream servers. Read '
                     'this before changing NGINX.'),
    dict(name='nginx_config_read', title='Read an NGINX configuration file', category='NGINX', use_sudo=True,
         command_template='cat -n -- {file}',
         parameters=[{'name': 'file', 'type': 'path', 'allowed_prefixes': ['/etc/nginx/'],
                      'description': 'File under /etc/nginx/, e.g. /etc/nginx/sites-available/shop.conf'}],
         description='Show one file under /etc/nginx/ with line numbers. Read a file before replacing it with '
                     'nginx_config_write.'),
    dict(name='nginx_config_write', title='Write an NGINX configuration file', category='NGINX', risk='write',
         use_sudo=True, timeout_seconds=60, command_template=_NGINX_WRITE,
         parameters=[{'name': 'file', 'type': 'path',
                      'allowed_prefixes': ['/etc/nginx/conf.d/', '/etc/nginx/sites-available/',
                                           '/etc/nginx/snippets/'],
                      'name_pattern': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}',
                      'description': 'File to create or replace, in conf.d/ (name it *.conf), '
                                     'sites-available/ or snippets/'},
                     {'name': 'content', 'type': 'text', 'max_length': 262144, 'check': 'nginx',
                      'description': 'The complete new content of the file'}],
         description='Create or replace one NGINX file, for example a new server block that proxies a new '
                     'port. The previous version is kept next to it (<file>.bak-<timestamp>), nginx -t checks '
                     'the result and the change is undone if it fails; otherwise nginx is reloaded (no '
                     'downtime). Refused if the new content adds settings that reach outside the web '
                     'server: load_module, user root, embedded Lua/Perl/JS, includes outside /etc/nginx/, '
                     'logs outside /var/log/, serving system folders, proxying to the Docker socket. Sites '
                     'in sites-available/ also need nginx_site_enable. The host firewall is not changed.'),
    dict(name='nginx_site_enable', title='Enable an NGINX site', category='NGINX', risk='write', use_sudo=True,
         command_template=_NGINX_ENABLE, parameters=[_SITE],
         description='Link a site from sites-available/ into sites-enabled/, test and reload. Undone if nginx '
                     '-t fails.'),
    dict(name='nginx_site_disable', title='Disable an NGINX site', category='NGINX', risk='write', use_sudo=True,
         command_template=_NGINX_DISABLE, parameters=[_SITE],
         description='Remove a site link from sites-enabled/ (the file stays), test and reload. Undone if nginx '
                     '-t fails.'),
]

# ---------------------------------------------------------------------------
# Monitoring and security agents
# ---------------------------------------------------------------------------

# key: (packages, services, process names, connection check)
AGENTS = {
    'wazuh': ('wazuh-agent', 'wazuh-agent', 'wazuh-agentd', 'wazuh'),
    'zabbix-agent': ('zabbix-agent', 'zabbix-agent', 'zabbix_agentd', 'conn'),
    'zabbix-agent2': ('zabbix-agent2', 'zabbix-agent2', 'zabbix_agent2', 'conn'),
    'nrpe': ('nagios-nrpe-server nrpe', 'nagios-nrpe-server nrpe', 'nrpe', 'nrpe'),
    'filebeat': ('filebeat', 'filebeat', 'filebeat', 'beat'),
    'metricbeat': ('metricbeat', 'metricbeat', 'metricbeat', 'beat'),
    'auditbeat': ('auditbeat', 'auditbeat', 'auditbeat', 'beat'),
    'heartbeat': ('heartbeat-elastic', 'heartbeat-elastic', 'heartbeat', 'beat'),
    'elastic-agent': ('elastic-agent', 'elastic-agent', 'elastic-agent', 'elastic'),
    'splunk': ('splunkforwarder', 'SplunkForwarder splunk', 'splunkd', 'conn'),
    'datadog': ('datadog-agent', 'datadog-agent', 'agent', 'datadog'),
    'newrelic': ('newrelic-infra', 'newrelic-infra', 'newrelic-infra', 'conn'),
    'telegraf': ('telegraf', 'telegraf', 'telegraf', 'conn'),
    'fluent-bit': ('fluent-bit td-agent-bit', 'fluent-bit td-agent-bit', 'fluent-bit td-agent-bit', 'conn'),
    'fluentd': ('fluent-package td-agent', 'fluentd td-agent', 'fluentd ruby', 'conn'),
    'node-exporter': ('prometheus-node-exporter node_exporter golang-github-prometheus-node-exporter',
                      'prometheus-node-exporter node_exporter', 'node_exporter prometheus-node', 'port9100'),
    'osquery': ('osquery', 'osqueryd', 'osqueryd', 'conn'),
    'mdatp': ('mdatp', 'mdatp', 'wdavdaemon', 'mdatp'),
    'crowdstrike': ('falcon-sensor', 'falcon-sensor', 'falcon-sensor', 'falcon'),
    'sentinelone': ('sentinelagent SentinelAgent', 'sentinelone', 'sentinelone s1-agent', 's1'),
    'qualys': ('qualys-cloud-agent', 'qualys-cloud-agent', 'qualys-cloud-ag', 'conn'),
    'tenable': ('NessusAgent nessusagent', 'nessusagent', 'nessusd', 'tenable'),
    'trend-ds': ('ds-agent ds_agent', 'ds_agent', 'ds_agent', 'conn'),
    'amazon-ssm': ('amazon-ssm-agent', 'amazon-ssm-agent snap.amazon-ssm-agent.amazon-ssm-agent',
                   'amazon-ssm-agen', 'conn'),
    'azure-monitor': ('azuremonitoragent', 'azuremonitoragent', 'mdsd', 'conn'),
    'google-ops': ('google-cloud-ops-agent', 'google-cloud-ops-agent google-cloud-ops-agent-opentelemetry-collector',
                   'otelopscol fluent-bit', 'conn'),
    'puppet': ('puppet-agent puppet', 'puppet', 'puppet', 'conn'),
    'salt-minion': ('salt-minion', 'salt-minion', 'salt-minion', 'conn'),
}
# Sensors updated through their own management console, not the package repositories
CONSOLE_MANAGED = ('crowdstrike', 'sentinelone', 'qualys', 'tenable', 'trend-ds')
UPDATABLE = [k for k in AGENTS if k not in CONSOLE_MANAGED]
# Agents whose manager or output address agent_set_manager can change, and where
MANAGER_CONFIG = ('wazuh', 'zabbix-agent', 'zabbix-agent2', 'nrpe', 'filebeat', 'metricbeat', 'auditbeat',
                  'splunk')

def _agent_map(keys):
    return 'm() { case $1 in ' + ' '.join(
        f'{key}) p="{AGENTS[key][0]}"; s="{AGENTS[key][1]}"; x="{AGENTS[key][2]}"; k={AGENTS[key][3]};;'
        for key in keys) + ' *) return 1;; esac; };'


# Connection checks per kind (the case branches of ck); 'conn' is the generic fallback
_CHECKS = {
    'wazuh': r'''wazuh) f=/var/ossec/var/run/wazuh-agentd.state; if [ -r "$f" ]; then D=$(grep -E '^(status|last_keepalive)=' "$f" | tr -d "'" | tr '\n' ' '); if grep -q "^status='connected'" "$f"; then C=yes; else C=no; fi; fi;;''',
    'nrpe': r'''nrpe) if ss -Htln 2>/dev/null | grep -qE '[:.]5666[[:space:]]'; then C=yes; D="listening on 5666"; else C=no; D="not listening on 5666"; fi;;''',
    'port9100': r'''port9100) if ss -Htln 2>/dev/null | grep -qE '[:.]9100[[:space:]]'; then C=yes; D="listening on 9100"; else C=no; D="not listening on 9100"; fi;;''',
    'beat': r'''beat) if command -v "$a" >/dev/null 2>&1; then if to 25 "$a" test output >/dev/null 2>&1; then C=yes; else C=no; fi; D="$a test output"; fi;;''',
    'elastic': r'''elastic) o=$(to 25 elastic-agent status 2>/dev/null | head -n 5 | tr '\n' ' '); D=$(printf '%s' "$o" | cut -c1-150); if printf '%s' "$o" | grep -qi healthy; then C=yes; else C=no; fi;;''',
    'datadog': r'''datadog) if to 25 datadog-agent health >/dev/null 2>&1; then C=yes; else C=no; fi; D="datadog-agent health";;''',
    'mdatp': r'''mdatp) h=$(mdatp health --field healthy 2>/dev/null); l=$(mdatp health --field licensed 2>/dev/null); D="healthy=$h licensed=$l"; if [ "$h" = true ] && [ "$l" = true ]; then C=yes; else C=no; fi;;''',
    'falcon': r'''falcon) D=$(/opt/CrowdStrike/falconctl -g --rfm-state 2>/dev/null | tr -d ' ,.'); n=$(ss -Htnp state established 2>/dev/null | grep -c '"falcon-sensor"'); D="$D, $n cloud connections"; if [ "$n" -gt 0 ]; then C=yes; else C=no; fi;;''',
    's1': r'''s1) o=$(/opt/sentinelone/bin/sentinelctl management status 2>/dev/null | tr -s ' ' | head -n 6 | tr '\n' ' '); D=$(printf '%s' "$o" | cut -c1-150); if printf '%s' "$o" | grep -qiE '(^|[^a-z])connected'; then C=yes; elif [ -n "$o" ]; then C=no; fi;;''',
    'tenable': r'''tenable) o=$(/opt/nessus_agent/sbin/nessuscli agent status 2>/dev/null | tr '\n' ' '); D=$(printf '%s' "$o" | cut -c1-150); if printf '%s' "$o" | grep -qi 'linked to'; then C=yes; elif [ -n "$o" ]; then C=no; fi;;''',
}
_GENERIC_CHECK = r'''*) n=0; for q in $x; do n=$((n + $(ss -Htnp state established 2>/dev/null | grep -c "\"$q\""))); done; D="$n established connections"; [ "$n" -gt 0 ] && C=yes;;'''


def _agent_funcs(keys):
    kinds = {AGENTS[k][3] for k in keys}
    checks = '\n'.join(_CHECKS[kind] for kind in _CHECKS if kind in kinds)
    return _SVC + _agent_map(keys) + _AGENT_COMMON + 'ck() { C=unknown; D=""; case $k in\n' + checks + '\n' + \
        _GENERIC_CHECK + '\nesac; };\n'


_AGENT_COMMON = r'''
to() { if command -v timeout >/dev/null 2>&1; then timeout "$@"; else shift; "$@"; fi; };
pv() { V=""; P=""; for q in $1; do
v=$(dpkg-query -W -f='${db:Status-Abbrev}|${Version}' "$q" 2>/dev/null | awk -F'|' '$1 ~ /^ii/ {print $2}');
if [ -z "$v" ] && command -v rpm >/dev/null 2>&1 && rpm -q "$q" >/dev/null 2>&1; then v=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$q" 2>/dev/null); fi;
if [ -z "$v" ] && command -v snap >/dev/null 2>&1; then v=$(snap list "$q" 2>/dev/null | awk 'NR == 2 {print $2}'); fi;
if [ -n "$v" ]; then P=$q; V=$v; return 0; fi; done; return 1; };
sv() { S=""; A=not-found; for q in $1; do
if [ -d /run/systemd/system ]; then [ "$(systemctl show -p LoadState --value "$q" 2>/dev/null)" = loaded ] || continue; S=$q; A=$(systemctl is-active "$q" 2>/dev/null); return 0;
elif [ -x "/etc/init.d/$q" ]; then S=$q; if service "$q" status >/dev/null 2>&1; then A=active; else A=inactive; fi; return 0; fi; done;
S=${1%% *}; return 1; };
'''

_AGENT_STATUS = _sh(r'''
want=<<agent>>; n=0;
''' + _agent_funcs(AGENTS) + r'''
echo "== monitoring and security agents: version, service, connection to their manager";
for a in ''' + ' '.join(AGENTS) + r'''; do
[ "$want" = all ] || [ "$want" = "$a" ] || continue;
m "$a";
if ! pv "$p"; then [ "$want" = all ] || echo "INFO $a: not installed"; continue; fi;
n=$((n + 1)); sv "$s"; ck;
fl=""; [ "$A" = active ] || fl=agent_inactive; [ "$C" = no ] && fl="${fl:+$fl,}agent_disconnected";
lv=OK; [ "$C" = no ] && lv=WARN; [ "$A" = active ] || lv=FAIL;
echo "$lv $a $V: service $S $A, connected: $C${D:+ ($D)}";
printf 'REC\tagent\tname=%s\tpkg=%s\tversion=%s\tservice=%s\tstate=%s\tconnected=%s\tflag=%s\n' "$a" "$P" "$V" "$S" "$A" "$C" "$fl";
if [ "$lv" != OK ] && [ -d /run/systemd/system ]; then journalctl -u "$S" -p warning --since -24h -n 3 -q --no-pager 2>/dev/null | cut -c1-200 | sed 's/^/    /'; fi;
done;
[ "$n" -eq 0 ] && echo "INFO none of the known agents is installed"; true
''', 'agent')

_AGENT_UPDATE = _sh(r'''
a=<<agent>>; min=<<only_if_older_than>>; tv=<<target_version>>;
''' + _agent_funcs(UPDATABLE) + r'''
m "$a";
if ! pv "$p"; then echo "SKIP $a is not installed"; printf 'REC\tagent_update\tname=%s\tresult=not_installed\n' "$a"; exit 0; fi;
cur=$V;
lt() { if command -v dpkg >/dev/null 2>&1; then dpkg --compare-versions "$1" lt "$2"; else [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; fi; };
rec() { printf 'REC\tagent_update\tname=%s\tfrom=%s\tto=%s\tresult=%s\n' "$a" "$cur" "$1" "$2"; };
if [ -n "$min" ] && ! lt "$cur" "$min"; then echo "SKIP $a $cur is not older than $min"; rec "$cur" skipped; exit 0; fi;
if [ -n "$tv" ] && ! lt "$cur" "$tv"; then echo "SKIP $a $cur is not older than the target $tv"; rec "$cur" skipped; exit 0; fi;
if command -v apt-get >/dev/null 2>&1; then
export DEBIAN_FRONTEND=noninteractive;
apt-get update -q >/dev/null 2>&1 || echo "WARN apt-get update reported errors";
pk="$P";
if [ -n "$tv" ]; then
ev=$(apt-cache madison "$P" 2>/dev/null | awk -F'|' '{gsub(/ /, "", $2); print $2}' | grep -E "^([0-9]+:)?$(printf '%s' "$tv" | sed 's/[.+]/\\&/g')(-|$)" | head -n 1);
[ -z "$ev" ] && { echo "FAIL version $tv of $P is not available in the configured repositories"; rec "$cur" not_available; exit 3; };
pk="$P=$ev";
fi;
h=$(apt-mark showhold "$P" 2>/dev/null); [ -n "$h" ] && apt-mark unhold "$P" >/dev/null;
apt-get install -y -q --only-upgrade -o Dpkg::Options::=--force-confold "$pk" 2>&1 | tail -n 4;
[ -n "$h" ] && apt-mark hold "$P" >/dev/null;
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
pm=$(command -v dnf || command -v yum); "$pm" -y -q upgrade "$P${tv:+-$tv}" 2>&1 | tail -n 4;
elif command -v zypper >/dev/null 2>&1; then zypper -n -q update "$P${tv:+=$tv}" 2>&1 | tail -n 4;
else echo "FAIL no supported package manager (apt, dnf, yum, zypper)"; exit 1; fi;
pv "$P"; new=$V;
if [ "$new" = "$cur" ]; then echo "FAIL $a is still $cur: no newer version in the configured repositories, or the upgrade failed"; rec "$cur" not_updated; exit 3; fi;
sv "$s"; echo "INFO $a upgraded from $cur to $new; restarting $S";
rst "$S" "${x%% *}" >/dev/null 2>&1;
i=0; while [ $i -lt 30 ]; do sv "$s"; [ "$A" = active ] && break; sleep 2; i=$((i + 2)); done;
sleep 2; ck; i=0; while [ "$C" != yes ] && [ $i -lt 60 ]; do sleep 5; i=$((i + 5)); ck; done;
if [ "$A" != active ]; then echo "FAIL $a $new: service $S is $A after the restart"; rec "$new" inactive; exit 4; fi;
if [ "$C" = no ]; then echo "WARN $a $new: service active but not connected${D:+ ($D)}"; rec "$new" disconnected; exit 5; fi;
echo "OK $a updated $cur -> $new, service $S active, connected: $C${D:+ ($D)}"; rec "$new" updated
''', 'agent', 'only_if_older_than', 'target_version')

_AGENT_SET_MANAGER = _sh(r'''
a=<<agent>>; addr=<<addresses>>; ts=$(date +%Y%m%d%H%M%S);
''' + _agent_funcs(MANAGER_CONFIG) + r'''
m "$a"; pv "$p" || { echo "FAIL $a is not installed"; exit 1; };
case $a in
wazuh) f=/var/ossec/etc/ossec.conf;;
zabbix-agent) f=/etc/zabbix/zabbix_agentd.conf;;
zabbix-agent2) f=/etc/zabbix/zabbix_agent2.conf;;
nrpe) f=/etc/nagios/nrpe.cfg; [ -f "$f" ] || f=/etc/nrpe.cfg;;
filebeat|metricbeat|auditbeat) f="/etc/$a/$a.yml";;
splunk) f=/opt/splunkforwarder/etc/system/local/outputs.conf;;
esac;
[ -f "$f" ] || { echo "FAIL configuration file $f not found"; exit 1; };
t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT; old="";
case $a in
wazuh)
case $addr in *,*) echo "FAIL give one Wazuh manager address"; exit 1;; esac;
c=$(grep -c '<address>' "$f"); [ "$c" -eq 1 ] || { echo "FAIL $f has $c <address> entries; with several managers change it by hand"; exit 1; };
old=$(sed -n 's|.*<address>\(.*\)</address>.*|\1|p' "$f"); sed "s|<address>[^<]*</address>|<address>$addr</address>|" "$f" > "$t";;
zabbix-agent|zabbix-agent2)
old=$(grep -E '^(Server|ServerActive)=' "$f" | tr '\n' ' ');
awk -v v="$addr" 'BEGIN {s = 0; c = 0} /^Server=/ {print "Server=" v; s = 1; next} /^ServerActive=/ {print "ServerActive=" v; c = 1; next} {print} END {if (!s) print "Server=" v; if (!c) print "ServerActive=" v}' "$f" > "$t";;
nrpe)
old=$(grep -E '^allowed_hosts=' "$f");
awk -v v="$addr" 'BEGIN {d = 0} /^allowed_hosts=/ {print "allowed_hosts=127.0.0.1,::1," v; d = 1; next} {print} END {if (!d) print "allowed_hosts=127.0.0.1,::1," v}' "$f" > "$t";;
filebeat|metricbeat|auditbeat)
if grep -qE '^[[:space:]]+hosts:[[:space:]]*$' "$f"; then echo "FAIL $f lists the output hosts on several lines; change it by hand"; exit 1; fi;
old=$(grep -E '^[[:space:]]*(output\.(elasticsearch|logstash)\.)?hosts:' "$f" | head -n 3 | tr -s ' ' | tr '\n' ' ');
hl=$(printf '%s' "$addr" | awk -F, '{for (i = 1; i <= NF; i++) printf "%s\"%s\"", (i > 1 ? ", " : ""), $i}');
awk -v h="[$hl]" 'BEGIN {o = 0; n = 0} /^output\.(elasticsearch|logstash)\.hosts:/ {sub(/:.*/, ": " h); n++; print; next} /^output\.(elasticsearch|logstash):/ {o = 1; print; next} /^[^[:space:]#]/ {o = 0} o && /^[[:space:]]+hosts:/ {sub(/hosts:.*/, "hosts: " h); n++; o = 0} {print} END {if (n != 1) exit 3}' "$f" > "$t" || { echo "FAIL could not find exactly one active output hosts setting in $f"; exit 1; };;
splunk)
c=$(grep -cE '^[[:space:]]*server[[:space:]]*=' "$f"); [ "$c" -eq 1 ] || { echo "FAIL $f has $c 'server =' lines; change it by hand"; exit 1; };
old=$(grep -E '^[[:space:]]*server[[:space:]]*=' "$f"); sed -E "s|^([[:space:]]*server[[:space:]]*=).*|\1 $addr|" "$f" > "$t";;
esac;
if cmp -s "$t" "$f"; then echo "OK $a already uses $addr"; exit 0; fi;
b="$f.bak-$ts"; cp -p -- "$f" "$b" || exit 1; cat -- "$t" > "$f";
case $a in filebeat|metricbeat|auditbeat) if ! "$a" test config >/dev/null 2>&1; then cat -- "$b" > "$f"; echo "FAIL $a test config failed with the new address; change undone"; exit 1; fi;; esac;
echo "INFO $f changed; previous setting: ${old:-none}; backup $b";
sv "$s"; rst "$S" "${x%% *}" >/dev/null 2>&1;
i=0; while [ $i -lt 30 ]; do sv "$s"; [ "$A" = active ] && break; sleep 2; i=$((i + 2)); done;
if [ "$A" != active ]; then cat -- "$b" > "$f"; rst "$S" "${x%% *}" >/dev/null 2>&1; echo "FAIL $S did not start with the new address; previous configuration restored"; exit 4; fi;
sleep 2; ck; i=0; while [ "$C" != yes ] && [ $i -lt 60 ]; do sleep 5; i=$((i + 5)); ck; done;
printf 'REC\tagent_manager\tname=%s\taddress=%s\tconnected=%s\n' "$a" "$addr" "$C";
if [ "$C" = no ]; then echo "WARN $a restarted with $addr but is not connected${D:+ ($D)}; the previous configuration is in $b"; exit 5; fi;
echo "OK $a now uses $addr; service $S active, connected: $C${D:+ ($D)}"
''', 'agent', 'addresses')

_VERSION = r'(|[0-9][0-9A-Za-z.+~:-]{0,39})'
_ADDRESSES = r'[A-Za-z0-9][A-Za-z0-9.:\[\]-]{0,252}(,[A-Za-z0-9][A-Za-z0-9.:\[\]-]{0,252}){0,4}'

AGENT_ACTIONS = [
    dict(name='agent_status', title='Monitoring and security agents', category='Agents', use_sudo=True,
         timeout_seconds=120, command_template=_AGENT_STATUS,
         parameters=[{'name': 'agent', 'type': 'enum', 'values': ['all'] + list(AGENTS), 'default': 'all',
                      'description': 'One agent, or all to list every known agent installed'}],
         description='Installed version, service state and connection to the manager or output for common '
                     'agents: ' + ', '.join(AGENTS) + '. Prints OK/WARN/FAIL lines and REC agent records: run it '
                     'with run_action_on_hosts on a group and analyze_batches shows the version spread and the '
                     'hosts where an agent is missing, stopped or disconnected.'),
    dict(name='agent_update', title='Update an agent if it is older than a version', category='Agents',
         risk='write', use_sudo=True, timeout_seconds=600, command_template=_AGENT_UPDATE,
         parameters=[{'name': 'agent', 'type': 'enum', 'values': UPDATABLE, 'description': 'Agent to update'},
                     {'name': 'only_if_older_than', 'type': 'pattern', 'regex': _VERSION, 'allow_empty': True,
                      'default': '', 'max_length': 40,
                      'description': 'Update only hosts where the installed version is older than this, '
                                     'e.g. 4.8.0 (empty: any version)'},
                     {'name': 'target_version', 'type': 'pattern', 'regex': _VERSION, 'allow_empty': True,
                      'default': '', 'max_length': 40,
                      'description': 'Install exactly this version, e.g. 4.8.2 (empty: the newest in the '
                                     'repositories). Recommended for Wazuh: an agent must not be newer than '
                                     'its manager.'}],
         description='Upgrade one agent package from the repositories already configured on the server (it '
                     'never downloads from a URL), only when the installed version is older than '
                     'only_if_older_than; a held package stays held. Then restart it and wait until it is '
                     'active and connected again. Skips hosts without the agent. Exit 3: no newer version '
                     'available, 4: service did not start, 5: started but not connected. Console-managed '
                     'sensors (' + ', '.join(CONSOLE_MANAGED) + ') are updated from their own console and are '
                     'not offered here. Try one or two hosts first.'),
    dict(name='agent_set_manager', title='Point an agent to a new manager or output', category='Agents',
         risk='write', use_sudo=True, timeout_seconds=180, command_template=_AGENT_SET_MANAGER,
         parameters=[{'name': 'agent', 'type': 'enum', 'values': list(MANAGER_CONFIG),
                      'description': 'Agent to reconfigure'},
                     {'name': 'addresses', 'type': 'pattern', 'regex': _ADDRESSES, 'max_length': 256,
                      'description': 'New address(es), comma-separated, with :port where the agent needs '
                                     'it: Wazuh manager (one), Zabbix Server/ServerActive, NRPE allowed '
                                     'hosts, Beats output hosts (es1:9200,es2:9200), Splunk indexers '
                                     '(idx1:9997)'}],
         description='Change where an agent sends its data or which server may poll it: Wazuh <address>, '
                     'Zabbix Server= and ServerActive=, NRPE allowed_hosts, Filebeat/Metricbeat/Auditbeat '
                     'output hosts, Splunk forwarder outputs.conf server. Keeps a backup next to the file, '
                     'restarts the agent, waits until it is connected, and restores the previous file if the '
                     'agent does not start. Refuses layouts it cannot change safely (several Wazuh managers, '
                     'multi-line YAML lists).'),
]

# ---------------------------------------------------------------------------
# Microsoft Defender for Endpoint (Linux)
# ---------------------------------------------------------------------------

_DEFENDER = _sh(r'''
if ! command -v mdatp >/dev/null 2>&1; then echo "INFO Microsoft Defender for Endpoint (mdatp) is not installed"; printf 'REC\tdefender\tinstalled=no\n'; exit 0; fi;
g() { mdatp health --field "$1" 2>/dev/null | head -n 1 | sed 's/ *\[managed\]//; s/^"//; s/"$//'; };
nf=0; nw=0; no=0; fl="";
say() { echo "$1"; case $1 in FAIL*) nf=$((nf + 1));; WARN*) nw=$((nw + 1));; OK*) no=$((no + 1));; esac; };
bad() { fl="${fl:+$fl,}$1"; };
v=$(g app_version); h=$(g healthy); li=$(g licensed); org=$(g org_id); cl=$(g cloud_enabled); rt=$(g real_time_protection_enabled); pm=$(g passive_mode_enabled);
np=$(g network_protection_enforcement_level); ds=$(g definitions_status); dm=$(g definitions_updated_minutes_ago); du=$(g definitions_updated); au=$(g automatic_definition_update_enabled); bm=$(g behavior_monitoring); pe=$(g product_expiration);
echo "INFO Defender for Endpoint $v (product expiration: ${pe:-unknown})";
if [ "$h" = true ]; then say "OK healthy"; else say "FAIL not healthy: $(mdatp health --field health_issues 2>/dev/null | tr '\n' ' ' | cut -c1-200)"; bad defender_unhealthy; fi;
if [ "$li" = true ] && [ -n "$org" ]; then say "OK onboarded and attached to the Defender cloud (org_id $org)"; else say "FAIL not onboarded to a Defender tenant (licensed=$li, org_id=${org:-none})"; bad defender_not_onboarded; fi;
if [ "$cl" = true ]; then say "OK cloud-delivered protection on"; else say "WARN cloud-delivered protection off"; bad defender_cloud_off; fi;
if [ "$rt" = true ]; then say "OK real-time protection on"; else say "FAIL real-time protection off"; bad defender_rtp_off; fi;
if [ "$pm" = true ]; then say "WARN passive mode: Defender only reports, another antivirus is primary"; bad defender_passive; fi;
case $np in block) say "OK network protection: block";; audit) say "WARN network protection: audit only"; bad defender_netprot_audit;; *) say "FAIL network protection: ${np:-disabled}"; bad defender_netprot_off;; esac;
case $dm in ''|*[!0-9]*) dm=999999;; esac;
if [ "$ds" = up_to_date ] && [ "$dm" -le 1440 ]; then say "OK signatures up to date (updated $du)"; elif [ "$dm" -le 10080 ]; then say "WARN signatures $ds, last updated $du ($((dm / 60)) hours ago)"; bad defender_definitions_old; else say "FAIL signatures $ds, last updated ${du:-never} ($((dm / 1440)) days ago)"; bad defender_definitions_old; fi;
if [ "$au" = true ]; then say "OK automatic signature updates on"; else say "WARN automatic signature updates off"; fi;
case $bm in enabled|true) say "OK behavior monitoring on";; *) say "WARN behavior monitoring ${bm:-unknown}";; esac;
pu=$(mdatp threat policy list 2>/dev/null | tr 'A-Z' 'a-z' | grep -A3 'potentially_unwanted' | grep -oE '(block|audit|off)' | head -n 1);
case $pu in block) say "OK potentially unwanted applications: block";; audit) say "WARN potentially unwanted applications: audit only"; bad defender_pua_audit;; off) say "FAIL potentially unwanted applications: off"; bad defender_pua_off;; *) say "WARN potentially unwanted applications: could not read the threat policy"; bad defender_pua_off;; esac;
mj=/etc/opt/microsoft/mdatp/managed/mdatp_managed.json; sd=$(mdatp health --details scheduled_scan 2>/dev/null | tr 'A-Z' 'a-z');
cr=$(grep -hE '^[^#]*mdatp[^#]*[[:space:]]scan' /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* 2>/dev/null | head -n 3);
wk=""; dy="";
if grep -q 'weeklyConfiguration' "$mj" 2>/dev/null || printf '%s' "$sd" | grep -qE 'weekly'; then wk="managed scheduled scan (weekly)"; fi;
if [ -z "$wk" ] && [ -n "$(grep -lE 'mdatp[^#]*[[:space:]]scan' /etc/cron.weekly/* 2>/dev/null)" ]; then wk="/etc/cron.weekly"; fi;
if [ -z "$wk" ] && [ -n "$cr" ]; then wk=$(printf '%s\n' "$cr" | awk '$1 !~ /^@/ && $5 != "*" {print "cron: " $0; exit} $1 == "@weekly" {print "cron: " $0; exit}'); [ -z "$wk" ] && dy=$(printf '%s\n' "$cr" | head -n 1); fi;
if [ -z "$wk" ] && grep -q 'dailyConfiguration' "$mj" 2>/dev/null; then dy="managed daily quick scan"; fi;
if [ -n "$wk" ]; then say "OK weekly scan scheduled: $(printf '%s' "$wk" | cut -c1-150)"; elif [ -n "$dy" ]; then say "WARN only a daily scan is scheduled, no weekly scan: $(printf '%s' "$dy" | cut -c1-150)"; bad defender_no_weekly_scan; else say "FAIL no scheduled scan (managed scheduledScan, cron or timer)"; bad defender_no_weekly_scan; fi;
printf 'REC\tdefender\tinstalled=yes\tversion=%s\thealthy=%s\tlicensed=%s\torg_id=%s\trtp=%s\tcloud=%s\tnetwork_protection=%s\tdefinitions=%s\tdefinitions_minutes=%s\tpua=%s\tweekly_scan=%s\tflag=%s\n' "$v" "$h" "$li" "$org" "$rt" "$cl" "$np" "$ds" "$dm" "$pu" "${wk:+yes}" "$fl";
echo "== summary: $nf FAIL, $nw WARN, $no OK"
''')

_DEFENDER_UPDATE = _sh(r'''
command -v mdatp >/dev/null 2>&1 || { echo "FAIL Microsoft Defender for Endpoint (mdatp) is not installed"; exit 1; };
b=$(mdatp health --field definitions_version 2>/dev/null);
mdatp definitions update 2>&1 | tail -n 3; sleep 2;
n=$(mdatp health --field definitions_version 2>/dev/null);
echo "INFO signatures $b -> $n";
mdatp health --details definitions 2>/dev/null | grep -E 'definitions_(updated|status|version|update_fail_reason)'
''')

DEFENDER_ACTIONS = [
    dict(name='security_defender', title='Microsoft Defender for Endpoint health', category='Security audit',
         use_sudo=True, timeout_seconds=90, command_template=_DEFENDER,
         description='Defender for Endpoint on Linux (mdatp): healthy, onboarded and attached to the Defender '
                     'cloud (licensed, org_id), cloud-delivered protection, real-time protection, passive mode, '
                     'network protection (block/audit/disabled), when signatures were last updated, automatic '
                     'updates, behavior monitoring, potentially unwanted application protection, and whether a '
                     'weekly scan is scheduled (managed scheduledScan, cron or timer). OK, WARN, FAIL or INFO '
                     'lines, a summary, and a REC defender record for analyze_batches. Read-only; runs as root.'),
    dict(name='defender_update_definitions', title='Update Defender signatures', category='Agents',
         risk='write', use_sudo=True, timeout_seconds=300, command_template=_DEFENDER_UPDATE,
         description='Download the latest Defender for Endpoint security intelligence (mdatp definitions '
                     'update) and show the version before and after.'),
]

# ---------------------------------------------------------------------------
# Fleet configuration: DNS, time, timezone, syslog target, CA trust, /etc/hosts
# ---------------------------------------------------------------------------

_DNS_FUNCS = r'''
dm() { M=file; if [ -L /etc/resolv.conf ] && readlink /etc/resolv.conf | grep -q 'systemd/resolve'; then M=systemd-resolved;
elif command -v nmcli >/dev/null 2>&1 && [ "$(nmcli -t -f RUNNING general 2>/dev/null)" = running ] && grep -qi 'networkmanager' /etc/resolv.conf 2>/dev/null; then M=NetworkManager;
elif [ -L /etc/resolv.conf ] && readlink /etc/resolv.conf | grep -q resolvconf; then M=resolvconf; fi; };
cur() { if [ "$M" = systemd-resolved ] && command -v resolvectl >/dev/null 2>&1; then resolvectl dns 2>/dev/null | sed 's/^[^:]*://' | tr ' ' '\n' | grep -E '^[0-9a-fA-F:.]+$' | awk '!s[$0]++' | tr '\n' ' ';
else awk '$1 == "nameserver" {printf "%s ", $2}' /etc/resolv.conf 2>/dev/null; fi; };
'''

_DNS_CONFIG = _sh(_DNS_FUNCS + r'''
dm; echo "== DNS managed by: $M";
echo "== /etc/resolv.conf$([ -L /etc/resolv.conf ] && echo " -> $(readlink /etc/resolv.conf)")"; grep -vE '^[[:space:]]*(#|$)' /etc/resolv.conf 2>/dev/null;
case $M in
systemd-resolved) echo "== resolvectl"; resolvectl dns 2>/dev/null; resolvectl domain 2>/dev/null;;
NetworkManager) echo "== NetworkManager"; nmcli -t -f NAME,DEVICE,TYPE con show --active 2>/dev/null; nmcli -f IP4.DNS,IP4.DOMAIN dev show 2>/dev/null | grep -v '^$';;
esac;
n=$(grep -ls nameservers /etc/netplan/*.yaml /etc/netplan/*.yml 2>/dev/null | tr '\n' ' '); [ -n "$n" ] && echo "INFO netplan files with nameservers: $n";
pgrep -x dhclient >/dev/null 2>&1 && echo "INFO dhclient is running: DHCP may rewrite resolv.conf";
sv=$(cur); se=$(awk '$1 == "search" || $1 == "domain" {$1 = ""; sub(/^ /, ""); print; exit}' /etc/resolv.conf 2>/dev/null);
echo "== effective DNS servers: ${sv:-none}";
printf 'REC\tdns\tmanager=%s\tservers=%s\tsearch=%s\n' "$M" "$(echo $sv)" "$se";
echo "== /etc/hosts entries (besides localhost)"; grep -vE '^[[:space:]]*(#|$)|[[:space:]](localhost|ip6-[a-z]+)([[:space:]]|$)' /etc/hosts 2>/dev/null; true
''')

_DNS_SET = _sh(r'''
S=$(printf '%s' <<servers>> | tr ',' ' '); D=$(printf '%s' <<search>> | tr ',' ' '); T=<<test_name>>;
''' + _BACKUP + _SVC + _DNS_FUNCS + r'''
dm; res() { command -v nscd >/dev/null 2>&1 && nscd -i hosts >/dev/null 2>&1; getent hosts "$T" >/dev/null 2>&1; };
before=$(cur); echo "INFO DNS managed by $M; servers now: ${before:-none}"; f=""; old="";
case $M in
resolvconf) echo "FAIL DNS is managed by resolvconf here; change it in the interface configuration (not supported by this action)"; exit 1;;
systemd-resolved)
f=/etc/systemd/resolved.conf.d/90-subnet-whisperer.conf; mkdir -p /etc/systemd/resolved.conf.d; [ -e "$f" ] && cp -p -- "$f" "$bd/resolved.$ts";
printf '[Resolve]\nDNS=%s\nDomains=%s\n' "$S" "$(echo $D ~.)" > "$f"; rst systemd-resolved;;
NetworkManager)
for c in $(nmcli -t -f UUID,TYPE con show --active 2>/dev/null | awk -F: '$2 ~ /ethernet|vlan|bond|bridge|team|infiniband/ {print $1}'); do
old="$old $c|$(nmcli -g ipv4.dns con show "$c")|$(nmcli -g ipv4.ignore-auto-dns con show "$c")|$(nmcli -g ipv4.dns-search con show "$c")";
nmcli con mod "$c" ipv4.dns "$S" ipv4.ignore-auto-dns yes ipv4.dns-search "$D" && nmcli dev reapply "$(nmcli -g GENERAL.DEVICES con show "$c" | cut -d, -f1)" >/dev/null 2>&1;
done;
[ -n "$old" ] || { echo "FAIL no active wired connection found in NetworkManager"; exit 1; };;
file)
f=/etc/resolv.conf; cp -p -- "$f" "$bd/resolv.conf.$ts" || exit 1; t=$(mktemp) || exit 1;
{ if [ -n "$D" ]; then echo "search $D"; else grep -E '^(search|domain)[[:space:]]' "$f"; fi; for s in $S; do echo "nameserver $s"; done; grep -E '^options[[:space:]]' "$f"; } > "$t";
cat -- "$t" > "$f"; rm -f -- "$t";;
esac;
undo() { case $M in
systemd-resolved) if [ -e "$bd/resolved.$ts" ]; then cat -- "$bd/resolved.$ts" > "$f"; else rm -f -- "$f"; fi; rst systemd-resolved;;
NetworkManager) for e in $old; do c=${e%%|*}; r=${e#*|}; od=${r%%|*}; r=${r#*|}; oi=${r%%|*}; os=${r#*|}; nmcli con mod "$c" ipv4.dns "$od" ipv4.ignore-auto-dns "$oi" ipv4.dns-search "$os"; nmcli dev reapply "$(nmcli -g GENERAL.DEVICES con show "$c" | cut -d, -f1)" >/dev/null 2>&1; done;;
file) cat -- "$bd/resolv.conf.$ts" > /etc/resolv.conf;;
esac; };
sleep 2; ok=0; q=0;
for s in $S; do
if command -v dig >/dev/null 2>&1; then q=1; if dig +short +time=2 +tries=1 "@$s" "$T" 2>/dev/null | grep -v '^;' | grep -q .; then echo "OK $s answers for $T"; ok=1; else echo "WARN $s does not answer for $T"; fi;
elif command -v nslookup >/dev/null 2>&1; then q=1; if nslookup -timeout=2 "$T" "$s" >/dev/null 2>&1; then echo "OK $s answers for $T"; ok=1; else echo "WARN $s does not answer for $T"; fi; fi;
done;
if res && { [ "$q" = 0 ] || [ "$ok" = 1 ]; }; then echo "OK $T resolves with the new settings";
else echo "FAIL $T does not resolve with the new DNS servers; change undone"; undo; sleep 2; res && echo "INFO $T resolves again with the previous settings"; exit 1; fi;
n=$(grep -ls nameservers /etc/netplan/*.yaml /etc/netplan/*.yml 2>/dev/null | tr '\n' ' '); [ -n "$n" ] && echo "WARN netplan files also set nameservers ($n): update them too, or they return at the next netplan apply";
[ "$M" = file ] && pgrep -x dhclient >/dev/null 2>&1 && echo "WARN dhclient runs here and may rewrite /etc/resolv.conf at the next lease renewal";
after=$(cur); echo "OK DNS servers now: $after (were: ${before:-none}); backup in $bd";
printf 'REC\tdns\tmanager=%s\tservers=%s\tsearch=%s\tprevious=%s\n' "$M" "$(echo $after)" "$D" "$(echo $before)"
''', 'servers', 'search', 'test_name')

_NTP_FUNCS = r'''
nd() { N=none; if command -v chronyc >/dev/null 2>&1 && { [ -f /etc/chrony/chrony.conf ] || [ -f /etc/chrony.conf ]; }; then N=chrony;
elif command -v ntpq >/dev/null 2>&1; then N=ntpd;
elif [ -d /run/systemd/system ] && [ "$(systemctl show -p LoadState --value systemd-timesyncd 2>/dev/null)" = loaded ]; then N=timesyncd; fi; };
'''

_NTP_CONFIG = _sh(_NTP_FUNCS + r'''
nd; echo "== time service: $N";
tz=$(timedatectl show -p Timezone --value 2>/dev/null); [ -n "$tz" ] || tz=$(cat /etc/timezone 2>/dev/null); [ -n "$tz" ] || tz=$(readlink /etc/localtime 2>/dev/null | sed 's|.*/zoneinfo/||');
echo "INFO time $(date '+%Y-%m-%d %H:%M:%S %Z'), timezone ${tz:-unknown}";
sv=""; sy=unknown;
case $N in
chrony) cf=$(ls /etc/chrony/chrony.conf /etc/chrony.conf 2>/dev/null | head -n 1); sv=$(grep -hE '^(server|pool|peer)[[:space:]]' "$cf" /etc/chrony/sources.d/*.sources 2>/dev/null | awk '{print $2}' | tr '\n' ' ');
chronyc -n tracking 2>/dev/null | grep -E 'Reference ID|System time|Leap status'; chronyc -n sources 2>/dev/null | head -n 12;
sy=$(chronyc tracking 2>/dev/null | awk -F': ' '/Leap status/ {print ($2 == "Normal") ? "yes" : "no"}');;
ntpd) cf=$(ls /etc/ntpsec/ntp.conf /etc/ntp.conf 2>/dev/null | head -n 1); sv=$(grep -hE '^(server|pool|peer)[[:space:]]' "$cf" 2>/dev/null | awk '{print $2}' | tr '\n' ' ');
ntpq -pn 2>/dev/null | head -n 12; if ntpq -pn 2>/dev/null | grep -q '^\*'; then sy=yes; else sy=no; fi;;
timesyncd) sv=$(timedatectl show-timesync -p SystemNTPServers --value 2>/dev/null | tr '\n' ' '); [ -n "$(echo $sv)" ] || { sv=$(timedatectl show-timesync -p FallbackNTPServers --value 2>/dev/null | tr '\n' ' '); [ -n "$(echo $sv)" ] && echo "INFO no time servers configured: timesyncd uses its built-in fallback servers"; }; timedatectl timesync-status 2>/dev/null | head -n 12; sy=$(timedatectl show -p NTPSynchronized --value 2>/dev/null);;
*) echo "WARN no time synchronisation service found (chrony, ntpd, systemd-timesyncd)"; sy=no;;
esac;
echo "== configured time servers: ${sv:-none}; synchronised: ${sy:-unknown}";
printf 'REC\tntp\tdaemon=%s\tservers=%s\tsynced=%s\ttimezone=%s\n' "$N" "$(echo $sv)" "$sy" "$tz"
''')

_NTP_SET = _sh(r'''
S=$(printf '%s' <<servers>> | tr ',' ' ');
''' + _BACKUP + _SVC + _NTP_FUNCS + r'''
nd;
mk() { awk -v list="$S" 'BEGIN {skip = 0} /^# BEGIN subnet-whisperer/ {skip = 1; next} /^# END subnet-whisperer/ {skip = 0; next} skip {next} /^(server|pool|peer)[[:space:]]/ {print "#sw# " $0; next} {print} END {print "# BEGIN subnet-whisperer"; n = split(list, s, " "); for (i = 1; i <= n; i++) print "server " s[i] " iburst"; print "# END subnet-whisperer"}' "$1"; };
case $N in
chrony) f=$(ls /etc/chrony/chrony.conf /etc/chrony.conf 2>/dev/null | head -n 1); u="chrony chronyd";;
ntpd) f=$(ls /etc/ntpsec/ntp.conf /etc/ntp.conf 2>/dev/null | head -n 1); u="ntpsec ntp ntpd";;
timesyncd) f=/etc/systemd/timesyncd.conf.d/90-subnet-whisperer.conf; u=systemd-timesyncd;;
*) echo "FAIL no time synchronisation service found (chrony, ntpd, systemd-timesyncd); install one first"; exit 1;;
esac;
b="$bd/$(basename "$f").$ts"; [ -e "$f" ] && cp -p -- "$f" "$b";
if [ "$N" = timesyncd ]; then mkdir -p /etc/systemd/timesyncd.conf.d; printf '[Time]\nNTP=%s\n' "$S" > "$f";
else t=$(mktemp) || exit 1; mk "$f" > "$t" && cat -- "$t" > "$f"; rm -f -- "$t"; fi;
if [ "$N" = chrony ] && ls /etc/chrony/sources.d/*.sources >/dev/null 2>&1; then echo "WARN other chrony source files stay active: $(ls /etc/chrony/sources.d/*.sources | tr '\n' ' ')"; fi;
rs() { for q in $u; do
if [ -d /run/systemd/system ]; then [ "$(systemctl show -p LoadState --value "$q" 2>/dev/null)" = loaded ] || continue; systemctl restart "$q"; sleep 2; systemctl is-active --quiet "$q"; return;
elif [ -x "/etc/init.d/$q" ]; then case $q in chrony*) pn=chronyd;; *) pn=ntpd;; esac; rst "$q" "$pn" >/dev/null 2>&1; sleep 2; service "$q" status >/dev/null 2>&1; return; fi; done; return 1; };
if ! rs; then if [ -e "$b" ]; then cat -- "$b" > "$f"; else rm -f -- "$f"; fi; rs; echo "FAIL the time service did not start with the new servers; previous configuration restored"; exit 1; fi;
echo "OK $N now uses: $S (backup $b)";
i=0; while [ $i -lt 20 ]; do case $N in
chrony) chronyc -n sources 2>/dev/null | grep -qE '^\^[*+]' && break;;
ntpd) ntpq -pn 2>/dev/null | grep -q '^\*' && break;;
timesyncd) [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] && break;;
esac; sleep 4; i=$((i + 4)); done;
case $N in chrony) chronyc -n sources 2>/dev/null | head -n 10;; ntpd) ntpq -pn 2>/dev/null | head -n 10;; timesyncd) timedatectl timesync-status 2>/dev/null | head -n 8;; esac;
printf 'REC\tntp\tdaemon=%s\tservers=%s\n' "$N" "$S"
''', 'servers')

_TIMEZONE_SET = _sh(r'''
z=<<timezone>>;
[ -f "/usr/share/zoneinfo/$z" ] || { echo "FAIL unknown timezone $z (no /usr/share/zoneinfo/$z)"; exit 1; };
o=$(timedatectl show -p Timezone --value 2>/dev/null); [ -n "$o" ] || o=$(cat /etc/timezone 2>/dev/null);
if [ -d /run/systemd/system ] && command -v timedatectl >/dev/null 2>&1; then timedatectl set-timezone "$z" || exit 1;
else ln -sf "/usr/share/zoneinfo/$z" /etc/localtime || exit 1; if [ -f /etc/timezone ]; then echo "$z" > /etc/timezone; fi; fi;
echo "OK timezone $z (was ${o:-unknown}); time now $(date '+%Y-%m-%d %H:%M:%S %Z')"
''', 'timezone')

_SYSLOG_SET = _sh(r'''
H=<<target>>; P=<<port>>; R=<<protocol>>; X=<<replace_existing>>;
''' + _BACKUP + _SVC + r'''
if command -v rsyslogd >/dev/null 2>&1; then
f=/etc/rsyslog.d/90-subnet-whisperer-forward.conf; ch="";
# SELinux lets rsyslog connect only to the ports labelled for syslog: any other port is blocked without a word
if [ "$(getenforce 2>/dev/null)" = Enforcing ]; then
ok=$( (semanage port -l 2>/dev/null | awk -v r="$R" '$1 ~ /^syslog/ && $2 == r {for (i = 3; i <= NF; i++) {gsub(/,/, "", $i); print $i}}'; [ "$R" = udp ] && echo 514; echo 601; echo 6514; echo 10514; echo 20514) | sort -un | tr '\n' ' ');
case " $ok" in *" $P "*) ;; *) echo "FAIL SELinux on this server lets rsyslog send only to these $R ports: ${ok% }. Port $P would be blocked silently. Use one of them, or let an administrator allow it first: semanage port -a -t syslogd_port_t -p $R $P. Nothing was changed"; exit 1;; esac; fi;
if [ "$X" = yes ]; then for g in /etc/rsyslog.conf /etc/rsyslog.d/*.conf; do
[ -f "$g" ] && [ "$g" != "$f" ] || continue;
if grep -qE '^[^#]*type="?omfwd' "$g"; then echo "FAIL $g forwards with an action(type=\"omfwd\") block; remove it by hand, or run with replace_existing=no"; exit 1; fi;
if grep -qE '^[^#$]*[[:space:]]@@?[^[:space:]]' "$g"; then cp -p -- "$g" "$bd/$(basename "$g").$ts"; sed -i -E 's/^([^#$]*[[:space:]]@@?[^[:space:]].*)$/#sw# \1/' "$g"; ch="$ch $g"; fi;
done; fi;
[ -e "$f" ] && cp -p -- "$f" "$bd/$(basename "$f").$ts";
printf '# Managed by Subnet Whisperer (syslog_set_target)\n*.* action(type="omfwd" target="%s" port="%s" protocol="%s" action.resumeRetryCount="-1" queue.type="linkedList" queue.size="10000")\n' "$H" "$P" "$R" > "$f";
if ! o=$(rsyslogd -N1 2>&1); then
for g in $ch; do cat -- "$bd/$(basename "$g").$ts" > "$g"; done;
if [ -e "$bd/$(basename "$f").$ts" ]; then cat -- "$bd/$(basename "$f").$ts" > "$f"; else rm -f -- "$f"; fi;
echo "FAIL rsyslog rejected the configuration; change undone:"; echo "$o" | tail -n 5; exit 1; fi;
[ -n "$ch" ] && echo "INFO previous forwarding lines commented out (#sw#) in:$ch";
rst rsyslog rsyslogd >/dev/null 2>&1 || pkill -HUP -x rsyslogd; sleep 2; d=rsyslogd;
elif command -v syslog-ng >/dev/null 2>&1; then
f=/etc/syslog-ng/conf.d/90-subnet-whisperer-forward.conf;
src=$(grep -hoE 'source[[:space:]]+(s_src|s_sys|s_local)' /etc/syslog-ng/syslog-ng.conf 2>/dev/null | awk '{print $2}' | head -n 1);
[ -n "$src" ] || { echo "FAIL no s_src, s_sys or s_local source found in /etc/syslog-ng/syslog-ng.conf"; exit 1; };
mkdir -p /etc/syslog-ng/conf.d; [ -e "$f" ] && cp -p -- "$f" "$bd/$(basename "$f").$ts";
printf 'destination d_subnet_whisperer { network("%s" port(%s) transport("%s")); };\nlog { source(%s); destination(d_subnet_whisperer); };\n' "$H" "$P" "$R" "$src" > "$f";
if ! o=$(syslog-ng --syntax-only 2>&1); then if [ -e "$bd/$(basename "$f").$ts" ]; then cat -- "$bd/$(basename "$f").$ts" > "$f"; else rm -f -- "$f"; fi; echo "FAIL syslog-ng rejected the configuration; change undone:"; echo "$o" | tail -n 5; exit 1; fi;
[ "$X" = yes ] && echo "WARN other syslog-ng network destinations are not changed by this action";
rst syslog-ng syslog-ng >/dev/null 2>&1; sleep 2; d=syslog-ng;
else echo "FAIL neither rsyslog nor syslog-ng is installed"; exit 1; fi;
pgrep -x "$d" >/dev/null 2>&1 || { echo "FAIL $d is not running after the change; backups in $bd"; exit 4; };
logger -t subnet-whisperer "syslog forwarding test from $(hostname) to $H:$P/$R";
c=unknown;
if [ "$R" = tcp ]; then sleep 3; if ss -Htn state established "( dport = :$P )" 2>/dev/null | grep -q .; then c=yes; echo "OK forwarding to $H:$P over TCP, connection established"; else c=no; echo "WARN forwarding configured to $H:$P over TCP, but no connection yet (target down, name not resolving, or a firewall)"; fi;
else echo "OK forwarding to $H:$P over UDP (UDP delivery cannot be confirmed from here)"; fi;
printf 'REC\tsyslog\ttarget=%s\tport=%s\tprotocol=%s\tconnected=%s\n' "$H" "$P" "$R" "$c"
''', 'target', 'port', 'protocol', 'replace_existing')

_CA_FUNCS = r'''
cad() { CD=""; if [ -d /usr/local/share/ca-certificates ] && command -v update-ca-certificates >/dev/null 2>&1; then CD=/usr/local/share/ca-certificates; EXT=crt; UP="update-ca-certificates";
elif [ -d /etc/pki/ca-trust/source/anchors ] && command -v update-ca-trust >/dev/null 2>&1; then CD=/etc/pki/ca-trust/source/anchors; EXT=pem; UP="update-ca-trust extract"; fi; };
ci() { if command -v openssl >/dev/null 2>&1; then CS=$(openssl x509 -noout -subject -nameopt RFC2253 -in "$1" 2>/dev/null | sed 's/^subject=//'); CE=$(openssl x509 -noout -enddate -in "$1" 2>/dev/null | cut -d= -f2); CF=$(openssl x509 -noout -fingerprint -sha256 -in "$1" 2>/dev/null | cut -d= -f2); else CS=unknown; CE=unknown; CF=unknown; fi; };
'''

_CA_LIST = _sh(_CA_FUNCS + r'''
cad; [ -n "$CD" ] || { echo "INFO no local trust anchor folder found (update-ca-certificates or update-ca-trust)"; exit 0; };
echo "== certificates added locally in $CD"; n=0;
for c in "$CD"/*; do [ -f "$c" ] || continue; n=$((n + 1)); ci "$c"; fl="";
if command -v openssl >/dev/null 2>&1; then if ! openssl x509 -noout -checkend 0 -in "$c" >/dev/null 2>&1; then fl=expired; elif ! openssl x509 -noout -checkend 2592000 -in "$c" >/dev/null 2>&1; then fl=expires_soon; fi; fi;
echo "INFO $(basename "$c"): $CS, expires $CE${fl:+ ($fl)}";
printf 'REC\tca\tfile=%s\tsubject=%s\tsha256=%s\texpires=%s\tflag=%s\n' "$(basename "$c")" "$CS" "$CF" "$CE" "$fl";
done;
[ "$n" -eq 0 ] && echo "INFO none"; true
''')

_CA_ADD = _sh(r'''
n=<<name>>; t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT; cat > "$t";
''' + _BACKUP + _CA_FUNCS + r'''
cad; [ -n "$CD" ] || { echo "FAIL no supported trust store here (update-ca-certificates or update-ca-trust)"; exit 1; };
if command -v openssl >/dev/null 2>&1 && ! openssl x509 -noout -in "$t" >/dev/null 2>&1; then echo "FAIL not a valid certificate"; exit 1; fi;
f="$CD/$n.$EXT"; b=""; if [ -e "$f" ]; then b="$bd/$n.$EXT.$ts"; cp -p -- "$f" "$b"; fi;
cat -- "$t" > "$f" && chmod 644 -- "$f";
if ! o=$($UP 2>&1); then if [ -n "$b" ]; then cat -- "$b" > "$f"; else rm -f -- "$f"; fi; $UP >/dev/null 2>&1; echo "FAIL $UP failed; change undone:"; echo "$o" | tail -n 3; exit 1; fi;
ci "$f";
if command -v openssl >/dev/null 2>&1 && openssl verify "$f" >/dev/null 2>&1; then echo "OK trusted: $CS (sha256 $CF, expires $CE)";
else echo "WARN added $f, but openssl does not verify it against the system store (is it a CA certificate?)"; fi;
[ -n "$b" ] && echo "INFO replaced an existing $f (backup $b)";
printf 'REC\tca\tfile=%s\tsubject=%s\tsha256=%s\texpires=%s\taction=added\n' "$n.$EXT" "$CS" "$CF" "$CE"
''', 'name')

_CA_REMOVE = _sh(r'''
n=<<name>>;
''' + _BACKUP + _CA_FUNCS + r'''
cad; [ -n "$CD" ] || { echo "FAIL no supported trust store here"; exit 1; };
f="$CD/$n.$EXT"; [ -f "$f" ] || { echo "OK $n is not in $CD"; exit 0; };
ci "$f"; cp -p -- "$f" "$bd/$n.$EXT.$ts" || exit 1; rm -f -- "$f";
if ! o=$($UP 2>&1); then cat -- "$bd/$n.$EXT.$ts" > "$f"; $UP >/dev/null 2>&1; echo "FAIL $UP failed; certificate restored:"; echo "$o" | tail -n 3; exit 1; fi;
echo "OK removed $n: $CS (sha256 $CF); backup $bd/$n.$EXT.$ts";
printf 'REC\tca\tfile=%s\tsubject=%s\tsha256=%s\taction=removed\n' "$n.$EXT" "$CS" "$CF"
''', 'name')

_HOSTS_BLOCK = r'''
f=/etc/hosts; cp -p -- "$f" "$bd/hosts.$ts" || exit 1; t=$(mktemp) || exit 1; trap 'rm -f -- "$t" "$t.new"' EXIT; cat -- "$f" > "$t";
outside() { awk -v nm="$1" '/^# BEGIN subnet-whisperer/ {b = 1; next} /^# END subnet-whisperer/ {b = 0; next} !b && $1 !~ /^#/ {for (i = 2; i <= NF; i++) if ($i == nm) {print NR ": " $0; next}}' "$f"; };
'''

_HOSTS_SET = _sh(r'''
ip=<<ip>>; N=$(printf '%s' <<names>> | tr ',' ' ');
''' + _BACKUP + _HOSTS_BLOCK + r'''
grep -q '^# BEGIN subnet-whisperer' "$t" || printf '# BEGIN subnet-whisperer (entries managed by Subnet Whisperer agents)\n# END subnet-whisperer\n' >> "$t";
awk -v ip="$ip" -v names="$N" 'BEGIN {n = split(names, nm, " "); for (i = 1; i <= n; i++) want[nm[i]] = 1}
/^# BEGIN subnet-whisperer/ {inb = 1; print; next}
/^# END subnet-whisperer/ {print ip "\t" names; inb = 0; print; next}
inb {out = $1; k = 0; for (i = 2; i <= NF; i++) if (!($i in want)) {out = out "\t" $i; k++} if (k) print out; next}
{print}' "$t" > "$t.new" && cat -- "$t.new" > "$f";
for x in $N; do
o=$(outside "$x"); [ -n "$o" ] && echo "WARN $x also appears outside the managed block, line $o";
r=$(getent hosts "$x" | awk '{print $1; exit}');
if [ "$r" = "$ip" ]; then echo "OK $x -> $ip"; else echo "WARN $x resolves to ${r:-nothing}, not $ip"; fi;
done;
echo "INFO backup $bd/hosts.$ts";
printf 'REC\thosts\tip=%s\tnames=%s\taction=set\n' "$ip" "$N"
''', 'ip', 'names')

_HOSTS_REMOVE = _sh(r'''
N=$(printf '%s' <<names>> | tr ',' ' ');
''' + _BACKUP + _HOSTS_BLOCK + r'''
grep -q '^# BEGIN subnet-whisperer' "$t" || { echo "OK no managed entries in /etc/hosts"; exit 0; };
awk -v names="$N" 'BEGIN {n = split(names, nm, " "); for (i = 1; i <= n; i++) drop[nm[i]] = 1}
/^# BEGIN subnet-whisperer/ {inb = 1; print; next}
/^# END subnet-whisperer/ {inb = 0; print; next}
inb {out = $1; k = 0; for (i = 2; i <= NF; i++) if (!($i in drop)) {out = out "\t" $i; k++} if (k) print out; next}
{print}' "$t" > "$t.new" && cat -- "$t.new" > "$f";
for x in $N; do o=$(outside "$x"); if [ -n "$o" ]; then echo "WARN $x is still defined outside the managed block (not changed), line $o"; else echo "OK $x removed from the managed block"; fi; done;
echo "INFO backup $bd/hosts.$ts";
printf 'REC\thosts\tnames=%s\taction=removed\n' "$N"
''', 'names')

_IP = r'(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}'
_IPS = rf'(?:{_IP})(?:[ ,](?:{_IP})){{0,2}}'
_HOST = r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,62})(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}))*'
_HOST_OR_IP = rf'(?:{_IP}|{_HOST})'
_DOMAINS = rf'(|{_HOST}(?:[ ,]{_HOST}){{0,5}})'

FLEET_ACTIONS = [
    dict(name='dns_config', title='DNS configuration', category='Fleet configuration', use_sudo=True,
         command_template=_DNS_CONFIG,
         description='Who manages DNS (systemd-resolved, NetworkManager, resolvconf or the plain file), the '
                     'effective DNS servers and search domains, netplan files that set nameservers, and '
                     'custom /etc/hosts entries. Prints a REC dns record: run it on a group and '
                     'analyze_batches lists which hosts use which DNS servers (for example the ones still '
                     'on the old servers).'),
    dict(name='dns_set_servers', title='Change the DNS servers', category='Fleet configuration', risk='write',
         use_sudo=True, timeout_seconds=120, command_template=_DNS_SET,
         parameters=[{'name': 'servers', 'type': 'pattern', 'regex': _IPS, 'max_length': 140,
                      'description': '1 to 3 DNS server addresses, separated by commas or spaces'},
                     {'name': 'search', 'type': 'pattern', 'regex': _DOMAINS, 'allow_empty': True, 'default': '',
                      'max_length': 250, 'description': 'Search domains (empty: keep the current ones)'},
                     {'name': 'test_name', 'type': 'pattern', 'regex': _HOST, 'max_length': 253,
                      'description': 'A DNS name that must resolve through the new servers, e.g. an '
                                     'internal host. Not one listed in /etc/hosts.'}],
         description='Set the DNS servers the way this host manages them: a systemd-resolved drop-in, the '
                     'active NetworkManager connections, or /etc/resolv.conf. Backs up the previous settings, '
                     'asks each new server for test_name (when dig or nslookup is installed), checks that '
                     'test_name resolves, and restores the previous settings if it does not. Warns about '
                     'netplan files and DHCP clients that could bring the old servers back. Hosts using '
                     'resolvconf are refused.'),
    dict(name='ntp_config', title='Time synchronisation', category='Fleet configuration', use_sudo=True,
         command_template=_NTP_CONFIG,
         description='Time service (chrony, ntpd or systemd-timesyncd), configured time servers, sources and '
                     'synchronisation state, timezone. REC ntp record for analyze_batches.'),
    dict(name='ntp_set_servers', title='Change the time servers', category='Fleet configuration', risk='write',
         use_sudo=True, timeout_seconds=120, command_template=_NTP_SET,
         parameters=[{'name': 'servers', 'type': 'pattern',
                      'regex': rf'{_HOST_OR_IP}(?:[ ,]{_HOST_OR_IP}){{0,3}}', 'max_length': 256,
                      'description': '1 to 4 time servers (names or addresses), separated by commas or spaces'}],
         description='Replace the time servers of chrony or ntpd (existing server/pool lines are commented out '
                     'with #sw#, the new ones added in a marked block) or systemd-timesyncd (a drop-in). Backs '
                     'up the file, restarts the service, restores the previous file if it does not start, and '
                     'shows the sources after up to 20 seconds.'),
    dict(name='timezone_set', title='Set the timezone', category='Fleet configuration', risk='write',
         use_sudo=True, command_template=_TIMEZONE_SET,
         parameters=[{'name': 'timezone', 'type': 'pattern', 'regex': r'[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+){0,2}',
                      'max_length': 64, 'description': 'Timezone name, e.g. UTC or Europe/Athens'}],
         description='Set the system timezone (timedatectl, or /etc/localtime without systemd). The name must '
                     'exist in /usr/share/zoneinfo.'),
    dict(name='syslog_set_target', title='Change the syslog forwarding target', category='Fleet configuration',
         risk='write', use_sudo=True, timeout_seconds=90, command_template=_SYSLOG_SET,
         parameters=[{'name': 'target', 'type': 'pattern', 'regex': _HOST_OR_IP, 'max_length': 253,
                      'description': 'Log server (SIEM or collector) name or address'},
                     {'name': 'port', 'type': 'int', 'min': 1, 'max': 65535, 'default': 514,
                      'description': 'Port'},
                     {'name': 'protocol', 'type': 'enum', 'values': ['tcp', 'udp'], 'default': 'tcp',
                      'description': 'Protocol'},
                     {'name': 'replace_existing', 'type': 'enum', 'values': ['yes', 'no'], 'default': 'yes',
                      'description': 'yes: comment out the existing @/@@ forwarding lines (rsyslog); no: '
                                     'forward to both'}],
         description='Forward all logs to a new log server: rsyslog (a drop-in with a disk-assisted queue that '
                     'retries) or syslog-ng (a conf.d destination). Old rsyslog @/@@ forwarding lines are '
                     'commented out with #sw# when replace_existing=yes; action(type="omfwd") blocks are '
                     'refused for you to change by hand. The configuration is checked (rsyslogd -N1, '
                     'syslog-ng --syntax-only) and undone if invalid; then the service restarts, a test '
                     'message is sent and, for TCP, the connection to the target is checked.'),
    dict(name='ca_trust_list', title='Locally trusted CA certificates', category='Fleet configuration',
         use_sudo=True, command_template=_CA_LIST,
         description='Certificates added to the system trust store by hand (/usr/local/share/ca-certificates '
                     'or /etc/pki/ca-trust/source/anchors): subject, SHA-256 fingerprint, expiry (expired and '
                     'expiring within 30 days are flagged). REC ca records for analyze_batches.'),
    dict(name='ca_trust_add', title='Trust a CA certificate', category='Fleet configuration', risk='write',
         use_sudo=True, timeout_seconds=90, command_template=_CA_ADD,
         parameters=[{'name': 'name', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',
                      'description': 'File name for the certificate, e.g. corp-root-2027'},
                     {'name': 'content', 'type': 'text', 'max_length': 65536, 'check': 'certificate',
                      'description': 'One PEM certificate (-----BEGIN CERTIFICATE----- ...). Private keys '
                                     'are refused.'}],
         description='Add one CA certificate to the system trust store (update-ca-certificates or '
                     'update-ca-trust) and check that openssl now trusts it. Replacing a file of the same '
                     'name keeps a backup. Only a single certificate is accepted, never a key.'),
    dict(name='ca_trust_remove', title='Stop trusting a CA certificate', category='Fleet configuration',
         risk='write', use_sudo=True, timeout_seconds=90, command_template=_CA_REMOVE,
         parameters=[{'name': 'name', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',
                      'description': 'File name as listed by ca_trust_list, without the extension'}],
         description='Remove a locally added CA certificate and refresh the trust store (backup kept). The '
                     'distribution\'s own CA bundle is not touched.'),
    dict(name='hosts_entry_set', title='Add or change an /etc/hosts entry', category='Fleet configuration',
         risk='write', use_sudo=True, command_template=_HOSTS_SET,
         parameters=[{'name': 'ip', 'type': 'pattern', 'regex': _IP, 'max_length': 45,
                      'description': 'Address'},
                     {'name': 'names', 'type': 'pattern', 'regex': rf'{_HOST}(?:[ ,]{_HOST}){{0,4}}',
                      'max_length': 256, 'description': '1 to 5 host names for this address'}],
         description='Map names to an address in a block of /etc/hosts marked "# BEGIN subnet-whisperer" / '
                     '"# END subnet-whisperer"; the names are moved there from other lines of the block. '
                     'Lines outside the block are never changed (a warning names them). Backs up the file '
                     'and checks the result with getent.'),
    dict(name='hosts_entry_remove', title='Remove an /etc/hosts entry', category='Fleet configuration',
         risk='write', use_sudo=True, command_template=_HOSTS_REMOVE,
         parameters=[{'name': 'names', 'type': 'pattern', 'regex': rf'{_HOST}(?:[ ,]{_HOST}){{0,4}}',
                      'max_length': 256, 'description': 'Host names to remove from the managed block'}],
         description='Remove names from the Subnet Whisperer block of /etc/hosts (backup kept). Entries outside '
                     'the block are reported, not changed.'),
]

# ---------------------------------------------------------------------------
# Package repositories: mirror and proxy
# ---------------------------------------------------------------------------

# Refresh the package lists and count failing sources. R: exit status, E: number of error lines
_PKG_CHECK = r'''
pm() { if command -v apt-get >/dev/null 2>&1; then echo apt; elif command -v dnf >/dev/null 2>&1; then echo dnf; elif command -v yum >/dev/null 2>&1; then echo yum; elif command -v zypper >/dev/null 2>&1; then echo zypper; elif command -v apk >/dev/null 2>&1; then echo apk; fi; };
vf() { case $(pm) in
apt) apt-get update -q -o Acquire::http::Timeout=15 -o Acquire::https::Timeout=15 -o Acquire::Retries=0 > "$o" 2>&1;;
dnf) dnf makecache --refresh --setopt=timeout=15 --setopt=retries=0 --setopt=skip_if_unavailable=True > "$o" 2>&1;;
yum) yum -q clean metadata >/dev/null 2>&1; yum makecache --setopt=timeout=15 --setopt=retries=1 "--setopt=*.skip_if_unavailable=1" > "$o" 2>&1;;
zypper) zypper -n -q refresh > "$o" 2>&1;;
apk) apk update -q > "$o" 2>&1;;
esac; E=$(grep -cE '^(Err:|E:|W: Failed|Error|Errors during|Failed to|Curl error|Download failed|failure:|Cannot retrieve|Could not retrieve)|ERROR|\[Errno [0-9]+\]' "$o"); };
'''

_PKG_REPO_CONFIG = _sh(r'''
px=""; hs="";
echo "== package manager: $(for p in apt-get dnf yum zypper apk; do command -v $p >/dev/null 2>&1 && printf '%s ' $p; done)";
if command -v apt-get >/dev/null 2>&1; then
echo "== apt sources";
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do [ -f "$f" ] && grep -HnE '^[[:space:]]*deb(-src)?[[:space:]]' "$f"; done;
for f in /etc/apt/sources.list.d/*.sources; do [ -f "$f" ] && grep -HnE '^(URIs|Suites|Enabled):' "$f"; done;
px=$(apt-config dump 2>/dev/null | sed -nE 's/^Acquire::https?::Proxy "(.*)";$/\1/p' | head -n 1);
hs=$({ grep -hE '^[[:space:]]*deb(-src)?[[:space:]]' /etc/apt/sources.list /etc/apt/sources.list.d/*.list 2>/dev/null; grep -hE '^URIs:' /etc/apt/sources.list.d/*.sources 2>/dev/null; } | grep -oE '[a-z+]+://[^/ ]+' | sed 's|.*://||' | sort -u | tr '\n' ' ');
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
echo "== yum/dnf repositories (enabled)"; awk 'FNR == 1 {if (n) d(); f = FILENAME} function d() {if (en != "0" && id != "") printf "%s [%s] %s\n", f, id, (u != "" ? u : "(no address)"); id = ""; u = ""; en = ""; n = 0} /^[[:space:]]*\[/ {if (n) d(); id = $0; gsub(/[][[:space:]]/, "", id); n = 1; next} /^[[:space:]]*(baseurl|mirrorlist|metalink)[[:space:]]*=/ {v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); k = $1; sub(/=.*/, "", k); u = u (u != "" ? " " : "") k "=" v} /^[[:space:]]*enabled[[:space:]]*=/ {en = $0; sub(/^[^=]*=[[:space:]]*/, "", en)} END {if (n) d()}' /etc/yum.repos.d/*.repo 2>/dev/null | head -n 60;
echo "INFO $(grep -lsE '^[[:space:]]*enabled[[:space:]]*=[[:space:]]*0' /etc/yum.repos.d/*.repo | wc -l) files also define disabled repositories (not shown)";
px=$(grep -hE '^[[:space:]]*proxy[[:space:]]*=' /etc/dnf/dnf.conf /etc/yum.conf 2>/dev/null | head -n 1 | sed 's/^[^=]*=[[:space:]]*//');
hs=$(grep -hE '^[[:space:]]*(baseurl|mirrorlist|metalink)[[:space:]]*=' /etc/yum.repos.d/*.repo 2>/dev/null | grep -oE '[a-z]+://[^/ ]+' | sed 's|.*://||' | sort -u | tr '\n' ' ');
elif command -v zypper >/dev/null 2>&1; then
echo "== zypper repositories"; grep -HnE '^[[:space:]]*(\[|baseurl|enabled)' /etc/zypp/repos.d/*.repo 2>/dev/null | head -n 100;
px=$(sed -n 's/^HTTP_PROXY="\(.*\)"/\1/p' /etc/sysconfig/proxy 2>/dev/null);
hs=$(grep -hE '^[[:space:]]*baseurl' /etc/zypp/repos.d/*.repo 2>/dev/null | grep -oE '[a-z]+://[^/ ]+' | sed 's|.*://||' | sort -u | tr '\n' ' ');
elif command -v apk >/dev/null 2>&1; then
echo "== apk repositories"; grep -vE '^[[:space:]]*(#|$)' /etc/apk/repositories;
hs=$(grep -oE '[a-z]+://[^/ ]+' /etc/apk/repositories | sed 's|.*://||' | sort -u | tr '\n' ' ');
fi;
e=$(grep -hiE '^(export )?(https?|no)_proxy=' /etc/environment /etc/profile.d/*.sh 2>/dev/null | head -n 3 | tr '\n' ' '); [ -n "$e" ] && echo "INFO environment proxy settings: $e";
echo "== proxy for packages: ${px:-none}";
if [ -f /etc/rhsm/rhsm.conf ]; then rb=$(sed -n 's/^baseurl[[:space:]]*=[[:space:]]*//p' /etc/rhsm/rhsm.conf | head -n 1); rp=$(sed -n 's/^proxy_hostname[[:space:]]*=[[:space:]]*//p' /etc/rhsm/rhsm.conf | head -n 1); echo "INFO Red Hat subscription-manager: content from ${rb:-default}, its own proxy ${rp:-none} (/etc/rhsm/rhsm.conf); redhat.repo is rewritten by it"; fi;
echo "== repository hosts: ${hs:-none}";
printf 'REC\tpkgrepo\tproxy=%s\tmirrors=%s\n' "${px:-none}" "$(echo $hs)"
''')

_PKG_PROXY_SET = _sh(r'''
U=<<proxy>>; o=$(mktemp) || exit 1; trap 'rm -f -- "$o"' EXIT;
''' + _BACKUP + _PKG_CHECK + r'''
case $(pm) in
apt)
f=/etc/apt/apt.conf.d/95subnet-whisperer-proxy; b="$bd/95subnet-whisperer-proxy.$ts";
ot=$(grep -lE '^[^#]*Acquire::https?::Proxy' /etc/apt/apt.conf /etc/apt/apt.conf.d/* 2>/dev/null | grep -vx "$f" | tr '\n' ' ');
[ -n "$ot" ] && echo "WARN other files also set an apt proxy: $ot";
vf; e0=$E;
[ -e "$f" ] && cp -p -- "$f" "$b";
if [ -n "$U" ]; then printf 'Acquire::http::Proxy "%s";\nAcquire::https::Proxy "%s";\n' "$U" "$U" > "$f"; else rm -f -- "$f"; fi;
undo() { if [ -e "$b" ]; then cat -- "$b" > "$f"; else rm -f -- "$f"; fi; };;
dnf|yum)
f=/etc/dnf/dnf.conf; [ -f "$f" ] || f=/etc/yum.conf; b="$bd/$(basename "$f").$ts";
[ -f /etc/rhsm/rhsm.conf ] && echo "INFO subscription-manager itself (registration, entitlements) uses proxy_hostname in /etc/rhsm/rhsm.conf, which this action does not change";
vf; e0=$E; cp -p -- "$f" "$b" || exit 1; t=$(mktemp) || exit 1;
awk -v u="$U" 'BEGIN {m = 0; d = 0} /^\[main\]/ {m = 1; print; next} /^\[/ {if (m && !d && u != "") {print "proxy=" u; d = 1} m = 0} m && /^[[:space:]]*proxy[[:space:]]*=/ {if (u != "" && !d) {print "proxy=" u; d = 1} next} {print} END {if (m && !d && u != "") print "proxy=" u}' "$f" > "$t" && cat -- "$t" > "$f"; rm -f -- "$t";
undo() { cat -- "$b" > "$f"; };;
*) echo "FAIL only apt, dnf and yum are supported by this action (found: $(pm))"; exit 1;;
esac;
vf;
if [ "$E" -le "$e0" ]; then
echo "OK package repositories reachable$([ -n "$U" ] && echo " through $U" || echo ' without a proxy') ($E errors, $e0 before)";
[ "$E" -gt 0 ] && echo "WARN $E errors remain, as before the change:" && grep -E '^(Err|E:|W:|Error|failure:|Cannot retrieve)|\[Errno [0-9]+\]' "$o" | head -n 3;
else undo; echo "FAIL package repositories do not work with the new setting ($E errors, $e0 before); change undone:"; grep -E '^(Err|E:|W:|Error|failure:|Cannot retrieve)|\[Errno [0-9]+\]' "$o" | head -n 5; exit 1; fi;
printf 'REC\tpkgrepo_change\tproxy=%s\n' "${U:-none}"
''', 'proxy')

_PKG_MIRROR_SET = _sh(r'''
OLD=<<old_host>>; NEW=<<new_base>>; o=$(mktemp) || exit 1; trap 'rm -f -- "$o"' EXIT;
''' + _BACKUP + _PKG_CHECK + r'''
case $(pm) in
apt) F="/etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources";;
dnf|yum) F="/etc/yum.repos.d/*.repo";;
zypper) F="/etc/zypp/repos.d/*.repo";;
apk) F="/etc/apk/repositories";;
*) echo "FAIL no supported package manager"; exit 1;;
esac;
e=$(printf '%s' "$OLD" | sed 's/[.]/\\./g'); C="";
for f in $F; do [ -f "$f" ] && grep -qE "://$e(/|[[:space:]]|\$)" "$f" && C="$C $f"; done;
if [ -z "$C" ]; then echo "OK no repository uses $OLD"; exit 0; fi;
R=""; for f in $C; do if grep -q 'subscription-manager' "$f"; then echo "WARN $f is managed by subscription-manager and is rewritten from Red Hat Satellite or the CDN: not changed. Change the content source in Satellite, or with subscription-manager config --rhsm.baseurl"; else R="$R $f"; fi; done; C=$R;
[ -n "$C" ] || exit 0;
for f in $F; do [ -f "$f" ] && grep -qE "^[[:space:]]*(mirrorlist|metalink)[[:space:]]*=.*://$e" "$f" && echo "WARN $f gets $OLD through mirrorlist/metalink: not changed"; done;
vf; e0=$E; k="$bd/repos.$ts"; mkdir -p "$k";
CH=""; for f in $C; do t=$(mktemp) || exit 1;
if [ "$(pm)" = apt ] || [ "$(pm)" = apk ]; then sed -E "s#://$e(/|[[:space:]]|\$)#://$NEW\1#g" "$f" > "$t";
else sed -E "/^[[:space:]]*baseurl[[:space:]]*=/s#://$e(/|[[:space:]]|\$)#://$NEW\1#g" "$f" > "$t"; fi;
if ! cmp -s "$t" "$f"; then cp -p -- "$f" "$k/$(printf '%s' "$f" | tr / _)"; cat -- "$t" > "$f"; CH="$CH $f"; fi; rm -f -- "$t"; done;
[ -n "$CH" ] || { rmdir "$k" 2>/dev/null; echo "OK nothing to change: $OLD is only used in mirrorlist/metalink lines"; exit 0; };
C=$CH;
undo() { for f in $C; do cat -- "$k/$(printf '%s' "$f" | tr / _)" > "$f"; done; };
vf; nh=${NEW%%/*}; p="$o.p"; { echo "$nh"; for f in $C; do awk -v n="://$NEW" '/^\[/ {id = $0; gsub(/[][]/, "", id)} /^[[:space:]]*baseurl/ && index($0, n) {print "'"'"'" id "'"'"'"; print "from " id ":"}' "$f"; done; } > "$p";
bad=$(grep -E '^(Err|E:|W:|Error|failure:|Cannot retrieve)|\[Errno [0-9]+\]' "$o" | grep -cFf "$p"); rm -f -- "$p";
if [ "$bad" -eq 0 ] && [ "$E" -le "$e0" ]; then
echo "OK $OLD replaced by $NEW in:$C ($E errors, $e0 before); backups in $k";
for f in $C; do grep -nF "$NEW" "$f" | head -n 5 | sed "s|^|    $f:|"; done;
else undo; echo "FAIL package repositories do not work with $NEW ($E errors, $e0 before); change undone:"; grep -E '^(Err|E:|W:|Error|failure:|Cannot retrieve)|\[Errno [0-9]+\]' "$o" | head -n 5; exit 1; fi;
printf 'REC\tpkgrepo_change\told=%s\tnew=%s\tfiles=%s\n' "$OLD" "$NEW" "$(echo $C)"
''', 'old_host', 'new_base')

# ---------------------------------------------------------------------------
# TLS certificates of services
# ---------------------------------------------------------------------------

_TLS_LIST = _sh(r'''
command -v openssl >/dev/null 2>&1 || { echo "INFO openssl is not installed"; exit 0; };
L=$(mktemp) || exit 1; trap 'rm -f -- "$L"' EXIT;
{ command -v nginx >/dev/null 2>&1 && nginx -T 2>/dev/null | awk '$1 == "ssl_certificate" {gsub(/[;"]/, "", $2); print "nginx " $2}';
grep -rhoE '^[[:space:]]*SSLCertificate(Chain)?File[[:space:]]+[^[:space:]]+' /etc/apache2 /etc/httpd 2>/dev/null | awk '{gsub(/"/, "", $2); print "apache " $2}';
command -v postconf >/dev/null 2>&1 && postconf -h smtpd_tls_cert_file 2>/dev/null | awk 'NF {print "postfix " $1}';
grep -rhoE '[[:space:]]crt[[:space:]]+[^[:space:]]+' /etc/haproxy 2>/dev/null | awk '{print "haproxy " $2}';
for f in /etc/ssl/certs/*.crt /etc/pki/tls/certs/*.crt; do [ -f "$f" ] && [ ! -L "$f" ] && echo "file $f"; done;
} | awk '!s[$2]++' > "$L";
n=0; now=$(date +%s);
while read -r sv f; do
case $f in *'$'*|*/ca-certificates.crt|*/ca-bundle*.crt) continue;; esac; [ -f "$f" ] || continue;
openssl x509 -in "$f" -noout >/dev/null 2>&1 || continue;
n=$((n + 1)); s=$(openssl x509 -in "$f" -noout -subject -nameopt RFC2253 | sed 's/^subject=//');
is=$(openssl x509 -in "$f" -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//');
en=$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2); fp=$(openssl x509 -in "$f" -noout -fingerprint -sha256 | cut -d= -f2);
sa=$(openssl x509 -in "$f" -noout -text | grep -oE 'DNS:[^,[:space:]]+' | cut -d: -f2 | head -n 10 | tr '\n' ' ');
es=$(date -d "$en" +%s 2>/dev/null); dl=""; [ -n "$es" ] && dl=$(((es - now) / 86400));
fl=""; lv=OK; if ! openssl x509 -in "$f" -noout -checkend 0 >/dev/null; then fl=expired; lv=FAIL; elif ! openssl x509 -in "$f" -noout -checkend 2592000 >/dev/null; then fl=expires_soon; lv=WARN; fi;
k=""; grep -q 'PRIVATE KEY' "$f" && k=" (file also holds the private key)";
echo "$lv $sv $f: $s, names: ${sa:-none}, issuer $is, expires $en${dl:+ ($dl days)}$k";
printf 'REC\ttls\tname=%s\tservice=%s\tsubject=%s\tnames=%s\tissuer=%s\texpires=%s\tdays=%s\tsha256=%s\tflag=%s\n' "$f" "$sv" "$s" "$(echo $sa)" "$is" "$en" "$dl" "$fp" "$fl";
done < "$L";
[ "$n" -eq 0 ] && echo "INFO no certificate files found in nginx, Apache, Postfix or HAProxy configuration"; true
''')

_TLS_INSTALL = _sh(r'''
f=<<file>>; sv=<<service>>; pt=<<port>>; n=$(mktemp -d) || exit 1; trap 'rm -rf -- "$n"' EXIT; cat > "$n/new.pem";
command -v openssl >/dev/null 2>&1 || { echo "FAIL openssl is not installed"; exit 1; };
[ -f "$f" ] || { echo "FAIL $f does not exist: this action renews an existing certificate that keeps its private key"; exit 1; };
grep -q 'PRIVATE KEY' "$f" && { echo "FAIL $f also holds a private key; change it by hand"; exit 1; };
openssl x509 -in "$f" -noout -pubkey > "$n/old.pub" 2>/dev/null || { echo "FAIL the current $f is not a readable certificate"; exit 1; };
openssl x509 -in "$n/new.pem" -noout -pubkey > "$n/new.pub" 2>/dev/null || { echo "FAIL the new content is not a certificate"; exit 1; };
cmp -s "$n/old.pub" "$n/new.pub" || { echo "FAIL the new certificate belongs to a different private key than the current one; nothing changed (renew it with the same key, or replace the key by hand)"; exit 1; };
openssl x509 -in "$n/new.pem" -noout -checkend 0 >/dev/null || { echo "FAIL the new certificate has expired; nothing changed"; exit 1; };
ns=$(openssl x509 -in "$n/new.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//'); ne=$(openssl x509 -in "$n/new.pem" -noout -enddate | cut -d= -f2);
nf=$(openssl x509 -in "$n/new.pem" -noout -fingerprint -sha256 | cut -d= -f2); oe=$(openssl x509 -in "$f" -noout -enddate | cut -d= -f2);
awk '/-----BEGIN CERTIFICATE-----/ {c++} c > 1' "$n/new.pem" > "$n/chain.pem";
if [ -s "$n/chain.pem" ]; then v=$(openssl verify -untrusted "$n/chain.pem" "$n/new.pem" 2>&1); else v=$(openssl verify "$n/new.pem" 2>&1); fi;
case $v in *": OK"*) echo "OK the new certificate verifies against this server's trusted CAs";; *) echo "WARN the new certificate does not verify against this server's trusted CAs: $(printf '%s' "$v" | tail -n 1)";; esac;
A=$(command -v apache2ctl || command -v apachectl);
tst() { case $sv in nginx) nginx -t;; apache) $A configtest;; postfix) postfix check;; *) true;; esac; };
rl() { case $sv in
nginx) if [ -d /run/systemd/system ]; then systemctl reload nginx; else nginx -s reload; fi;;
apache) if [ -d /run/systemd/system ]; then systemctl reload httpd 2>/dev/null || systemctl reload apache2; elif command -v apache2ctl >/dev/null 2>&1; then apache2ctl graceful; else httpd -k graceful; fi;;
postfix) postfix reload;; *) true;; esac; };
ts=$(date +%Y%m%d%H%M%S); b="$f.bak-$ts"; cp -p -- "$f" "$b" || exit 1; cat -- "$n/new.pem" > "$f";
if ! o=$(tst 2>&1); then cat -- "$b" > "$f"; rm -f -- "$b"; echo "FAIL $sv configuration test failed with the new certificate; previous file restored:"; echo "$o" | tail -n 3; exit 1; fi;
if ! o=$(rl 2>&1); then cat -- "$b" > "$f"; rl >/dev/null 2>&1; echo "FAIL $sv reload failed; previous certificate restored: $o"; exit 1; fi;
echo "OK $f renewed: $ns, expires $ne (was $oe); previous version $b${sv:+; $sv reloaded}";
printf 'REC\ttls\tname=%s\tsubject=%s\texpires=%s\tsha256=%s\taction=renewed\n' "$f" "$ns" "$ne" "$nf";
if [ "$pt" -gt 0 ]; then sleep 1;
sn=$(openssl x509 -in "$n/new.pem" -noout -text | grep -oE 'DNS:[^,[:space:]]+' | head -n 1 | cut -d: -f2);
sf=$(echo | openssl s_client -connect "127.0.0.1:$pt" ${sn:+-servername "$sn"} 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2);
if [ "$sf" = "$nf" ]; then echo "OK port $pt now serves the new certificate${sn:+ for $sn}";
elif [ -z "$sf" ]; then echo "WARN no TLS answer on port $pt"; exit 5;
else echo "WARN port $pt${sn:+ ($sn)} still serves another certificate (sha256 $sf): check which file that site uses"; exit 5; fi;
fi
''', 'file', 'service', 'port')

# ---------------------------------------------------------------------------
# Kernel settings (sysctl)
# ---------------------------------------------------------------------------

_SYSCTL_FILES = ('/etc/sysctl.d/*.conf /run/sysctl.d/*.conf /usr/local/lib/sysctl.d/*.conf /usr/lib/sysctl.d/*.conf '
                 '/lib/sysctl.d/*.conf /etc/sysctl.conf')

_SYSCTL_SHOW = _sh(r'''
N=$(printf '%s' <<names>> | tr ',' ' '); F="''' + _SYSCTL_FILES + r'''";
command -v sysctl >/dev/null 2>&1 || { echo "FAIL sysctl is not available"; exit 1; };
if [ -z "$N" ]; then echo "== settings found in the sysctl configuration files"; N=$(grep -hE '^[[:space:]]*-?[a-z][a-z0-9_./-]*[[:space:]]*=' $F 2>/dev/null | sed -E 's/[[:space:]]*=.*//; s/^[[:space:]]*-?//' | sort -u); fi;
[ -n "$N" ] || { echo "INFO no settings in the sysctl configuration files"; exit 0; };
for k in $N; do
case $k in */*|*..*) continue;; esac;
if v=$(sysctl -n -- "$k" 2>/dev/null); then v=$(echo $v); else v="(not available)"; fi;
e=$(printf '%s' "$k" | sed 's/[.]/[.\/]/g');
src=$(grep -lE "^[[:space:]]*-?$e[[:space:]]*=" $F 2>/dev/null | tr '\n' ' ');
echo "INFO $k = $v${src:+   (set in: $src)}";
printf 'REC\tsysctl\tname=%s\tvalue=%s\n' "$k" "$v";
done
''', 'names')

_SYSCTL_MANAGED = '/etc/sysctl.d/90-subnet-whisperer.conf'

_SYSCTL_SET = _sh(r'''
k=<<name>>; v=<<value>>; f=''' + _SYSCTL_MANAGED + r'''; F="''' + _SYSCTL_FILES + r'''";
''' + _BACKUP + r'''
[ -e "/proc/sys/$(printf '%s' "$k" | tr . /)" ] || { echo "FAIL $k does not exist on this kernel"; exit 1; };
old=$(echo $(sysctl -n "$k" 2>/dev/null));
if ! o=$(sysctl -w "$k=$v" 2>&1); then echo "FAIL could not set $k: $o (nothing changed; in a container most settings are read-only)"; exit 1; fi;
new=$(echo $(sysctl -n "$k" 2>/dev/null));
[ "$new" = "$(echo $v)" ] || echo "WARN the kernel reports $k = $new";
e=$(printf '%s' "$k" | sed 's/[.]/[.\/]/g');
mkdir -p /etc/sysctl.d; [ -e "$f" ] && cp -p -- "$f" "$bd/90-subnet-whisperer.conf.$ts"; t=$(mktemp) || exit 1;
{ if [ -f "$f" ]; then grep -vE "^[[:space:]]*-?$e[[:space:]]*=" "$f"; else echo "# Managed by Subnet Whisperer (sysctl_set, sysctl_unset)"; fi; echo "$k = $v"; } > "$t";
cat -- "$t" > "$f"; rm -f -- "$t"; chmod 644 "$f";
ov=$(for g in $F; do [ -f "$g" ] && [ "$g" != "$f" ] || continue; bn=$(basename "$g");
[ "$g" = /etc/sysctl.conf ] || [ "$(printf '%s\n%s\n' "$bn" 90-subnet-whisperer.conf | sort | tail -n 1)" = "$bn" ] || continue;
grep -qE "^[[:space:]]*-?$e[[:space:]]*=" "$g" && printf '%s ' "$g"; done);
[ -n "$ov" ] && echo "WARN $k is also set in ${ov% }, which is read after $f at boot and wins there";
echo "OK $k = $new (was $old); kept for reboots in $f";
printf 'REC\tsysctl\tname=%s\tvalue=%s\tprevious=%s\n' "$k" "$new" "$old"
''', 'name', 'value')

_SYSCTL_UNSET = _sh(r'''
k=<<name>>; f=''' + _SYSCTL_MANAGED + r''';
''' + _BACKUP + r'''
e=$(printf '%s' "$k" | sed 's/[.]/[.\/]/g');
if [ ! -f "$f" ] || ! grep -qE "^[[:space:]]*-?$e[[:space:]]*=" "$f"; then echo "OK $k is not set in $f"; exit 0; fi;
cp -p -- "$f" "$bd/90-subnet-whisperer.conf.$ts"; t=$(mktemp) || exit 1;
grep -vE "^[[:space:]]*-?$e[[:space:]]*=" "$f" > "$t"; cat -- "$t" > "$f"; rm -f -- "$t";
echo "OK $k removed from $f. The current value stays $(echo $(sysctl -n "$k" 2>/dev/null)) until the next reboot, then other files or the kernel default apply"
''', 'name')

# ---------------------------------------------------------------------------
# Log rotation
# ---------------------------------------------------------------------------

_LR_ERRORS = r'''
lre() { logrotate -d /etc/logrotate.conf 2>&1 | grep -iE '^error|error:' | grep -vc 'state file'; };
'''

_LOGROTATE_CONFIG = _sh(r'''
command -v logrotate >/dev/null 2>&1 || { echo "INFO logrotate is not installed"; exit 0; };
echo "== $(logrotate --version 2>&1 | head -n 1)";
if [ -d /run/systemd/system ] && systemctl list-unit-files logrotate.timer >/dev/null 2>&1; then echo "INFO logrotate.timer: $(systemctl is-active logrotate.timer 2>/dev/null)"; elif [ -x /etc/cron.daily/logrotate ]; then echo "INFO run daily by /etc/cron.daily/logrotate"; else echo "WARN no logrotate timer or daily cron job found"; fi;
echo "== global settings (/etc/logrotate.conf)"; awk '/\{/ {b = 1} !b && $1 != "include" && !/^[[:space:]]*(#|$)/ {print "    " $0} /\}/ {b = 0}' /etc/logrotate.conf;
echo "== /etc/logrotate.d (file: logs | settings)";
for f in /etc/logrotate.d/*; do [ -f "$f" ] || continue;
awk -v n="$(basename "$f")" '/^[[:space:]]*(postrotate|prerotate|firstaction|lastaction|preremove)/ {sc = 1; s = s " " $1; next} sc {if ($1 == "endscript") sc = 0; next}
!inb && /\{/ {h = h " " $0; sub(/\{.*/, "", h); inb = 1; s = ""; next} !inb && !/^[[:space:]]*(#|$)/ {h = h " " $0; next}
inb && /^[[:space:]]*\}/ {gsub(/[[:space:]]+/, " ", h); printf "    %s:%s |%s\n", n, h, s; h = ""; inb = 0; next}
inb && !/^[[:space:]]*(#|$)/ {$1 = $1; s = s " " $0}' "$f"; done;
echo "== logs over 100 MB under /var/log"; find /var/log -xdev -type f -size +100M 2>/dev/null | head -n 20 | while read -r x; do du -h "$x"; done;
e=$(logrotate -d /etc/logrotate.conf 2>&1 | grep -iE '^error|error:' | grep -v 'state file' | sort -u | head -n 10);
if [ -n "$e" ]; then echo "WARN errors in the configuration:"; echo "$e" | sed 's/^/    /'; else echo "OK configuration test (logrotate -d) shows no errors"; fi
''')

_LOGROTATE_SET = _sh(r'''
n=<<name>>; L=<<logs>>; fr=<<frequency>>; r=<<rotate>>; ms=<<max_size>>; cz=<<compress>>; ct=<<copytruncate>>;
''' + _BACKUP + _LR_ERRORS + r'''
command -v logrotate >/dev/null 2>&1 || { echo "FAIL logrotate is not installed"; exit 1; };
f="/etc/logrotate.d/$n";
if [ -e "$f" ] && ! grep -q '^# Managed by Subnet Whisperer' "$f"; then echo "FAIL $f exists and was not created by this action; change it with logrotate_tune"; exit 1; fi;
FL=$(echo /etc/logrotate.conf /etc/logrotate.d/*); set -f; for g in $L; do o=$(grep -lF -- "$g" $FL 2>/dev/null | grep -vx "$f" | tr '\n' ' ');
[ -n "$o" ] && { set +f; echo "FAIL $g is already rotated by $o"; exit 1; }; done; set +f;
t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT;
{ echo "# Managed by Subnet Whisperer (logrotate_set)"; echo "$L {"; echo "    $fr"; echo "    rotate $r"; [ -n "$ms" ] && echo "    maxsize $ms";
if [ "$cz" = yes ]; then echo "    compress"; echo "    delaycompress"; else echo "    nocompress"; fi; [ "$ct" = yes ] && echo "    copytruncate";
echo "    missingok"; echo "    notifempty"; echo "}"; } > "$t";
e0=$(lre); b=""; [ -e "$f" ] && { b="$bd/logrotate.$n.$ts"; cp -p -- "$f" "$b"; }; cat -- "$t" > "$f"; chmod 644 "$f";
e1=$(lre); x=$(logrotate -d "$f" 2>&1 | grep -iE '^error|error:' | grep -v 'state file' | head -n 3);
if [ "$e1" -gt "$e0" ] || [ -n "$x" ]; then if [ -n "$b" ]; then cat -- "$b" > "$f"; else rm -f -- "$f"; fi; echo "FAIL logrotate reports errors with the new file; change undone: $x"; exit 1; fi;
echo "OK $f: $L rotated $fr, $r kept${ms:+, or earlier above $ms}$([ "$cz" = yes ] && echo ', compressed')$([ "$ct" = yes ] && echo ', copy and truncate')";
sed 's/^/    /' "$f"
''', 'name', 'logs', 'frequency', 'rotate', 'max_size', 'compress', 'copytruncate')

_LOGROTATE_TUNE = _sh(r'''
n=<<file>>; r=<<rotate>>; fr=<<frequency>>; ms=<<max_size>>; cz=<<compress>>;
''' + _BACKUP + _LR_ERRORS + r'''
f="/etc/logrotate.d/$n"; [ -f "$f" ] || { echo "FAIL no such file: $f"; exit 1; };
t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT;
awk -v r="$r" -v fr="$fr" -v ms="$ms" -v cz="$cz" '
function ins() {if (r > 0 && !hr) print "    rotate " r; if (fr != "keep" && !hf) print "    " fr; if (ms != "" && !hm) print "    maxsize " ms; if (cz == "yes" && !hc) print "    compress"; if (cz == "no" && !hn) print "    nocompress"}
/^[[:space:]]*(postrotate|prerotate|firstaction|lastaction|preremove)/ {sc = 1}
sc {print; if ($1 == "endscript") sc = 0; next}
!inb && /\{[[:space:]]*$/ {inb = 1; hr = 0; hf = 0; hm = 0; hc = 0; hn = 0; print; next}
inb && /^[[:space:]]*\}/ {ins(); inb = 0; print; next}
inb && $1 == "rotate" && r > 0 {print "    rotate " r; hr = 1; next}
inb && $1 ~ /^(hourly|daily|weekly|monthly|yearly)$/ && fr != "keep" {if (!hf) print "    " fr; hf = 1; next}
inb && $1 == "maxsize" && ms != "" {print "    maxsize " ms; hm = 1; next}
inb && $1 == "compress" {if (cz == "no") next; hc = 1}
inb && $1 == "nocompress" {if (cz == "yes") next; hn = 1}
inb && $1 == "delaycompress" && cz == "no" {next}
{print}' "$f" > "$t";
if cmp -s "$t" "$f"; then echo "OK $f already has these settings"; exit 0; fi;
e0=$(lre); b="$bd/logrotate.$n.$ts"; cp -p -- "$f" "$b" || exit 1; cat -- "$t" > "$f";
e1=$(lre); x=$(logrotate -d "$f" 2>&1 | grep -iE '^error|error:' | grep -v 'state file' | head -n 3);
if [ "$e1" -gt "$e0" ] || [ -n "$x" ]; then cat -- "$b" > "$f"; echo "FAIL logrotate reports errors after the change; change undone: $x"; exit 1; fi;
echo "OK $f changed (backup $b):"; diff -u "$b" "$f" | tail -n +3 | grep -E '^[-+]' | sed 's/^/    /'
''', 'file', 'rotate', 'frequency', 'max_size', 'compress')

_LOGROTATE_RUN = _sh(r'''
n=<<file>>; f="/etc/logrotate.d/$n"; [ -f "$f" ] || { echo "FAIL no such file: $f"; exit 1; };
command -v logrotate >/dev/null 2>&1 || { echo "FAIL logrotate is not installed"; exit 1; };
c=$(mktemp) || exit 1; trap 'rm -f -- "$c"' EXIT;
{ awk '/\{/ {b = 1} !b && $1 != "include" {print} /\}/ {b = 0}' /etc/logrotate.conf; echo "include $f"; } > "$c";
d0=$(df -Pk /var/log | awk 'NR == 2 {print $4}');
o=$(logrotate -v -f "$c" 2>&1); printf '%s\n' "$o" | grep -E '^(rotating pattern|considering log|renaming|compressing|error|  log does not need)' | head -n 40;
d1=$(df -Pk /var/log | awk 'NR == 2 {print $4}'); fs="free space on /var/log: $((d0 / 1024)) MB -> $((d1 / 1024)) MB";
e=$(printf '%s\n' "$o" | grep -E '^error' | grep -v 'state file');
if [ -n "$e" ]; then echo "WARN logrotate reported errors; some logs were not rotated ($fs)";
printf '%s\n' "$e" | grep -q 'already exists' && echo "INFO the rotated file name already exists: with dateext (names ending in the date) a log can be rotated only once a day, unless dateformat includes the hour";
exit 1; fi;
echo "OK rotated the logs of $f now; $fs (compression of rotated files may follow at the next run)"
''', 'file')

# ---------------------------------------------------------------------------
# Login banners
# ---------------------------------------------------------------------------

_SSHD_BANNER = r'''
sb() { B=$(sshd -T 2>/dev/null | awk '$1 == "banner" {print $2}'); [ -n "$B" ] || B=$(sshd -T -C user=root,host=localhost,addr=127.0.0.1 2>/dev/null | awk '$1 == "banner" {print $2}'); };
'''

_BANNER_SHOW = _sh(_SSHD_BANNER + r'''
for f in /etc/issue /etc/issue.net /etc/motd; do
if [ -f "$f" ]; then h=$(sha256sum "$f" | cut -c1-16); echo "== $f ($(wc -c < "$f") bytes, sha256 $h)"; head -n 25 "$f" | cut -c1-200 | tr -d '\033';
else h=none; echo "== $f: none"; fi;
printf 'REC\tbanner\tname=%s\tsha256=%s\n' "$f" "$h";
done;
d=$(ls /etc/update-motd.d 2>/dev/null | tr '\n' ' '); [ -n "$d" ] && echo "INFO the message of the day is also built by /etc/update-motd.d: $d";
sb; case $B in ''|none) echo "INFO sshd shows no banner before login (Banner ${B:-unknown})";; *) echo "INFO sshd shows $B before login";; esac
''')

_BANNER_SET = _sh(r'''
w=<<target>>; t=$(mktemp) || exit 1; trap 'rm -f -- "$t"' EXIT; cat > "$t";
''' + _BACKUP + _SSHD_BANNER + r'''
[ -n "$(tail -c 1 "$t")" ] && echo >> "$t";
case $w in login) F="/etc/issue /etc/issue.net";; *) F="/etc/$w";; esac;
for f in $F; do
if [ -e "$f" ] && cmp -s "$t" "$f"; then echo "OK $f already has this text"; continue; fi;
k=""; [ -e "$f" ] && { k="$bd/$(basename "$f").$ts"; cp -p -- "$f" "$k"; };
cat -- "$t" > "$f" && chmod 644 "$f";
echo "OK $f updated ($(wc -l < "$f") lines)${k:+; previous version $k}";
printf 'REC\tbanner\tname=%s\tsha256=%s\n' "$f" "$(sha256sum "$f" | cut -c1-16)";
done;
if [ "$w" != motd ]; then sb; case $B in ''|none) echo "INFO sshd shows no banner before login. SSH users see /etc/issue.net only if sshd_config has 'Banner /etc/issue.net', which these actions cannot change (/etc/ssh/ is protected); /etc/issue is shown on the console";; *) echo "INFO sshd shows $B before login";; esac; fi
''', 'target')

_SYSCTL_NAME = (r'(?:net\.[a-z0-9_]+(?:\.[a-zA-Z0-9_-]+){1,4}|vm\.[a-z0-9_]+|'
                r'fs\.(?:file-max|nr_open|aio-max-nr|inotify\.max_[a-z_]+|protected_[a-z]+|suid_dumpable)|'
                r'kernel\.(?:pid_max|threads-max|shmmax|shmall|shmmni|sem|msgmax|msgmnb|msgmni|randomize_va_space|'
                r'dmesg_restrict|kptr_restrict|yama\.ptrace_scope|panic|panic_on_oops|sysrq|perf_event_paranoid|'
                r'unprivileged_bpf_disabled|numa_balancing|sched_autogroup_enabled))')
_LOG_GLOB = r'/(?:var/log|opt|srv|var/www)/(?!.*\.\.)(?!.*//)[A-Za-z0-9_.*-][A-Za-z0-9_.*/-]*'
_SIZE = r'(|[1-9][0-9]{0,5}[kMG]?)'

SYSTEM_ACTIONS = [
    dict(name='pkg_repo_config', title='Package repositories and proxy', category='Fleet configuration',
         use_sudo=True, command_template=_PKG_REPO_CONFIG,
         description='Package manager, repository definitions (apt, dnf/yum, zypper, apk), the hosts they '
                     'download from, and the package proxy. REC pkgrepo record: analyze_batches shows which '
                     'servers use which mirrors and proxy.'),
    dict(name='pkg_proxy_set', title='Set the package proxy', category='Fleet configuration', risk='write',
         use_sudo=True, timeout_seconds=300, command_template=_PKG_PROXY_SET,
         parameters=[{'name': 'proxy', 'type': 'pattern', 'allow_empty': True, 'default': '', 'max_length': 200,
                      'regex': r'(|https?://[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/?)',
                      'description': 'Proxy URL, e.g. http://proxy.corp.lan:3128 (no user or password). '
                                     'Empty: remove the proxy.'}],
         description='Set or remove the proxy apt (a file in /etc/apt/apt.conf.d/) or dnf/yum ([main] proxy=) '
                     'use to download packages. The package lists are refreshed before and after; if more '
                     'sources fail than before, the change is undone. Backup kept.'),
    dict(name='pkg_mirror_set', title='Move package repositories to another mirror', category='Fleet configuration',
         risk='write', use_sudo=True, timeout_seconds=300, command_template=_PKG_MIRROR_SET,
         parameters=[{'name': 'old_host', 'type': 'pattern', 'max_length': 253,
                      'regex': r'[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?',
                      'description': 'Host the repositories use now, e.g. deb.debian.org or mirror.centos.org'},
                     {'name': 'new_base', 'type': 'pattern', 'max_length': 253,
                      'regex': r'(?!.*\.\.)[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~-]+)*',
                      'description': 'New host, optionally with a path prefix, e.g. mirror.corp.lan or '
                                     'nexus.corp.lan:8081/repository/debian-proxy'}],
         description='Replace one repository host by another in every repository file (apt sources.list and '
                     'sources.list.d, yum/dnf baseurl lines, zypper, apk), keeping the scheme and the path. '
                     'Repositories that use mirrorlist/metalink are reported, not changed. The package lists '
                     'are refreshed before and after; if more sources fail than before, all files are '
                     'restored. Backups in /var/backups/subnet-whisperer/repos.<timestamp>/.'),
    dict(name='tls_cert_list', title='TLS certificates of services', category='Certificates', use_sudo=True,
         command_template=_TLS_LIST,
         description='Certificate files used by nginx, Apache, Postfix and HAProxy, and those in '
                     '/etc/ssl/certs and /etc/pki/tls/certs: subject, DNS names, issuer, expiry and days left '
                     '(FAIL expired, WARN within 30 days), SHA-256 fingerprint. Private keys are never read. '
                     'REC tls records: analyze_batches shows which hosts have which certificate.'),
    dict(name='tls_cert_install', title='Renew a TLS certificate', category='Certificates', risk='write',
         use_sudo=True, timeout_seconds=60, command_template=_TLS_INSTALL,
         parameters=[{'name': 'file', 'type': 'path',
                      'allowed_prefixes': ['/etc/ssl/certs/', '/etc/pki/tls/certs/', '/etc/nginx/', '/etc/apache2/',
                                           '/etc/httpd/', '/etc/postfix/', '/opt/', '/srv/'],
                      'name_pattern': r'[A-Za-z0-9][A-Za-z0-9_.-]*\.(?:crt|pem|cer)',
                      'description': 'The certificate file the service uses now (from tls_cert_list)'},
                     {'name': 'service', 'type': 'enum', 'values': ['nginx', 'apache', 'postfix', 'none'],
                      'description': 'Service to test and reload'},
                     {'name': 'port', 'type': 'int', 'min': 0, 'max': 65535, 'default': 443,
                      'description': 'Local port to check that the new certificate is served (0: skip)'},
                     {'name': 'content', 'type': 'text', 'max_length': 65536, 'check': 'certificate_chain',
                      'description': 'The new certificate, then its intermediate certificates, as PEM. No '
                                     'private key.'}],
         description='Replace a service certificate with a renewed one for the same private key (the usual '
                     'renewal from an internal CA or a CSR made with the existing key). Refused if the new '
                     'certificate is for a different key, has expired, or the file also holds a key. Checks the '
                     'chain against the server\'s trusted CAs, keeps <file>.bak-<timestamp>, tests the service '
                     'configuration and reloads it, restoring the old file if either fails. Then checks that '
                     'the port serves the new certificate (exit 5 if not). Private keys are never sent or read.'),
    dict(name='sysctl_show', title='Kernel settings (sysctl)', category='Fleet configuration', use_sudo=True,
         command_template=_SYSCTL_SHOW,
         parameters=[{'name': 'names', 'type': 'pattern', 'allow_empty': True, 'default': '', 'max_length': 256,
                      'regex': r'(|(?!.*\.\.)[a-z][a-z0-9_.-]{0,80}(?:[ ,][a-z][a-z0-9_.-]{0,80}){0,19})',
                      'description': 'Settings to show, e.g. vm.swappiness,net.core.somaxconn (empty: every '
                                     'setting found in the sysctl configuration files)'}],
         description='Current value of kernel settings and the configuration files that set them. REC sysctl '
                     'records: analyze_batches shows which hosts have which value.'),
    dict(name='sysctl_set', title='Change a kernel setting', category='Fleet configuration', risk='write',
         use_sudo=True, command_template=_SYSCTL_SET,
         parameters=[{'name': 'name', 'type': 'pattern', 'regex': _SYSCTL_NAME, 'max_length': 100,
                      'description': 'Setting: net.*, vm.*, a few fs.* (file-max, inotify, protected_*) and '
                                     'kernel.* tuning and hardening settings (pid_max, shm*, sem, msg*, '
                                     'randomize_va_space, dmesg_restrict, kptr_restrict, yama.ptrace_scope, '
                                     'panic, sysrq, ...)'},
                     {'name': 'value', 'type': 'pattern', 'max_length': 128,
                      'regex': r'[0-9A-Za-z_.:,-]{1,40}(?: [0-9A-Za-z_.:,-]{1,40}){0,7}',
                      'description': 'New value, e.g. 10 or "250 32000 100 128" for kernel.sem'}],
         description='Set a kernel setting now (sysctl -w) and keep it for reboots in '
                     '/etc/sysctl.d/90-subnet-whisperer.conf (backup kept). Nothing is saved if the kernel '
                     'refuses the value. Warns when a file read later at boot sets the same key. Settings that '
                     'can run programs or cannot be undone (kernel.core_pattern, kernel.modprobe, '
                     'kernel.modules_disabled, ...) are not accepted. Note that net.ipv4.ip_forward and similar '
                     'routing settings change what the server forwards.'),
    dict(name='sysctl_unset', title='Stop keeping a kernel setting', category='Fleet configuration', risk='write',
         use_sudo=True, command_template=_SYSCTL_UNSET,
         parameters=[{'name': 'name', 'type': 'pattern', 'regex': _SYSCTL_NAME, 'max_length': 100,
                      'description': 'Setting to remove from /etc/sysctl.d/90-subnet-whisperer.conf'}],
         description='Remove a setting saved by sysctl_set (backup kept). The running value stays until the '
                     'next reboot.'),
    dict(name='logrotate_config', title='Log rotation', category='Logs', use_sudo=True,
         command_template=_LOGROTATE_CONFIG,
         description='How logs are rotated: logrotate timer or cron job, global settings, every file in '
                     '/etc/logrotate.d with its logs and settings, logs over 100 MB under /var/log, and errors '
                     'from a configuration test (logrotate -d).'),
    dict(name='logrotate_set', title='Rotate an application\'s logs', category='Logs', risk='write',
         use_sudo=True, command_template=_LOGROTATE_SET,
         parameters=[{'name': 'name', 'type': 'pattern', 'regex': r'[a-z0-9][a-z0-9_-]{0,40}',
                      'description': 'File name in /etc/logrotate.d, e.g. myapp'},
                     {'name': 'logs', 'type': 'pattern', 'max_length': 256,
                      'regex': rf'{_LOG_GLOB}(?: {_LOG_GLOB}){{0,4}}',
                      'description': 'Log files or patterns under /var/log/, /opt/, /srv/ or /var/www/, e.g. '
                                     '/var/log/myapp/*.log (up to 5, separated by spaces)'},
                     {'name': 'frequency', 'type': 'enum', 'values': ['daily', 'weekly', 'monthly'],
                      'default': 'daily', 'description': 'How often'},
                     {'name': 'rotate', 'type': 'int', 'min': 1, 'max': 3650, 'default': 14,
                      'description': 'Rotated files to keep'},
                     {'name': 'max_size', 'type': 'pattern', 'regex': _SIZE, 'allow_empty': True, 'default': '',
                      'max_length': 8, 'description': 'Also rotate when bigger than this, e.g. 500M (empty: no)'},
                     {'name': 'compress', 'type': 'enum', 'values': ['yes', 'no'], 'default': 'yes',
                      'description': 'Compress rotated files'},
                     {'name': 'copytruncate', 'type': 'enum', 'values': ['yes', 'no'], 'default': 'yes',
                      'description': 'Copy and truncate (for programs that keep the log file open)'}],
         description='Create a logrotate file for an application\'s logs, from settings (no scripts, so nothing '
                     'runs as root). Refused if the logs are already rotated by another file, or if a file of '
                     'that name exists that this action did not create. Checked with logrotate -d and removed '
                     'if it adds errors.'),
    dict(name='logrotate_tune', title='Change how long logs are kept', category='Logs', risk='write',
         use_sudo=True, command_template=_LOGROTATE_TUNE,
         parameters=[{'name': 'file', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,60}',
                      'description': 'File in /etc/logrotate.d, e.g. nginx or rsyslog'},
                     {'name': 'rotate', 'type': 'int', 'min': 0, 'max': 3650, 'default': 0,
                      'description': 'Rotated files to keep (0: unchanged)'},
                     {'name': 'frequency', 'type': 'enum', 'values': ['keep', 'daily', 'weekly', 'monthly'],
                      'default': 'keep', 'description': 'How often (keep: unchanged)'},
                     {'name': 'max_size', 'type': 'pattern', 'regex': _SIZE, 'allow_empty': True, 'default': '',
                      'max_length': 8, 'description': 'Rotate when bigger than this, e.g. 200M (empty: unchanged)'},
                     {'name': 'compress', 'type': 'enum', 'values': ['keep', 'yes', 'no'], 'default': 'keep',
                      'description': 'Compress rotated files (keep: unchanged)'}],
         description='Change rotate, frequency, maxsize and compression in every block of an existing '
                     '/etc/logrotate.d file. Scripts (postrotate, ...) are kept as they are. Backup kept, '
                     'checked with logrotate -d, undone if it adds errors; prints the changed lines.'),
    dict(name='logrotate_run', title='Rotate logs now', category='Logs', risk='write', use_sudo=True,
         timeout_seconds=300, command_template=_LOGROTATE_RUN,
         parameters=[{'name': 'file', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,60}',
                      'description': 'File in /etc/logrotate.d whose logs to rotate now'}],
         description='Force the rotation of the logs of one /etc/logrotate.d file now (with the global '
                     'settings), for example when a disk is filling up, and show the free space on /var/log '
                     'before and after.'),
    dict(name='banner_show', title='Login banners', category='Fleet configuration', use_sudo=True,
         command_template=_BANNER_SHOW,
         description='/etc/issue (console), /etc/issue.net (network logins), /etc/motd (after login), dynamic '
                     'motd scripts, and the banner sshd shows before login. REC banner records with a hash: '
                     'analyze_batches shows which hosts have which text.'),
    dict(name='banner_set', title='Set a login banner', category='Fleet configuration', risk='write',
         use_sudo=True, command_template=_BANNER_SET,
         parameters=[{'name': 'target', 'type': 'enum', 'values': ['login', 'issue', 'issue.net', 'motd'],
                      'description': 'login: /etc/issue and /etc/issue.net (before login); motd: after login'},
                     {'name': 'content', 'type': 'text', 'max_length': 8192, 'check': 'banner',
                      'description': 'The banner text, e.g. a legal notice. Plain text only.'}],
         description='Write the pre-login banner (/etc/issue, /etc/issue.net) or the message of the day '
                     '(/etc/motd), keeping a backup. Says whether sshd shows a banner: sshd_config is under '
                     'the protected /etc/ssh/, so turning the SSH banner on is left to an administrator.'),
]

OPS_ACTIONS = NGINX_ACTIONS + AGENT_ACTIONS + DEFENDER_ACTIONS + FLEET_ACTIONS + SYSTEM_ACTIONS
