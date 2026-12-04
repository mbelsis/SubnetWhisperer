"""
Starter actions for troubleshooting, hardening checks of critical services, and
more incident investigation.

Troubleshooting: connectivity (DNS, route, TCP, TLS) and HTTP checks from the
server itself, kernel errors, what uses CPU, memory, disk and I/O, why a service
fails, and network counters.

Security audit (read-only, OK/WARN/FAIL/INFO lines): nginx and Apache hardening,
TLS protocols and ciphers actually accepted on every listening port, the Docker
daemon and containers, databases and caches (MySQL/MariaDB, PostgreSQL, Redis,
MongoDB, Elasticsearch, Memcached), and permissions of system files.

Incident investigation: attacks in web server access logs, cryptominers, one
process in depth, and preserving volatile evidence before anything is cleaned up.

Scripts are written as readable shell and joined by ops_actions._sh().
"""
from ops_actions import _HOST_OR_IP, _sh

# ---------------------------------------------------------------------------
# Troubleshooting
# ---------------------------------------------------------------------------

_NET_CHECK = _sh(r'''
H=<<target>>; P=<<port>>; T=<<tls>>;
if printf '%s' "$H" | grep -qE '^[0-9.]+$|:'; then A=$H;
else A=$(getent ahosts "$H" 2>/dev/null | awk '{print $1}' | awk '!s[$0]++' | head -n 4 | tr '\n' ' ');
if [ -n "$A" ]; then echo "OK $H resolves to $A"; else echo "FAIL $H does not resolve (DNS servers: $(awk '$1 == "nameserver" {printf "%s ", $2}' /etc/resolv.conf))"; exit 1; fi; fi;
ip=${A%% *};
r=$(ip route get "$ip" 2>/dev/null | head -n 1 | sed 's/ uid .*//; s/ cache.*//'); echo "INFO route: ${r:-unknown}";
t0=$(date +%s%N 2>/dev/null);
if command -v bash >/dev/null 2>&1; then o=$(timeout 6 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$ip" "$P" 2>&1); rc=$?;
else o=$(timeout 6 nc -z -w 5 "$ip" "$P" 2>&1); rc=$?; fi;
t1=$(date +%s%N 2>/dev/null); ms=""; case "$t0$t1" in *N*|'') ;; *) ms=" in $(( (t1 - t0) / 1000000 )) ms";; esac;
if [ "$rc" -eq 0 ]; then echo "OK TCP connection to $ip:$P$ms";
elif [ "$rc" -eq 124 ]; then echo "FAIL no answer from $ip:$P within 6 s: a firewall drops the traffic, or the host is down"; exit 1;
else case $o in *efused*) echo "FAIL connection refused by $ip:$P: nothing listens on that port, or a firewall rejects it";;
*nreachable*) echo "FAIL $ip is unreachable from this server (no route)";;
*) echo "FAIL cannot connect to $ip:$P: $(echo $o | cut -c1-200)";; esac; exit 1; fi;
[ "$T" = auto ] && case $P in 443|465|636|853|993|995|5986|6443|8443|9443) T=yes;; *) T=no;; esac;
[ "$T" = yes ] || exit 0;
command -v openssl >/dev/null 2>&1 || { echo "INFO openssl is not installed: TLS not checked"; exit 0; };
o=$(echo | timeout 10 openssl s_client -connect "$ip:$P" -servername "$H" 2>&1);
c=$(printf '%s\n' "$o" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p');
[ -n "$c" ] || { echo "FAIL no TLS handshake on $ip:$P: $(printf '%s\n' "$o" | grep -iE 'error|alert' | head -n 1 | cut -c1-200)"; exit 1; };
pr=$(printf '%s\n' "$o" | sed -n 's/^ *Protocol *: *//p; s/^New, \(TLSv[0-9.]*\),.*/\1/p' | head -n 1);
echo "OK TLS ${pr:-handshake}: $(printf '%s\n' "$c" | openssl x509 -noout -subject -nameopt RFC2253 | sed 's/^subject=//'), issuer $(printf '%s\n' "$c" | openssl x509 -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//'), expires $(printf '%s\n' "$c" | openssl x509 -noout -enddate | cut -d= -f2)";
printf '%s\n' "$c" | openssl x509 -noout -checkend 0 >/dev/null || echo "FAIL the certificate has expired";
if printf '%s' "$H" | grep -qE '^[0-9.]+$|:'; then m=$(printf '%s\n' "$c" | openssl x509 -noout -checkip "$H" 2>/dev/null); else m=$(printf '%s\n' "$c" | openssl x509 -noout -checkhost "$H" 2>/dev/null); fi;
case $m in *'does match'*) echo "OK the certificate is issued for $H";; *) echo "WARN the certificate is not issued for $H";; esac;
v=$(printf '%s\n' "$o" | sed -n 's/^ *Verify return code: //p' | tail -n 1);
case $v in '0 (ok)') echo "OK certificate chain trusted by this server";; *) echo "WARN certificate chain not trusted by this server: $v";; esac
''', 'target', 'port', 'tls')

_HTTP_CHECK = _sh(r'''
U=<<url>>;
if ! command -v curl >/dev/null 2>&1; then command -v wget >/dev/null 2>&1 || { echo "FAIL neither curl nor wget is installed"; exit 1; };
t0=$(date +%s); o=$(wget -S -O /dev/null --timeout=20 --tries=1 --max-redirect=5 --no-check-certificate "$U" 2>&1); rc=$?; t1=$(date +%s);
c=$(echo "$o" | awk '/^  HTTP\// {c = $2} END {print c}');
[ -n "$c" ] || { echo "FAIL $U: $(echo "$o" | grep -iE 'failed|error|unable' | head -n 1)"; exit 1; };
case $c in 2*|3*) l=OK;; 4*) l=WARN;; *) l=FAIL;; esac; echo "$l HTTP $c in about $((t1 - t0)) s (wget; install curl for timings)"; [ "$l" = FAIL ] && exit 1; exit 0; fi;
e=$(mktemp) || exit 1; trap 'rm -f -- "$e"' EXIT;
w='%{http_code} %{num_redirects} %{remote_ip} %{time_namelookup} %{time_connect} %{time_appconnect} %{time_starttransfer} %{time_total} %{size_download} %{url_effective}';
o=$(curl -sS -o /dev/null --max-time 20 -L --max-redirs 5 -w "$w" "$U" 2>"$e"); rc=$?;
if [ "$rc" = 60 ] || [ "$rc" = 51 ] || [ "$rc" = 35 ]; then echo "WARN TLS problem: $(sed 's/^curl: ([0-9]*) //' "$e" | head -n 1); repeated without certificate verification";
o=$(curl -ksS -o /dev/null --max-time 20 -L --max-redirs 5 -w "$w" "$U" 2>"$e"); rc=$?; fi;
[ "$rc" -eq 0 ] || { echo "FAIL $U: $(sed 's/^curl: ([0-9]*) //' "$e" | head -n 1)"; exit 1; };
set -- $o; c=$1;
case $c in 2*|3*) l=OK;; 4*) l=WARN;; *) l=FAIL;; esac;
echo "$l HTTP $c from $3 in ${8}s (DNS ${4}s, connect ${5}s, TLS ${6}s, first byte ${7}s), $9 bytes";
[ "$2" != 0 ] && echo "INFO followed $2 redirects to ${10}";
awk -v t="$8" 'BEGIN {if (t > 5) print "WARN slow: over 5 seconds"; else if (t > 1) print "INFO over 1 second"}';
[ "$l" = FAIL ] && exit 1; true
''', 'url')

_KERNEL_ERRORS = _sh(r'''
h=<<hours>>;
if command -v journalctl >/dev/null 2>&1 && journalctl -k -q -n 1 >/dev/null 2>&1 && [ -n "$(journalctl -k -q -n 1 2>/dev/null)" ]; then
K=$(journalctl -k -q --no-pager --since "$h hours ago" -o short-iso 2>/dev/null); echo "== kernel log of the last $h hours (journal)";
else K=$(dmesg -T 2>/dev/null || dmesg 2>/dev/null); echo "== kernel messages since boot (dmesg)"; fi;
[ -n "$K" ] || { echo "INFO the kernel log is empty or not readable here (in a container it usually is not)"; exit 0; };
ck() { n=$(printf '%s\n' "$K" | grep -ciE "$3"); if [ "$n" -gt 0 ]; then echo "$1 $2: $n lines"; printf '%s\n' "$K" | grep -iE "$3" | tail -n 3 | cut -c1-220 | sed 's/^/    /'; printf 'REC\tkernel_event\tkind=%s\tcount=%s\n' "$2" "$n"; else echo "OK $2: none"; fi; };
ck WARN "out of memory (programs killed)" 'Out of memory|oom-kill|oom_reaper|Killed process';
o=$(printf '%s\n' "$K" | grep -oE 'Killed process [0-9]+ \([^)]+\)' | sed 's/.*(\(.*\))/\1/' | sort | uniq -c | sort -rn | head -n 5 | awk '{printf "%s (%s times) ", $2, $1}'); [ -n "$o" ] && echo "    killed: $o";
ck FAIL "disk I/O errors" 'I/O error|blk_update_request|Buffer I/O error|critical medium error|ata[0-9.]+: (failed command|exception)|nvme.*(timeout|reset)|SCSI error|end_request';
ck FAIL "filesystem errors" 'EXT4-fs error|EXT4-fs warning|XFS .*([Ee]rror|[Cc]orrupt)|BTRFS (error|warning)|Remounting filesystem read-only|journal commit I/O error';
ck FAIL "hardware errors" 'Machine check|mce: \[Hardware Error\]|EDAC .*(CE|UE|error)|Hardware Error|temperature above threshold|Package temperature';
ck WARN "hangs and lockups" 'blocked for more than|hung_task|soft lockup|hard LOCKUP|self-detected stall|watchdog: BUG';
ck WARN "kernel bugs" 'BUG:|Oops|kernel panic|WARNING: CPU|general protection fault';
ck WARN "program crashes (segfaults)" 'segfault at|traps:.*(trap|error)';
ck WARN "network" 'NIC Link is Down|Link is Down|nf_conntrack: table full|TX timeout|transmit queue [0-9]+ timed out|neighbour table overflow';
true
''', 'hours')

_RESOURCE_HOGS = _sh(r'''
nc=$(nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo); read l1 l5 l15 rest < /proc/loadavg;
echo "== load $l1 $l5 $l15 (1, 5, 15 minutes) on $nc CPUs";
awk -v l="$l5" -v n="$nc" 'BEGIN {if (l > n * 2) print "FAIL load is over twice the number of CPUs"; else if (l > n) print "WARN load is above the number of CPUs"; else print "OK load is below the number of CPUs"}';
if command -v vmstat >/dev/null 2>&1; then vmstat 1 3 | tail -n 1 | awk '{printf "INFO CPU: %s%% user, %s%% system, %s%% idle, %s%% waiting for disk; %s runnable, %s blocked on I/O; swap in/out %s/%s KB/s\n", $13, $14, $15, $16, $1, $2, $7, $8; if ($16 > 20) print "WARN high I/O wait: the disks are the bottleneck"; if ($7 + $8 > 100) print "WARN the server is swapping"; if ($14 > 40) print "WARN high system CPU time"}'; fi;
free -m 2>/dev/null | awk '/^Mem:/ {printf "INFO memory: %s MB used of %s, %s MB available\n", $3, $2, $NF; if ($NF < $2 / 10) print "WARN less than 10 percent of memory is available"} /^Swap:/ && $2 > 0 {printf "INFO swap: %s MB used of %s\n", $3, $2; if ($3 > $2 / 2) print "WARN more than half of swap is used"}';
echo "== top CPU (pid, user, cpu%, mem%, memory MB, running for, program)";
ps -eo pid,user,pcpu,pmem,rss,etime,comm --sort=-pcpu 2>/dev/null | head -n 11 | awk 'NR == 1 {next} {printf "  %7s %-10s %5s %5s %8.0f %12s %s\n", $1, $2, $3, $4, $5 / 1024, $6, $7}' || top -b -n 1 | head -n 20;
echo "== top memory";
ps -eo pid,user,pcpu,pmem,rss,etime,comm --sort=-rss 2>/dev/null | head -n 8 | awk 'NR == 1 {next} {printf "  %7s %-10s %5s %5s %8.0f %12s %s\n", $1, $2, $3, $4, $5 / 1024, $6, $7}';
z=$(ps -eo stat,ppid,pid,comm 2>/dev/null | awk '$1 ~ /^Z/' | wc -l); [ "$z" -gt 0 ] && { echo "WARN $z zombie processes; their parents:"; ps -eo stat,ppid 2>/dev/null | awk '$1 ~ /^Z/ {print $2}' | sort | uniq -c | sort -rn | head -n 3 | while read n pp; do echo "    $n under pid $pp ($(cat /proc/$pp/comm 2>/dev/null))"; done; };
d=$(ps -eo stat,pid,comm,wchan 2>/dev/null | awk '$1 ~ /^D/' | head -n 5); [ -n "$d" ] && { echo "WARN processes blocked in the kernel (usually waiting for disk or NFS):"; echo "$d" | sed 's/^/    /'; };
awk '{printf "INFO open files (whole system): %s of %s allowed\n", $1, $3}' /proc/sys/fs/file-nr;
echo "== most open files per process";
for x in /proc/[0-9]*/fd; do echo "$(ls "$x" 2>/dev/null | wc -l) ${x%/fd}"; done | sort -rn | head -n 5 | while read n p; do q=${p#/proc/}; l=$(awk '$1 == "Max" && $2 == "open" {print $4}' "$p/limits" 2>/dev/null); echo "  $n of ${l:-?} pid $q ($(cat "$p/comm" 2>/dev/null))"; [ -n "$l" ] && [ "$l" != unlimited ] && [ "$n" -gt $((l * 8 / 10)) ] && echo "  WARN pid $q is close to its open-file limit"; done;
np=$(ls -d /proc/[0-9]* | wc -l); pm=$(cat /proc/sys/kernel/pid_max); echo "INFO $np processes (pid_max $pm)";
true
''')

_DIR = r'(?!.*\.\.)(?!/var/lib/docker)/(?:var|opt|srv|home|tmp|data|usr|mnt)(?:/[A-Za-z0-9_-][A-Za-z0-9._-]*){0,8}'

_DISK_HOGS = _sh(r'''
D=<<path>>; m=<<min_size_mb>>; [ -d "$D" ] || { echo "FAIL $D is not a folder"; exit 1; };
[ "$(readlink -f -- "$D")" = "$D" ] || { echo "FAIL $D is a link to $(readlink -f -- "$D"): give the real folder"; exit 1; };
df -hP "$D" | awk 'NR == 2 {printf "== %s: %s used of %s (%s), %s free, mounted on %s\n", $1, $3, $2, $5, $4, $6}';
df -iP "$D" | awk 'NR == 2 && $5 + 0 > 90 {print "WARN " $5 " of inodes used: too many small files"}';
echo "== largest folders (2 levels, this filesystem only)";
du -xk -d 2 "$D" 2>/dev/null | sort -rn | head -n 15 | awk '{printf "  %9.1f MB  %s\n", $1 / 1024, $2}';
echo "== files over $m MB";
find "$D" -xdev -type f -size +"$m"M -printf '%s %TY-%Tm-%Td %p\n' 2>/dev/null | sort -rn | head -n 15 | awk '{s = $1; $1 = ""; printf "  %9.1f MB %s\n", s / 1048576, $0}';
echo "== deleted files still held open (the space comes back only when the program closes them or restarts)";
for f in /proc/[0-9]*/fd/*; do l=$(readlink "$f" 2>/dev/null) || continue;
case $l in /memfd:*) ;; *' (deleted)') p=${f#/proc/}; p=${p%%/*}; s=$(stat -L -c %s "$f" 2>/dev/null); echo "${s:-0} $p $(cat /proc/$p/comm 2>/dev/null) ${l% (deleted)}";; esac;
done | sort -rn | awk '$1 > 1048576' | head -n 10 | awk '{printf "  WARN %9.1f MB held by pid %s (%s): %s\n", $1 / 1048576, $2, $3, $4}';
true
''', 'path', 'min_size_mb')

_SERVICE_DIAGNOSE = _sh(r'''
S=<<service>>; u="";
if [ -d /run/systemd/system ]; then
u=$S; case $u in *.*) ;; *) u=$u.service;; esac;
if ! systemctl cat "$u" >/dev/null 2>&1; then echo "FAIL no unit $u"; systemctl list-units --all --no-legend --plain "*$S*" 2>/dev/null | head -n 5 | awk '{print "    similar: " $1}'; exit 1; fi;
st=$(systemctl is-active "$u"); en=$(systemctl is-enabled "$u" 2>/dev/null);
if [ "$st" = active ]; then echo "OK $u is active (enabled: $en)"; else echo "FAIL $u is $st (enabled: $en)"; fi;
systemctl show "$u" -p Description -p SubState -p Result -p MainPID -p ExecMainStatus -p ExecMainStartTimestamp -p NRestarts -p FragmentPath -p DropInPaths -p MemoryCurrent -p TasksCurrent 2>/dev/null | grep -v '=$' | sed 's/^/    /';
n=$(systemctl show "$u" -p NRestarts 2>/dev/null | cut -d= -f2); [ "${n:-0}" -gt 3 ] 2>/dev/null && echo "WARN restarted $n times since it was started: it keeps crashing";
cg=$(systemctl show "$u" -p ControlGroup 2>/dev/null | cut -d= -f2); P=""; [ -n "$cg" ] && P=$(cat "/sys/fs/cgroup$cg/cgroup.procs" /sys/fs/cgroup/*"$cg"/cgroup.procs 2>/dev/null | sort -u | tr '\n' ' ');
if [ -n "$P" ]; then echo "== ports of its processes"; for p in $P; do ss -Htlnup 2>/dev/null | grep "pid=$p," | awk '{print "    " $1 " " $5}'; done | sort -u; fi;
systemctl list-dependencies --plain --no-legend "$u" 2>/dev/null | sed 1d | awk '{print $NF}' | while read d; do systemctl is-failed -q "$d" 2>/dev/null && echo "WARN dependency $d has failed"; done;
e=$(journalctl -u "$u" -p err -q --no-pager --since "24 hours ago" 2>/dev/null | wc -l); [ "$e" -gt 0 ] && echo "WARN $e error lines in its log in the last 24 hours";
else
echo "INFO no systemd: status from the init script"; (service "$S" status || rc-service "$S" status) 2>&1 | tail -n 10 | sed 's/^/    /';
fi;
case $S in
nginx*) t=$(nginx -t 2>&1);;
apache2*|httpd*) t=$( (apache2ctl -t || apachectl -t || httpd -t) 2>&1);;
haproxy*) t=$(haproxy -c -f /etc/haproxy/haproxy.cfg 2>&1);;
postfix*) t=$(postfix check 2>&1 && echo "postfix check: ok");;
ssh|sshd*) t=$(sshd -t 2>&1 && echo "sshd -t: ok");;
named*|bind9*) t=$(named-checkconf 2>&1 && echo "named-checkconf: ok");;
php*-fpm*) t=$( (php-fpm -t || "$(ls /usr/sbin/php-fpm* 2>/dev/null | head -n 1)" -t) 2>&1);;
docker*) t=$(dockerd --validate 2>&1);;
*) t="";;
esac;
[ -n "$t" ] && { echo "== configuration test"; echo "$t" | tail -n 5 | sed 's/^/    /'; };
[ -n "$u" ] && { echo "== last log lines"; journalctl -u "$u" -n 20 -q --no-pager -o short-iso 2>/dev/null | cut -c1-200 | sed 's/^/    /'; }; true
''', 'service')

_NETWORK_HEALTH = _sh(r'''
echo "== interfaces"; ip -br addr 2>/dev/null | sed 's/^/    /' || ip addr;
ip -o link 2>/dev/null | awk '/NO-CARRIER/ && /[<,]UP[,>]/ {i = $2; sub(/:$/, "", i); print "WARN " i " is switched on but has no link (cable, switch port or virtual NIC disconnected)"}';
ip -s link 2>/dev/null | awk '/^[0-9]+:/ {i = $2; sub(/:$/, "", i); sub(/@.*/, "", i)} /RX:/ {getline; rxe = $3; rxd = $4} /TX:/ {getline; txe = $3; txd = $4; if (rxe + txe > 0) printf "WARN %s: %s receive and %s transmit errors (cable, duplex or driver)\n", i, rxe, txe; if (rxd + txd > 1000) printf "INFO %s: %s receive and %s transmit packets dropped\n", i, rxd, txd}';
gw=$(ip route show default 2>/dev/null | awk '/default/ {print $3; exit}');
if [ -z "$gw" ]; then echo "WARN no default route"; elif ping -c 2 -W 2 "$gw" >/dev/null 2>&1; then echo "OK default gateway $gw answers"; else echo "INFO default gateway $gw does not answer ping (it may block ping)"; fi;
if [ -r /proc/sys/net/netfilter/nf_conntrack_count ]; then c=$(cat /proc/sys/net/netfilter/nf_conntrack_count); x=$(cat /proc/sys/net/netfilter/nf_conntrack_max);
if [ $((c * 100)) -gt $((x * 80)) ]; then echo "FAIL connection tracking table $c of $x: new connections will be dropped when it is full"; else echo "OK connection tracking table $c of $x"; fi; fi;
echo "== sockets"; ss -s 2>/dev/null | sed -n '1,2p' | sed 's/^/    /';
tw=$(ss -Htan state time-wait 2>/dev/null | wc -l); es=$(ss -Htan state established 2>/dev/null | wc -l); echo "INFO $es established TCP connections, $tw in TIME-WAIT; local port range $(cat /proc/sys/net/ipv4/ip_local_port_range | tr '\t' '-')";
awk '/^TcpExt:/ {if (!h) {for (i = 2; i <= NF; i++) k[i] = $i; h = 1} else for (i = 2; i <= NF; i++) if (k[i] == "ListenOverflows" || k[i] == "ListenDrops") {if ($i > 0) printf "WARN %s %s since boot: a program does not accept connections fast enough (backlog full)\n", k[i], $i}}' /proc/net/netstat 2>/dev/null;
awk '/^Tcp:/ {if (!h) {for (i = 2; i <= NF; i++) k[$i] = i; h = 1} else {o = $k["OutSegs"]; r = $k["RetransSegs"]; if (o > 10000) {p = r * 100 / o; printf "%s TCP retransmissions %.2f%% of sent segments since boot\n", (p > 2 ? "WARN" : "OK"), p}}}' /proc/net/snmp 2>/dev/null;
echo "== DNS servers: $(awk '$1 == "nameserver" {printf "%s ", $2}' /etc/resolv.conf)";
true
''')

# ---------------------------------------------------------------------------
# Security audit: critical services
# ---------------------------------------------------------------------------

_COUNT = r'''
nf=0; nw=0; ok() { echo "OK $*"; }; warn() { echo "WARN $*"; nw=$((nw + 1)); }; fail() { echo "FAIL $*"; nf=$((nf + 1)); };
'''

# Weak ciphers named positively (not after "!" or "-")
_WEAK_CIPHERS = r'(^|[:[:space:]+])(RC4|DES|3DES|MD5|NULL|EXPORT|EXP|aNULL|eNULL|ADH|AECDH|PSK|SEED|IDEA)([:[:space:]-]|$)'

_SECURITY_NGINX = _sh(_COUNT + r'''
command -v nginx >/dev/null 2>&1 || { echo "INFO nginx is not installed"; exit 0; };
C=$(mktemp) || exit 1; trap 'rm -f -- "$C"' EXIT; nginx -T 2>/dev/null | sed 's/#.*//' > "$C";
grep -q '[a-z]' "$C" || { echo "FAIL nginx -T failed: $(nginx -t 2>&1 | tail -n 1)"; exit 1; };
echo "== $(nginx -v 2>&1)";
has() { grep -qE "$1" "$C"; };
if has '^[[:space:]]*server_tokens[[:space:]]+off'; then ok "server_tokens off: the version is hidden"; else warn "server_tokens is not off: the nginx version is shown in error pages and the Server header"; fi;
u=$(awk '$1 == "user" {gsub(/;/, ""); print $2; exit}' "$C"); w=$(ps -o user= -C nginx 2>/dev/null | sort -u | tr '\n' ' ');
if [ "$u" = root ]; then fail "worker processes run as root (user root)"; else ok "worker processes run as ${u:-the default user} (processes: $w)"; fi;
if has 'ssl_certificate[[:space:]]'; then
P=$(grep -E '^[[:space:]]*ssl_protocols' "$C" | sed 's/^[[:space:]]*ssl_protocols//; s/;//' | sort -u | tr '\n' ' ');
if [ -z "$P" ]; then warn "ssl_protocols is not set: nginx before 1.23.4 then also accepts TLS 1.0 and 1.1";
elif echo "$P" | grep -qE 'SSLv[23]|TLSv1([^.]|$)|TLSv1\.1'; then fail "old TLS versions enabled: $P"; else ok "TLS versions: $P"; fi;
Ci=$(grep -E '^[[:space:]]*ssl_ciphers' "$C" | sed 's/^[[:space:]]*ssl_ciphers//; s/[;"]//g' | sort -u | tr '\n' ' ');
if echo "$Ci" | grep -qiE ''' + "'" + _WEAK_CIPHERS + "'" + r'''; then fail "weak ciphers enabled: $Ci"; else ok "no weak ciphers named in ssl_ciphers"; fi;
if has 'add_header[[:space:]]+Strict-Transport-Security'; then ok "HSTS header set"; else warn "no Strict-Transport-Security (HSTS) header on HTTPS sites"; fi;
for k in $(grep -E '^[[:space:]]*ssl_certificate_key' "$C" | awk '{gsub(/[;"]/, "", $2); print $2}' | sort -u); do
case $k in *'$'*|data:*) continue;; esac; [ -f "$k" ] || continue;
pm=$(stat -L -c '%a %U' "$k"); case ${pm%% *} in *[1-7]) fail "private key $k is readable by all users ($pm)";; *) ok "private key $k permissions $pm";; esac; done;
else echo "INFO no HTTPS server configured"; fi;
m=""; for h in X-Frame-Options X-Content-Type-Options Content-Security-Policy; do has "add_header[[:space:]]+$h" || m="$m $h"; done; [ -n "$m" ] && echo "INFO security headers not set:$m (they protect browsers against clickjacking, MIME sniffing and injected scripts)";
a=$(grep -cE '^[[:space:]]*autoindex[[:space:]]+on' "$C"); [ "$a" -gt 0 ] && warn "autoindex on in $a places: folder listings are public";
has 'location[^{]*/\\\.' || warn "no location blocks hidden files (.git, .env, .htpasswd): add location ~ /\. { deny all; }";
has 'stub_status' && echo "INFO stub_status is enabled: check it is limited with allow/deny";
has 'limit_req_zone|limit_conn_zone' && ok "request or connection rate limiting configured" || echo "INFO no rate limiting (limit_req) configured";
ww=$(find /etc/nginx -xdev \( -type f -o -type d \) -perm -o+w ! -type l 2>/dev/null | head -n 5 | tr '\n' ' '); [ -n "$ww" ] && fail "configuration writable by all users: $ww";
echo "== summary: $nf FAIL, $nw WARN"; echo "INFO security_tls_ports tests which TLS versions and ciphers the ports really accept"
''')

_SECURITY_APACHE = _sh(_COUNT + r'''
A=$(command -v apache2ctl || command -v apachectl || command -v httpd); [ -n "$A" ] || { echo "INFO Apache is not installed"; exit 0; };
D=/etc/apache2; [ -d "$D" ] || D=/etc/httpd;
C=$(mktemp) || exit 1; trap 'rm -f -- "$C"' EXIT;
for f in $D/apache2.conf $D/ports.conf $D/conf-enabled/*.conf $D/mods-enabled/*.conf $D/sites-enabled/* $D/conf/httpd.conf $D/conf.d/*.conf $D/conf.modules.d/*.conf; do [ -f "$f" ] && grep -v '^[[:space:]]*#' "$f"; done > "$C";
echo "== $($A -v 2>/dev/null | head -n 1)";
M=$($A -M 2>/dev/null | awk '/_module/ {print $1}' | tr '\n' ' ');
last() { grep -iE "^[[:space:]]*$1[[:space:]]" "$C" | tail -n 1 | awk '{print $2}'; };
v=$(last ServerTokens); case $v in [Pp]rod|[Pp]roduct[Oo]nly) ok "ServerTokens $v";; *) warn "ServerTokens ${v:-Full (default)}: version and modules are shown in the Server header";; esac;
v=$(last ServerSignature); case $v in [Oo]ff) ok "ServerSignature Off";; *) warn "ServerSignature ${v:-On (default)}: version shown on error pages";; esac;
v=$(last TraceEnable); case $v in [Oo]ff) ok "TraceEnable Off";; *) warn "TraceEnable ${v:-On (default)}: HTTP TRACE is allowed";; esac;
i=$(grep -iE '^[[:space:]]*Options[[:space:]]' "$C" | grep -iE '(^|[[:space:]+])Indexes' | grep -vic '\-Indexes'); [ "$i" -gt 0 ] && warn "Options Indexes in $i places: folder listings are public where no index file exists";
u=$(last User); case $u in root|0) fail "Apache runs its workers as root";; *) ok "workers run as ${u:-the default user}";; esac;
case " $M " in *' info_module '*) warn "mod_info is loaded: it shows the whole configuration if reachable";; esac;
case " $M " in *' status_module '*) grep -qi 'server-status' "$C" && echo "INFO server-status is enabled: check it is limited with Require local or Require ip";; esac;
case " $M " in *' userdir_module '*) warn "mod_userdir is loaded: home folders may be published";; esac;
case " $M " in *' cgi_module '*|*' cgid_module '*) echo "INFO CGI is enabled";; esac;
if grep -qiE '^[[:space:]]*SSLEngine[[:space:]]+on' "$C"; then
P=$(grep -iE '^[[:space:]]*SSLProtocol' "$C" | sed 's/^[[:space:]]*SSLProtocol//I' | sort -u | tr '\n' ' ');
if [ -z "$P" ]; then echo "INFO SSLProtocol not set: the system crypto policy or OpenSSL default applies";
elif echo "$P" | grep -qiE '(^|[[:space:]])\+?(SSLv3|TLSv1|TLSv1\.1)([[:space:]]|$)'; then fail "SSLProtocol enables old versions: $P";
elif echo "$P" | grep -qiE '(^|[[:space:]])all' && ! echo "$P" | grep -qiE '\-TLSv1\.1'; then warn "SSLProtocol $P does not exclude TLS 1.0 and 1.1 (OpenSSL 3 usually refuses them anyway: see security_tls_ports)";
else ok "SSLProtocol: $P"; fi;
Ci=$(grep -iE '^[[:space:]]*SSLCipherSuite' "$C" | sed 's/^[[:space:]]*SSLCipherSuite//I' | sort -u | tr '\n' ' ');
if echo "$Ci" | grep -qiE ''' + "'" + _WEAK_CIPHERS + "'" + r'''; then fail "weak ciphers in SSLCipherSuite: $Ci"; else ok "no weak ciphers named in SSLCipherSuite"; fi;
grep -qiE 'Header[[:space:]]+(always[[:space:]]+)?set[[:space:]]+Strict-Transport-Security' "$C" && ok "HSTS header set" || warn "no Strict-Transport-Security (HSTS) header";
for k in $(grep -iE '^[[:space:]]*SSLCertificateKeyFile' "$C" | awk '{gsub(/"/, "", $2); print $2}' | sort -u); do [ -f "$k" ] || continue;
pm=$(stat -L -c '%a %U' "$k"); case ${pm%% *} in *[1-7]) fail "private key $k is readable by all users ($pm)";; *) ok "private key $k permissions $pm";; esac; done;
else echo "INFO no HTTPS virtual host (SSLEngine on) found"; fi;
m=""; for h in X-Frame-Options X-Content-Type-Options Content-Security-Policy; do grep -qiE "Header.*$h" "$C" || m="$m $h"; done; [ -n "$m" ] && echo "INFO security headers not set:$m";
v=$(last Timeout); [ -n "$v" ] && [ "$v" -gt 120 ] 2>/dev/null && warn "Timeout $v seconds: slow clients can tie up workers (slowloris)";
ww=$(find "$D" -xdev \( -type f -o -type d \) -perm -o+w ! -type l 2>/dev/null | head -n 5 | tr '\n' ' '); [ -n "$ww" ] && fail "configuration writable by all users: $ww";
echo "== summary: $nf FAIL, $nw WARN"; echo "INFO security_tls_ports tests which TLS versions and ciphers the ports really accept"
''')

_SECURITY_TLS_PORTS = _sh(_COUNT + r'''
command -v openssl >/dev/null 2>&1 || { echo "INFO openssl is not installed"; exit 0; };
h() { echo | timeout 4 openssl s_client -connect "$1" $2 2>/dev/null; };
acc() { h "$1" "$2" | grep -qE 'Cipher is [A-Z][A-Z0-9_-]+'; };
Q=$(mktemp) || exit 1; trap 'rm -f -- "$Q"' EXIT; n=0;
ss -Htlnp 2>/dev/null | awk '{a = $4; p = a; sub(/.*:/, "", p); sub(/:[0-9]+$/, "", a); gsub(/[][]/, "", a); prog = $0; sub(/.*users:\(\("/, "", prog); sub(/".*/, "", prog); if (a == "*" || a == "0.0.0.0" || a == "::" || a ~ /^127\./ || a == "::1") a = "127.0.0.1"; if (!s[p]++) print p, a, prog}' | sort -n > "$Q";
while read p a prog; do
case $p in 22|53|111|2049) continue;; esac;
case $a in *:*) t="[$a]:$p";; *) t="$a:$p";; esac;
st=""; case $p in 25|587) st="-starttls smtp";; 110) st="-starttls pop3";; 143) st="-starttls imap";; 21) st="-starttls ftp";; 5432) st="-starttls postgres";; 3306) st="-starttls mysql";; 389) st="-starttls ldap";; esac;
o=$(h "$t" "$st");
echo "$o" | grep -q -- '-----BEGIN CERTIFICATE-----' || continue;
n=$((n + 1)); V="";
for x in tls1 tls1_1 tls1_2 tls1_3; do
if [ $x = tls1_3 ]; then acc "$t" "$st -$x" && V="$V TLS1.3"; else acc "$t" "$st -$x -cipher DEFAULT@SECLEVEL=0" && V="$V $(echo $x | sed 's/tls1_\([0-9]\)/TLS1.\1/; s/^tls1$/TLS1.0/')"; fi; done;
c=$(echo "$o" | sed -n '/-----BEGIN CERTIFICATE-----/,/-----END CERTIFICATE-----/p');
s=$(echo "$c" | openssl x509 -noout -subject -nameopt RFC2253 | sed 's/^subject=//'); i=$(echo "$c" | openssl x509 -noout -issuer -nameopt RFC2253 | sed 's/^issuer=//');
e=$(echo "$c" | openssl x509 -noout -enddate | cut -d= -f2); b=$(echo "$o" | sed -n 's/^Server public key is \([0-9]*\) bit/\1/p');
fl="";
case "$V" in *TLS1.0*|*TLS1.1*) fail "port $p ($prog) accepts old TLS versions:$V"; fl=old_tls;; *) ok "port $p ($prog) TLS versions:$V";; esac;
acc "$t" "$st -tls1_2 -cipher RC4:3DES:DES:NULL:EXPORT:aNULL:eNULL@SECLEVEL=0" && { fail "port $p ($prog) accepts weak ciphers (RC4, 3DES, DES, NULL or anonymous)"; fl="$fl weak_cipher"; };
echo "$c" | openssl x509 -noout -checkend 0 >/dev/null || { fail "port $p certificate expired on $e"; fl="$fl expired"; };
echo "$c" | openssl x509 -noout -checkend 0 >/dev/null && ! echo "$c" | openssl x509 -noout -checkend 2592000 >/dev/null && { warn "port $p certificate expires within 30 days ($e)"; fl="$fl expires_soon"; };
[ -n "$b" ] && [ "$b" -lt 2048 ] && echo "$o" | grep -q 'RSA' && { fail "port $p RSA key of only $b bits"; fl="$fl weak_key"; };
[ "$s" = "$i" ] && echo "INFO port $p certificate is self-signed ($s)";
echo "    port $p: $s, issuer $i, expires $e${b:+, $b-bit key}";
printf 'REC\ttls_port\tport=%s\tprogram=%s\tversions=%s\tsubject=%s\texpires=%s\tflag=%s\n' "$p" "$prog" "$(echo $V)" "$s" "$e" "$(echo $fl | tr ' ' ',')";
done < "$Q";
echo "== $n TLS ports checked (ports that do not speak TLS are skipped)"; echo "== summary: $nf FAIL, $nw WARN"
''')

_SECURITY_DOCKER = _sh(_COUNT + r'''
command -v docker >/dev/null 2>&1 || { echo "INFO Docker is not installed"; exit 0; };
docker info >/dev/null 2>&1 || { warn "the Docker daemon does not answer"; exit 0; };
echo "== Docker $(docker version --format '{{.Server.Version}}' 2>/dev/null)";
t=$(ss -Htlnp 2>/dev/null | grep -E 'dockerd|containerd' | awk '{print $4}' | tr '\n' ' ');
a=$(ps -o args= -C dockerd 2>/dev/null | head -n 1); j=/etc/docker/daemon.json; J=$(cat "$j" 2>/dev/null);
if [ -n "$t" ]; then if echo "$a $J" | grep -q 'tlsverify'; then warn "the Docker API listens on TCP ($t) with TLS client certificates"; else fail "the Docker API listens on TCP ($t) without TLS client authentication: anyone who can reach it is root on this server"; fi; else ok "the Docker API is not exposed on TCP"; fi;
s=/var/run/docker.sock; [ -S "$s" ] && { pm=$(stat -L -c '%a %U:%G' "$s"); case ${pm%% *} in *[2367]) fail "$s is writable by all users ($pm)";; *) ok "$s permissions $pm";; esac; };
g=$(getent group docker | cut -d: -f4); [ -n "$g" ] && warn "members of the docker group are root in practice: $g";
echo "$J" | grep -q 'userns-remap' && ok "user namespace remapping (userns-remap) on" || echo "INFO userns-remap is off: root in a container is root on the host if it escapes";
echo "$J" | grep -q '"live-restore"[[:space:]]*:[[:space:]]*true' && ok "live-restore on" || echo "INFO live-restore is off: containers stop when the daemon restarts";
echo "$J" | grep -q 'no-new-privileges' && ok "no-new-privileges by default" || echo "INFO no-new-privileges is not the default";
ld=$(docker info --format '{{.LoggingDriver}}' 2>/dev/null); if [ "$ld" = json-file ] && ! echo "$J" | grep -q 'max-size'; then warn "container logs (json-file) have no max-size: they can fill the disk"; else ok "logging driver $ld"; fi;
echo "$J" | grep -q 'insecure-registries' && warn "insecure registries configured: $(echo "$J" | tr -d '\n' | sed -n 's/.*"insecure-registries"[^]]*\[\([^]]*\)\].*/\1/p')";
echo "== running containers"; Q=$(mktemp) || exit 1; trap 'rm -f -- "$Q"' EXIT;
for id in $(docker ps -q); do docker inspect "$id" --format '{{.Name}}|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.PidMode}}|{{range .HostConfig.CapAdd}}{{.}},{{end}}|{{.Config.User}}|{{range .Mounts}}{{.Source}}:{{.Destination}},{{end}}|{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}},{{end}}{{end}}|{{.HostConfig.ReadonlyRootfs}}' 2>/dev/null || echo "?$id"; done > "$Q";
while IFS='|' read n pr nm pid cap usr mnt ports ro; do case $n in '?'*) warn "container ${n#?} could not be inspected"; continue;; esac; n=${n#/}; cap=${cap%,}; i="";
[ "$pr" = true ] && { fail "$n runs privileged: full access to the host"; i=1; };
[ "$nm" = host ] && { warn "$n uses the host network"; i=1; };
[ "$pid" = host ] && { warn "$n shares the host process namespace"; i=1; };
case ",$cap," in *,SYS_ADMIN,*|*,ALL,*|*,CAP_SYS_ADMIN,*) fail "$n has capability $cap"; i=1;; ,,) ;; *) echo "INFO $n added capabilities: $cap";; esac;
case "$mnt" in *docker.sock*) fail "$n has the Docker socket mounted: it controls the host"; i=1;; esac;
echo ",$mnt" | grep -qE ',/:' && { fail "$n has the host root folder mounted"; i=1; };
echo ",$mnt" | grep -qE ',/(etc|root|boot|proc|sys|var/run|run)(/[^,]*)?:' && { warn "$n mounts a host system folder: $(echo ",$mnt" | grep -oE ',/(etc|root|boot|proc|sys|var/run|run)[^,]*' | tr -d , | tr '\n' ' ')"; i=1; };
for b in $(echo "$ports" | tr ',' ' '); do case $b in 0.0.0.0:*|:::*|:*) case ${b#*->} in 3306/*|5432/*|6379/*|27017/*|9200/*|11211/*|5984/*) warn "$n publishes a database port to all interfaces: $b (Docker bypasses ufw/firewalld rules)"; i=1;; *) echo "INFO $n publishes $b on all interfaces";; esac;; esac; done;
[ -z "$usr" ] && echo "INFO $n runs as root inside the container";
[ -z "$i" ] && ok "$n: no privileged mode, host namespaces or host system mounts";
done < "$Q";
echo "== summary: $nf FAIL, $nw WARN"
''')

_SECURITY_DATASTORES = _sh(_COUNT + r'''
L=$(ss -Htln 2>/dev/null | awk '{print $4}');
lis() { echo "$L" | grep -E "[:.]$1$" | sed "s/:$1$//" | tr -d '[]' | tr '\n' ' '; };
pub() { for x in $(lis "$1"); do case $x in 127.*|::1|localhost) ;; *) return 0;; esac; done; return 1; };
cf() { for f in "$@"; do [ -f "$f" ] && grep -v '^[[:space:]]*[#;]' "$f"; done 2>/dev/null; };
fd=0;
M=$(cf /etc/my.cnf /etc/mysql/my.cnf /etc/mysql/mariadb.cnf /etc/mysql/conf.d/*.cnf /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf.d/*.cnf);
if [ -n "$M" ] || [ -n "$(lis 3306)" ]; then fd=1; echo "== MySQL / MariaDB (listening: $(lis 3306))";
echo "$M" | grep -qiE '^[[:space:]]*skip[-_]grant[-_]tables' && fail "skip-grant-tables: anyone can log in without a password";
echo "$M" | grep -qiE '^[[:space:]]*local[-_]infile[[:space:]]*=[[:space:]]*(1|on)' && warn "local_infile is on: clients can read files of the server";
if pub 3306; then if echo "$M" | grep -qiE 'require[-_]secure[-_]transport[[:space:]]*=[[:space:]]*(1|on)'; then ok "reachable from the network, TLS required"; else warn "reachable from the network without require_secure_transport (passwords and data may travel unencrypted)"; fi; else ok "listens on localhost only"; fi; fi;
H=$(ls /etc/postgresql/*/*/pg_hba.conf /var/lib/pgsql/data/pg_hba.conf /var/lib/pgsql/*/data/pg_hba.conf 2>/dev/null);
if [ -n "$H" ] || [ -n "$(lis 5432)" ]; then fd=1; echo "== PostgreSQL (listening: $(lis 5432))";
for f in $H; do
o=$(grep -vE '^[[:space:]]*(#|$)' "$f" | awk -v f="$f" '$1 ~ /^host/ && $NF == "trust" {print "FAIL " f ": trust (no password) for " $2 " " $3 " from " $4; n++} $1 ~ /^host/ && ($4 == "0.0.0.0/0" || $4 == "::/0" || $4 == "all") {print "WARN " f ": " $2 " " $3 " allowed from any address (" $4 ")"} $1 ~ /^host/ && $NF == "md5" {m = 1} $1 ~ /^host/ && $NF == "password" {print "FAIL " f ": clear-text password method for " $4} END {if (m) print "INFO md5 password hashing in use: scram-sha-256 is stronger"}'); [ -n "$o" ] && echo "$o"; nf=$((nf + $(echo "$o" | grep -c '^FAIL'))); nw=$((nw + $(echo "$o" | grep -c '^WARN')));
c=$(dirname "$f")/postgresql.conf; [ -f "$c" ] && { la=$(sed -n "s/^[[:space:]]*listen_addresses[[:space:]]*=[[:space:]]*'\([^']*\)'.*/\1/p" "$c" | tail -n 1); sl=$(sed -n 's/^[[:space:]]*ssl[[:space:]]*=[[:space:]]*\([a-z]*\).*/\1/p' "$c" | tail -n 1); echo "INFO listen_addresses ${la:-localhost}, ssl ${sl:-off}"; [ "${la:-localhost}" != localhost ] && [ "$sl" != on ] && warn "reachable from the network but ssl is off"; };
done; fi;
R=$(cf /etc/redis/redis.conf /etc/redis.conf /etc/redis/*.conf /etc/valkey/valkey.conf);
if [ -n "$R" ] || [ -n "$(lis 6379)" ]; then fd=1; echo "== Redis / Valkey (listening: $(lis 6379))";
pw=0; echo "$R" | grep -qE '^[[:space:]]*(requirepass|aclfile)[[:space:]]' && pw=1; echo "$R" | grep -qE '^[[:space:]]*user[[:space:]].*>' && pw=1;
echo "$R" | grep -qE '^[[:space:]]*protected-mode[[:space:]]+no' && warn "protected-mode no";
if pub 6379; then if [ $pw = 1 ]; then warn "reachable from the network (password set; add TLS or a firewall rule)"; else fail "reachable from the network WITHOUT a password: anyone can read data and often get a shell"; fi;
elif [ -z "$(lis 6379)" ]; then echo "INFO not listening on port 6379 now"; elif [ $pw = 1 ]; then ok "listens on localhost only, password set"; else ok "listens on localhost only (no password)"; fi;
echo "$R" | grep -qE '^[[:space:]]*rename-command[[:space:]]+(CONFIG|FLUSHALL)' && ok "dangerous commands renamed"; fi;
G=$(cf /etc/mongod.conf);
if [ -n "$G" ] || [ -n "$(lis 27017)" ]; then fd=1; echo "== MongoDB (listening: $(lis 27017))";
if echo "$G" | grep -qE 'authorization:[[:space:]]*"?enabled'; then ok "authorization enabled"; elif pub 27017; then fail "reachable from the network WITHOUT authorization"; else warn "authorization is not enabled (localhost only)"; fi; fi;
E=$(cf /etc/elasticsearch/elasticsearch.yml /etc/opensearch/opensearch.yml);
if [ -n "$E" ] || [ -n "$(lis 9200)" ]; then fd=1; echo "== Elasticsearch / OpenSearch (listening: $(lis 9200))";
if echo "$E" | grep -qE 'xpack.security.enabled:[[:space:]]*false|plugins.security.disabled:[[:space:]]*true'; then if pub 9200; then fail "security disabled and reachable from the network: all data is open"; else warn "security disabled (localhost only)"; fi; else ok "security not disabled in the configuration"; fi; fi;
K=$(cf /etc/memcached.conf /etc/sysconfig/memcached);
if [ -n "$K" ] || [ -n "$(lis 11211)" ]; then fd=1; echo "== Memcached (listening: $(lis 11211))";
if pub 11211; then fail "reachable from the network: no authentication, and usable for UDP amplification attacks"; else ok "listens on localhost only"; fi; fi;
[ $fd = 0 ] && echo "INFO no MySQL/MariaDB, PostgreSQL, Redis, MongoDB, Elasticsearch or Memcached found";
echo "== summary: $nf FAIL, $nw WARN"
''')

_SECURITY_FILE_PERMISSIONS = _sh(_COUNT + r'''
chk() { [ -e "$1" ] || return 0; m=$(stat -L -c '%a' "$1"); o=$(stat -L -c '%U:%G' "$1"); if [ $((0$m & 0$2)) -ne 0 ]; then fail "$1 is $m $o (should not have any of $2)"; else ok "$1 $m $o"; fi; };
chk /etc/passwd 022; chk /etc/group 022; chk /etc/passwd- 033; chk /etc/group- 033;
chk /etc/crontab 022; for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do chk $d 022; done;
w=$(find /etc -xdev -perm -o+w ! -type l ! -type c ! -type s 2>/dev/null | head -n 10 | tr '\n' ' '); [ -n "$w" ] && fail "writable by all users in /etc: $w" || ok "nothing in /etc is writable by all users";
w=$(find /etc/systemd/system /lib/systemd/system /usr/lib/systemd/system /etc/init.d -xdev -perm /022 ! -type l 2>/dev/null | head -n 10 | tr '\n' ' '); [ -n "$w" ] && fail "service files writable by group or others: $w";
for d in /tmp /var/tmp; do [ -d $d ] || continue; [ -k $d ] && ok "$d has the sticky bit" || fail "$d has no sticky bit: users can delete each other's files"; done;
for d in /tmp /var/tmp /dev/shm; do o=$(awk -v d=$d '$2 == d {print $4}' /proc/mounts | tail -n 1); if [ -z "$o" ]; then echo "INFO $d is not a separate mount"; else for x in nodev nosuid noexec; do case ",$o," in *",$x,"*) ;; *) echo "INFO $d is mounted without $x";; esac; done; fi; done;
IFS=:; for d in $PATH; do [ -z "$d" ] || [ "$d" = . ] && { fail "root's PATH contains the current folder"; continue; }; [ -d "$d" ] || continue; m=$(stat -L -c '%a' "$d"); [ $((0$m & 022)) -ne 0 ] && fail "$d in root's PATH is writable by group or others ($m)"; done; unset IFS;
Q=$(mktemp) || exit 1; trap 'rm -f -- "$Q"' EXIT; awk -F: '$3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ {print $1, $6}' /etc/passwd > "$Q";
while read u h; do [ -d "$h" ] || { warn "home of $u ($h) does not exist"; continue; };
m=$(stat -c '%a' "$h"); ow=$(stat -c '%U' "$h"); [ "$ow" != "$u" ] && warn "home of $u is owned by $ow";
[ $((0$m & 002)) -ne 0 ] && fail "home of $u ($h) is writable by all users ($m)"; [ $((0$m & 007)) -ne 0 ] && [ $((0$m & 002)) -eq 0 ] && echo "INFO home of $u ($h) can be read by all users ($m)";
for f in .bashrc .profile .bash_profile .bash_login .zshrc .bash_logout; do [ -f "$h/$f" ] && [ $((0$(stat -c '%a' "$h/$f") & 022)) -ne 0 ] && fail "$h/$f is writable by group or others"; done; done < "$Q";
for f in /var/log/auth.log /var/log/secure /var/log/messages /var/log/syslog /var/log/audit/audit.log; do [ -f $f ] || continue; m=$(stat -c '%a' $f); [ $((0$m & 004)) -ne 0 ] && warn "$f can be read by all users ($m)"; [ $((0$m & 002)) -ne 0 ] && fail "$f is writable by all users ($m)"; done;
um=$(awk '$1 == "UMASK" {print $2}' /etc/login.defs 2>/dev/null); echo "INFO default UMASK ${um:-not set} in login.defs (027 is stricter than 022)";
echo "INFO password hash files and sudo rules are protected paths: their permissions are checked by security_users";
echo "== summary: $nf FAIL, $nw WARN"
''')

# ---------------------------------------------------------------------------
# Incident investigation
# ---------------------------------------------------------------------------

_IR_WEB_ATTACKS = _sh(r'''
d=<<days>>; T=$(mktemp) || exit 1; trap 'rm -f -- "$T"' EXIT;
F=$(find /var/log/nginx /var/log/apache2 /var/log/httpd /var/log/lighttpd /var/log/caddy -xdev -type f -name '*access*' -mtime -"$d" 2>/dev/null | sort);
[ -n "$F" ] || { echo "INFO no web server access logs changed in the last $d days"; exit 0; };
for f in $F; do case $f in *.gz) zcat -f "$f";; *) cat "$f";; esac | tail -n 300000; done > "$T";
echo "== $(wc -l < "$T") requests in $(echo $F | wc -w) access logs of the last $d days";
awk '
function dec(s) {gsub(/%27/, "'"'"'", s); gsub(/%22/, "\"", s); gsub(/%20|\+/, " ", s); gsub(/%2[eE]/, ".", s); gsub(/%2[fF]/, "/", s); gsub(/%3[cC]/, "<", s); gsub(/%3[dD]/, "=", s); gsub(/%24/, "$", s); gsub(/%7[bB]/, "{", s); gsub(/%28/, "(", s); return tolower(s)}
{ip = $1; q = $0; sub(/^[^"]*"/, "", q); r = q; sub(/".*/, "", r); st = q; sub(/^[^"]*" /, "", st); split(st, x, " "); code = x[1]; if (r !~ /^[A-Z]+ /) next; u = dec(r); ua = tolower($0); sub(/.*" "/, "", ua);
c = "";
if (u ~ /union[ (]+(all[ ]+)?select|select.+from.+information_schema|'"'"' *or *'"'"'?[0-9a-z]+'"'"'? *= *'"'"'?[0-9a-z]|sleep\([0-9]|benchmark\(|waitfor +delay|xp_cmdshell|extractvalue\(|updatexml\(/) c = "sql_injection";
else if (u ~ /\.\.\/|\/etc\/passwd|\/proc\/self\/environ|win\.ini|boot\.ini|php:\/\/(filter|input)|file:\/\//) c = "path_traversal";
else if (u ~ /\$\{jndi:|\$\{\$\{|\$\{env:/ || ua ~ /\$\{jndi:/) c = "log4shell";
else if (u ~ /;(wget|curl|nc|bash|sh) |\|(sh|bash)|\$\(|`|\/bin\/(ba)?sh|cmd\.exe|powershell|base64_decode|eval\(|system\(|passthru|shell_exec/) c = "command_injection";
else if (u ~ /(shell|cmd|c99|r57|wso|b374k|alfa|webshell|up|1)\.php\?|\/uploads?\/[^ ]*\.(php|phtml|jsp|aspx?)|\.php\?(cmd|exec|c|command)=/) c = "web_shell";
else if (u ~ /\/\.env|\/\.git\/|\/\.aws|\/\.ssh|wp-config\.php|phpinfo|\/server-status|\/\.htpasswd|\/backup\.(zip|sql|tar)|\.sql(\.gz)?( |$)|\/actuator\/(env|heapdump)/) c = "sensitive_files";
else if (ua ~ /sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|gobuster|dirbuster|feroxbuster|acunetix|nessus|openvas|whatweb|wfuzz|hydra/) c = "scanner";
if (r ~ /^POST [^ ]*(wp-login\.php|xmlrpc\.php|\/login|\/signin|\/admin|\/user\/login|\/api\/auth)/) lp[ip]++;
if (c == "") next;
n[c]++; ips[c, ip]++; if (!seen[c, ip]++) di[c]++; if (code ~ /^2/) okc[c]++; all[ip]++; ac[ip, c]++; if (code ~ /^2/) aok[ip, c]++;
if (ex[c] < 2) {ex[c]++; ln[c, ex[c]] = substr($0, 1, 200)}}
END {
split("sql_injection path_traversal command_injection log4shell web_shell sensitive_files scanner", K, " ");
for (k = 1; k <= 7; k++) {c = K[k]; if (!n[c]) {print "OK " c ": none"; continue}
lv = (okc[c] > 0 && c != "scanner" && c != "sensitive_files") ? "FAIL" : "WARN";
printf "%s %s: %d requests from %d addresses, %d answered with 2xx%s\n", lv, c, n[c], di[c], okc[c] + 0, (lv == "FAIL" ? " (check whether they worked)" : "");
for (e = 1; e <= ex[c]; e++) print "    " ln[c, e]}
for (i in lp) if (lp[i] > 50) {printf "WARN login brute force: %d POSTs to login pages from %s\n", lp[i], i; printf "REC\twebattack\tip=%s\tcategory=login_bruteforce\thits=%d\tok=0\n", i, lp[i]}
print "== top attacking addresses";
for (i in all) print all[i], i | "sort -rn | head -n 10 | sed \"s/^/    /\"";
close("sort -rn | head -n 10 | sed \"s/^/    /\"");
for (k in ac) {split(k, y, SUBSEP); printf "REC\twebattack\tip=%s\tcategory=%s\thits=%d\tok=%d\n", y[1], y[2], ac[k], aok[k] + 0}
}' "$T" | awk '/^REC/ {if (r++ < 200) print; next} {print}'
''', 'days')

_MINER_NAMES = ('xmrig|xmr-stak|minerd|cpuminer|kdevtmpfsi|kinsing|ccminer|nbminer|t-rex|phoenixminer|lolminer|'
                'nanominer|srbminer|kthreaddi|kthreaddk|dbused|watchbog|sysupdate|networkservice|solrd|xmrigDaemon')
_MINER_ARGS = ('stratum\\+(tcp|ssl|tls)|--donate-level|nicehash|minexmr|supportxmr|nanopool|2miners|f2pool|'
               'moneroocean|c3pool|hashvault|herominers|unmineable|--coin|--randomx|-a rx/0|cryptonight')

_IR_CRYPTOMINER = _sh(r'''
nf=0; fail() { echo "FAIL $*"; nf=$((nf + 1)); }; Q=$(mktemp) || exit 1; trap 'rm -f -- "$Q"' EXIT;
for d in /proc/[0-9]*; do p=${d#/proc/}; c=$(tr '\0' ' ' < $d/cmdline 2>/dev/null | cut -c1-300); [ -n "$c" ] || continue; n=$(cat $d/comm 2>/dev/null); e=$(readlink $d/exe 2>/dev/null);
if echo "$n $e" | grep -qiE "''' + _MINER_NAMES + r'''" || echo "$c" | grep -qiE -- "''' + _MINER_ARGS + r'''"; then fail "miner process pid $p ($n): $e $c"; printf 'REC\tminer\tkind=process\tpid=%s\tname=%s\texe=%s\n' "$p" "$n" "$e"; fi; done;
ps -eo pid,pcpu,etimes,comm --sort=-pcpu 2>/dev/null | awk 'NR > 1 && $2 > 50' | head -n 10 > "$Q"; while read p c t n; do e=$(readlink /proc/$p/exe 2>/dev/null);
case $e in *' (deleted)'|/tmp/*|/var/tmp/*|/dev/shm/*|*/.*/*) fail "pid $p ($n) uses $c% CPU and runs from $e";; *) echo "INFO pid $p ($n) uses $c% CPU for $((t / 60)) minutes: $e";; esac; done < "$Q";
ss -Htnp state established 2>/dev/null | awk '{print $4, $NF}' > "$Q"; while read r pr; do pt=${r##*:}; case $pt in 3333|4444|5555|6666|7777|8888|9999|14444|14433|45700|45560|20580|10128|10300|3032|1800) fail "connection to $r (a common mining pool port) by $pr"; printf 'REC\tminer\tkind=connection\tremote=%s\n' "$r";; esac; done < "$Q";
P=$(grep -rlsiE "''' + _MINER_NAMES + r'''|''' + _MINER_ARGS + r'''|(curl|wget)[^|]*\|[[:space:]]*(ba)?sh" /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /var/spool/cron /etc/systemd/system /etc/init.d /etc/rc.local /etc/profile.d 2>/dev/null | head -n 10);
for f in $P; do fail "persistence that downloads and runs code, or names a miner: $f"; grep -hiE "''' + _MINER_NAMES + r'''|''' + _MINER_ARGS + r'''|(curl|wget)[^|]*\|[[:space:]]*(ba)?sh" "$f" | head -n 2 | cut -c1-200 | sed 's/^/    /'; done;
[ -s /etc/ld.so.preload ] && fail "/etc/ld.so.preload is set (often used to hide miner processes): $(cat /etc/ld.so.preload | tr '\n' ' ')";
hp=$(cat /proc/sys/vm/nr_hugepages 2>/dev/null); [ "${hp:-0}" -gt 0 ] && echo "INFO $hp huge pages reserved (miners reserve them for RandomX; databases also use them)";
grep -q '^msr ' /proc/modules 2>/dev/null && echo "INFO the msr module is loaded (miners load it to tune the CPU)";
for f in /tmp /var/tmp /dev/shm; do find $f -xdev -maxdepth 3 -type f -perm -u+x 2>/dev/null | head -n 5 | while read x; do echo "INFO executable in a temporary folder: $x"; done; done;
[ $nf -eq 0 ] && echo "OK no signs of a cryptominer"; echo "== $nf findings"
''')

_IR_PROCESS_DETAIL = _sh(r'''
p=<<pid>>; d=/proc/$p; [ -d "$d" ] || { echo "FAIL no process $p"; exit 1; };
e=$(readlink "$d/exe" 2>/dev/null); echo "== process $p: $(cat $d/comm 2>/dev/null)";
echo "command line: $(tr '\0' ' ' < $d/cmdline | cut -c1-500)"; echo "program: ${e:-unknown (kernel thread?)}";
case $e in *' (deleted)') echo "FAIL the program file was deleted after it started";; /tmp/*|/var/tmp/*|/dev/shm/*|*/.*/*) echo "WARN runs from a temporary or hidden folder";; esac;
if [ -n "$e" ]; then h=$(sha256sum "$d/exe" 2>/dev/null | cut -d' ' -f1); echo "sha256: $h";
f=${e% (deleted)}; o=$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 | head -n 1); [ -z "$o" ] && o=$(rpm -qf "$f" 2>/dev/null | grep -v 'not owned'); [ -z "$o" ] && o=$(apk info -W "$f" 2>/dev/null | awk '{print $NF}');
[ -n "$o" ] && echo "OK program belongs to package $o" || echo "WARN program does not belong to any installed package"; fi;
awk '/^(State|PPid|Uid|Gid|Threads|VmRSS|CapEff|NoNewPrivs|Seccomp):/ {$1 = $1; print "  " $0}' $d/status;
echo "  started: $(ps -o lstart= -p $p 2>/dev/null), running for $(ps -o etime= -p $p 2>/dev/null | tr -d ' ')";
echo "  working folder: $(readlink $d/cwd 2>/dev/null)"; echo "  cgroup: $(tail -n 1 $d/cgroup 2>/dev/null | cut -d: -f3)";
echo "== parents"; q=$(awk '/^PPid:/ {print $2}' $d/status); while [ -n "$q" ] && [ "$q" -gt 0 ]; do echo "  $q $(ps -o user= -p $q 2>/dev/null) $(tr '\0' ' ' < /proc/$q/cmdline 2>/dev/null | cut -c1-160)"; q=$(awk '/^PPid:/ {print $2}' /proc/$q/status 2>/dev/null); done;
echo "== children"; for c in /proc/[0-9]*/status; do awk -v p=$p '/^PPid:/ && $2 == p {print FILENAME}' $c 2>/dev/null; done | sed 's|/proc/||; s|/status||' | head -n 20 | while read c; do echo "  $c $(tr '\0' ' ' < /proc/$c/cmdline 2>/dev/null | cut -c1-160)"; done;
echo "== network"; ss -Htanup 2>/dev/null | grep "pid=$p," | awk '{print "  " $1, $2, $5, "->", $6}' | head -n 30;
echo "== open files"; for f in $d/fd/*; do readlink "$f" 2>/dev/null; done | grep -vE '^(/dev/(null|pts|tty)|pipe:|anon_inode:|socket:)' | sort | uniq -c | sort -rn | head -n 20 | sed 's/^/ /';
l=$(awk '$6 ~ /^\// {print $6, $7}' $d/maps 2>/dev/null | sort -u | grep -vE '^/(usr/)?(lib|lib64|lib32|libexec)/|^/usr/(s?bin|share)/|^/(s?bin)/|^/opt/|^/snap/|^/nix/|^/memfd:|^/dev/|^/SYSV' | head -n 10);
[ -n "$l" ] && { echo "WARN files mapped into memory from unusual places:"; echo "$l" | sed 's/^/    /'; };
pre=$(tr '\0' '\n' < $d/environ 2>/dev/null | grep -E '^LD_(PRELOAD|LIBRARY_PATH|AUDIT)='); [ -n "$pre" ] && echo "WARN environment: $pre";
printf 'REC\tprocess\tpid=%s\texe=%s\tsha256=%s\tpackage=%s\n' "$p" "$e" "$h" "$o"
''', 'pid')

_IR_PRESERVE = _sh(r'''
ts=$(date -u +%Y%m%dT%H%M%SZ); h=$(hostname | tr -cd 'A-Za-z0-9.-'); D=/var/tmp/sw-evidence-$h-$ts; mkdir -m 700 "$D" || exit 1; cd "$D" || exit 1;
c() { o=$1; shift; "$@" > "$o" 2>&1; };
c 00-date.txt sh -c 'date -u; uptime; uname -a; cat /proc/cmdline';
c 01-who.txt sh -c 'who -a; echo; w; echo; last -n 100 -F 2>/dev/null || last -n 100';
c 02-processes.txt ps auxwwf;
c 03-process-exe.txt sh -c 'for d in /proc/[0-9]*; do e=$(readlink $d/exe 2>/dev/null) || continue; echo "${d#/proc/} $(sha256sum $d/exe 2>/dev/null | cut -d" " -f1) $e"; done';
c 04-network.txt sh -c 'ss -tanup; echo; ss -xp | head -n 300; echo; ip addr; ip route; ip neigh';
c 05-open-deleted.txt sh -c 'for f in /proc/[0-9]*/fd/*; do l=$(readlink $f 2>/dev/null); case $l in *"(deleted)"*) echo "$f -> $l";; esac; done';
c 06-modules.txt sh -c 'cat /proc/modules; echo; cat /proc/sys/kernel/tainted';
c 07-mounts.txt sh -c 'cat /proc/mounts; echo; df -hP';
c 08-scheduled.txt sh -c 'ls -la --time-style=full-iso /etc/cron* /var/spool/cron /var/spool/cron/crontabs 2>/dev/null; systemctl list-timers --all --no-pager 2>/dev/null';
c 09-services.txt sh -c 'systemctl list-units --type=service --all --no-pager 2>/dev/null || service --status-all';
c 10-firewall.txt sh -c 'iptables-save 2>/dev/null | head -n 500';
c 11-journal.txt sh -c 'journalctl -n 5000 --no-pager -o short-iso 2>/dev/null || tail -n 5000 /var/log/syslog /var/log/messages 2>/dev/null';
c 12-ld-preload.txt sh -c 'cat /etc/ld.so.preload 2>/dev/null; echo; for d in /proc/[0-9]*; do tr "\0" "\n" < $d/environ 2>/dev/null | grep -E "^LD_PRELOAD=" | sed "s|^|${d#/proc/} |"; done';
sha256sum 0*.txt 1*.txt > SHA256SUMS; cd /var/tmp || exit 1;
tar -czf "$D.tar.gz" "$(basename "$D")" && rm -rf -- "$D"; chmod 600 "$D.tar.gz";
echo "OK volatile evidence saved: $D.tar.gz ($(du -h "$D.tar.gz" | cut -f1))";
echo "OK sha256 $(sha256sum "$D.tar.gz" | cut -d' ' -f1)";
echo "INFO copy it off the server (scp) and keep the hash with it; it is readable by root only";
printf 'REC\tevidence\tfile=%s\tsha256=%s\n' "$D.tar.gz" "$(sha256sum "$D.tar.gz" | cut -d' ' -f1)"
''')

_SEC = 'Read-only; runs as root. Output lines start with OK, WARN, FAIL or INFO, ending with a summary.'

TROUBLESHOOT_ACTIONS = [
    dict(name='net_check', title='Can this server reach a host and port?', category='Troubleshooting', use_sudo=True,
         command_template=_NET_CHECK, timeout_seconds=60,
         parameters=[{'name': 'target', 'type': 'pattern', 'regex': _HOST_OR_IP, 'max_length': 253,
                      'description': 'Host name or IP address, e.g. db1.corp.lan'},
                     {'name': 'port', 'type': 'int', 'min': 1, 'max': 65535, 'default': 443, 'description': 'TCP port'},
                     {'name': 'tls', 'type': 'enum', 'values': ['auto', 'yes', 'no'], 'default': 'auto',
                      'description': 'Also check TLS and the certificate (auto: for usual TLS ports)'}],
         description='From this server: does the name resolve, which route is used, does the TCP port answer '
                     '(refused, dropped by a firewall, or no route), and for TLS ports the protocol, certificate, '
                     'name match, expiry and whether the chain is trusted here. Read-only.'),
    dict(name='http_check', title='Check a URL from this server', category='Troubleshooting', use_sudo=False,
         command_template=_HTTP_CHECK, timeout_seconds=60,
         parameters=[{'name': 'url', 'type': 'pattern', 'max_length': 256,
                      'regex': r'https?://[A-Za-z0-9.\-\[\]:]+(?:/[A-Za-z0-9._~/%?=&+,:;@!*\-]*)?',
                      'description': 'Address to request, e.g. http://127.0.0.1:8080/health'}],
         description='Request a URL from this server (follows up to 5 redirects): status code, time for DNS, '
                     'connect, TLS and first byte, size. 2xx/3xx OK, 4xx WARN, 5xx and errors FAIL. A TLS '
                     'problem is reported and the request repeated without verification. Read-only.'),
    dict(name='kernel_errors', title='Kernel errors', category='Troubleshooting', use_sudo=True,
         command_template=_KERNEL_ERRORS,
         parameters=[{'name': 'hours', 'type': 'int', 'min': 1, 'max': 720, 'default': 24,
                      'description': 'How far back in the journal'}],
         description='Kernel messages grouped by problem: out of memory (which programs were killed), disk I/O '
                     'and filesystem errors, hardware errors (MCE, EDAC, temperature), hangs and lockups, kernel '
                     'bugs, program crashes, network link and connection tracking problems. Read-only.'),
    dict(name='resource_hogs', title='What uses CPU, memory and I/O', category='Troubleshooting', use_sudo=True,
         command_template=_RESOURCE_HOGS,
         description='Load against the number of CPUs, CPU split (user, system, I/O wait), swapping, available '
                     'memory, the top processes by CPU and memory, zombie processes and their parents, processes '
                     'stuck waiting for disk, open files against the limits. Read-only.'),
    dict(name='disk_hogs', title='What fills a disk', category='Troubleshooting', use_sudo=True,
         command_template=_DISK_HOGS, timeout_seconds=180,
         parameters=[{'name': 'path', 'type': 'pattern', 'regex': _DIR, 'default': '/var', 'max_length': 200,
                      'description': 'Folder to look into: under /var, /opt, /srv, /home, /tmp, /data, /usr or /mnt'},
                     {'name': 'min_size_mb', 'type': 'int', 'min': 1, 'max': 100000, 'default': 200,
                      'description': 'List files bigger than this'}],
         description='Free space and inodes of the filesystem, the largest folders (2 levels), files over a size, '
                     'and deleted files still held open by programs (space that only comes back when the program '
                     'is restarted: a common reason for "disk full but no big files"). Stays on one filesystem. '
                     'Read-only.'),
    dict(name='service_diagnose', title='Why is a service failing?', category='Troubleshooting', use_sudo=True,
         command_template=_SERVICE_DIAGNOSE,
         parameters=[{'name': 'service', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9@._-]{0,80}',
                      'description': 'Service name, e.g. nginx, postgresql@16-main, php8.2-fpm'}],
         description='State, enabled, restarts, exit status, memory, unit file and drop-ins, ports of its '
                     'processes, failed dependencies, error count and the last 20 log lines; for nginx, Apache, '
                     'HAProxy, Postfix, sshd, BIND, PHP-FPM and Docker also the configuration test. Read-only.'),
    dict(name='network_health', title='Network health', category='Troubleshooting', use_sudo=True,
         command_template=_NETWORK_HEALTH,
         description='Interfaces and addresses, interfaces down, receive/transmit errors and drops, default '
                     'gateway, connection tracking table usage, socket counts and TIME-WAIT, listen queue '
                     'overflows, TCP retransmission rate, DNS servers. Read-only.'),
]

SECURITY_EXTRA_ACTIONS = [
    dict(name='security_nginx', title='nginx hardening', category='Security audit', use_sudo=True,
         command_template=_SECURITY_NGINX,
         description='nginx configuration as loaded (nginx -T): version hidden, workers not root, TLS versions '
                     'and weak ciphers, HSTS and other security headers, private key permissions, folder listings '
                     '(autoindex), blocking of hidden files (.git, .env), stub_status, rate limiting, '
                     'configuration writable by others. ' + _SEC),
    dict(name='security_apache', title='Apache hardening', category='Security audit', use_sudo=True,
         command_template=_SECURITY_APACHE,
         description='Apache (Debian and Red Hat layouts): ServerTokens, ServerSignature, TraceEnable, folder '
                     'listings (Options Indexes), workers not root, risky modules (info, status, userdir, CGI), '
                     'SSLProtocol and SSLCipherSuite, HSTS and security headers, private key permissions, Timeout, '
                     'configuration writable by others. ' + _SEC),
    dict(name='security_tls_ports', title='TLS on every listening port', category='Security audit', use_sudo=True,
         command_template=_SECURITY_TLS_PORTS, timeout_seconds=300,
         description='Connects to every listening TCP port (with STARTTLS for mail, FTP, LDAP, PostgreSQL and '
                     'MySQL) and tests which TLS versions (1.0 to 1.3) and weak ciphers it really accepts, plus '
                     'certificate expiry, self-signed certificates and short RSA keys. Shows what the '
                     'configuration files cannot: the effective result. REC tls_port records. ' + _SEC),
    dict(name='security_docker', title='Docker daemon and containers', category='Security audit', use_sudo=True,
         command_template=_SECURITY_DOCKER,
         description='Docker API exposed on TCP without TLS, docker.sock permissions, docker group members, '
                     'userns-remap, live-restore, no-new-privileges, log size limits, insecure registries; per '
                     'running container: privileged, host network or PID namespace, dangerous capabilities, '
                     'Docker socket or host system folders mounted, database ports published to all interfaces. '
                     + _SEC),
    dict(name='security_datastores', title='Databases and caches', category='Security audit', use_sudo=True,
         command_template=_SECURITY_DATASTORES,
         description='MySQL/MariaDB (skip-grant-tables, local_infile, network exposure without TLS), PostgreSQL '
                     '(pg_hba.conf trust and clear-text methods, access from any address, ssl), Redis/Valkey '
                     '(reachable without a password, protected-mode), MongoDB (authorization), Elasticsearch/'
                     'OpenSearch (security disabled), Memcached (reachable from the network). Reads configuration '
                     'files and listening sockets only; never logs in or reads data. ' + _SEC),
    dict(name='security_file_permissions', title='System file permissions', category='Security audit', use_sudo=True,
         command_template=_SECURITY_FILE_PERMISSIONS,
         description='Permissions of /etc/passwd and /etc/group, cron files and folders, anything in /etc '
                     'writable by all users, service files writable by others, sticky bit and mount options of '
                     '/tmp, /var/tmp and /dev/shm, root\'s PATH, home folders and shell startup files, log files '
                     'readable or writable by all, default umask. ' + _SEC),
]

IR_EXTRA_ACTIONS = [
    dict(name='ir_web_attacks', title='Attacks in web server logs', category='Incident investigation', use_sudo=True,
         command_template=_IR_WEB_ATTACKS, timeout_seconds=300,
         parameters=[{'name': 'days', 'type': 'int', 'min': 1, 'max': 90, 'default': 7,
                      'description': 'Access logs changed in the last N days (up to 300000 lines per file)'}],
         description='Reads the nginx, Apache, lighttpd and Caddy access logs (also rotated .gz) and finds SQL '
                     'injection, path traversal, command injection, Log4Shell, web-shell requests, probing for '
                     'secrets (.env, .git, backups), security scanners and login brute force. Attacks answered '
                     'with 2xx are FAIL (check whether they worked). REC webattack records per address: '
                     'analyze_batches shows addresses attacking several servers. Read-only.'),
    dict(name='ir_cryptominer', title='Cryptominer check', category='Incident investigation', use_sudo=True,
         command_template=_IR_CRYPTOMINER,
         description='Known miner programs and command-line options (xmrig, kinsing, stratum pools, ...), '
                     'high-CPU processes running from temporary or deleted files, connections to mining pool '
                     'ports, cron jobs and services that download and run code, /etc/ld.so.preload (used to hide '
                     'miners), huge pages and the msr module, executables in temporary folders. Read-only.'),
    dict(name='ir_process_detail', title='One process in depth', category='Incident investigation', use_sudo=True,
         command_template=_IR_PROCESS_DETAIL,
         parameters=[{'name': 'pid', 'type': 'int', 'min': 1, 'max': 4194304, 'description': 'Process ID'}],
         description='Everything about one process: command line, program and SHA-256 (also when deleted), '
                     'owning package, user, capabilities, start time, working folder, cgroup/service, parents '
                     'and children, network connections, open files, libraries mapped from unusual places, '
                     'LD_PRELOAD. Other environment variables are not shown (they may hold secrets). Read-only.'),
    dict(name='ir_preserve_evidence', title='Preserve volatile evidence', category='Incident investigation',
         risk='write', use_sudo=True, command_template=_IR_PRESERVE, timeout_seconds=300,
         description='Before anything is restarted or cleaned: saves processes (with SHA-256 of every running '
                     'program), network connections, logged-in users and logins, open deleted files, kernel '
                     'modules, mounts, scheduled jobs, services, firewall rules, the last 5000 journal lines and '
                     'LD_PRELOAD settings into /var/tmp/sw-evidence-<host>-<time>.tar.gz (root only) with a '
                     'SHA256SUMS file, and prints the archive hash. Changes nothing else.'),
]

CHECK_ACTIONS = TROUBLESHOOT_ACTIONS + SECURITY_EXTRA_ACTIONS + IR_EXTRA_ACTIONS
