"""
More starter actions: day-to-day troubleshooting, security audits and investigation
steps that the earlier modules did not cover.

Troubleshooting: search a log file or the journal, what changed recently, I/O and
memory pressure, storage health, PostgreSQL / MySQL / Redis health, the network path
to a host, whether scheduled jobs ran, and more of Docker (one container in detail,
disk usage, events). Two small fixes: reload a service after a configuration test,
and shrink the journal.

Security audit (read-only, OK/WARN/FAIL/INFO lines): sudo rules, patch status,
secrets left readable, boot integrity and disk encryption, and fingerprints of the
main configuration files to find the hosts that drifted.

Incident investigation: sweep for an indicator (hash, address, domain, file name),
one file or one account in depth, a timeline between two moments, rootkit
cross-checks, audit log queries and signs of movement to other servers. Containment
(risk "critical"): freeze or kill one process, quarantine one file.

Not here on purpose: isolating a host, blocking an address and locking an account.
They need the firewall and account commands that the default deny policy forbids to
agents, and an action must not get around the policy by another spelling.

Scripts are written as readable shell and joined by ops_actions._sh(); the rules of
ir_actions.py apply (one line, no secrets printed, protected paths declared in
policy_exempt_paths).
"""
from ops_actions import _HOST_OR_IP, _sh

_TEXT = r'[ -~]{2,120}'  # printable ASCII: searched as a fixed string, never as a pattern
_UNIT = r'[A-Za-z0-9][A-Za-z0-9@._:-]{0,80}'
_CONTAINER = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
_HOURS = {'name': 'hours', 'type': 'int', 'min': 1, 'max': 720, 'default': 24, 'description': 'How many hours back'}

# ---------------------------------------------------------------------------
# Troubleshooting
# ---------------------------------------------------------------------------

_LOG_SEARCH = _sh(r'''
F=<<file>>; T=<<text>>; N=<<lines>>; C=<<context>>; M=<<match>>;
[ -f "$F" ] || { echo "FAIL no file $F"; exit 1; };
case $F in *.gz) R=zcat;; *) R=cat;; esac; I=-F; [ "$M" = ignore_case ] && I=-iF;
# sudo logs this very command line, with the text in it: leave those lines out
t=$($R -- "$F" 2>/dev/null | grep $I -- "$T" | grep -vcE 'COMMAND=.*sh -c ');
echo "INFO $t matching lines in $F ($(du -h -- "$F" | cut -f1), last written $(date -r "$F" '+%Y-%m-%d %H:%M'))";
[ "$t" -gt 0 ] || exit 0;
echo "== first match"; $R -- "$F" | grep -n $I -- "$T" | grep -vE 'COMMAND=.*sh -c ' | head -n 1 | cut -c1-600;
echo "== last $N matches"; $R -- "$F" | grep -n $I -C "$C" -- "$T" | grep -vE 'COMMAND=.*sh -c ' | tail -n "$((N * (2 * C + 1)))" | cut -c1-600
''', 'file', 'text', 'lines', 'context', 'match')

_JOURNAL_SEARCH = _sh(r'''
U=<<unit>>; T=<<text>>; H=<<hours>>; P=<<priority>>; N=<<lines>>;
command -v journalctl >/dev/null 2>&1 || { echo "FAIL this server has no systemd journal: use log_search on a file under /var/log"; exit 1; };
set -- --since "-${H}h" --no-pager -o short-iso; [ -n "$U" ] && set -- "$@" -u "$U"; [ "$P" != all ] && set -- "$@" -p "$P";
# sudo logs this very command line, with the text in it: leave those lines out
o=$(journalctl "$@" 2>/dev/null | grep -vE '^-- |COMMAND=.*sh -c ');
[ -n "$T" ] && o=$(printf '%s\n' "$o" | grep -iF -- "$T");
n=$(printf '%s\n' "$o" | grep -c .);
echo "INFO $n lines${U:+ from $U}${T:+ containing \"$T\"} in the last $H hours (priority: $P)";
[ "$n" -gt 0 ] || exit 0;
echo "== most frequent messages (numbers replaced by N)";
printf '%s\n' "$o" | sed -E 's/^[^ ]+ [^ ]+ //; s/\[[0-9]+\]//; s/[0-9]+/N/g' | cut -c1-160 | sort | uniq -c | sort -rn | head -n 10;
echo "== last $N lines"; printf '%s\n' "$o" | tail -n "$N" | cut -c1-500
''', 'unit', 'text', 'hours', 'priority', 'lines')

_RECENT_CHANGES = _sh(r'''
H=<<hours>>; since=$(( $(date +%s) - H * 3600 )); J=""; command -v journalctl >/dev/null 2>&1 && J=1;
echo "== running since"; echo "INFO up since $(uptime -s 2>/dev/null || who -b | awk '{print $3, $4}'), kernel $(uname -r)";
[ -n "$J" ] && journalctl --list-boots --no-pager 2>/dev/null | tail -n 3 | sed 's/^/  boot /';
echo "== packages installed, updated or removed";
if [ -f /var/log/dpkg.log ]; then s=$(date -d "@$since" '+%Y-%m-%d %H:%M:%S');
for f in /var/log/dpkg.log.1 /var/log/dpkg.log; do [ -f "$f" ] && awk -v s="$s" '($1 " " $2) >= s && $3 ~ /^(install|upgrade|remove|purge)$/ {print "  " $1, $2, $3, $4, ($3 == "upgrade" ? $5 " -> " $6 : ($3 == "install" ? $6 : $5))}' "$f"; done | tail -n 40;
elif command -v rpm >/dev/null 2>&1; then rpm -qa --qf '%{INSTALLTIME} %{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk -v s="$since" '$1 >= s' | sort -n | tail -n 40 |
while read t p; do echo "  $(date -d "@$t" '+%Y-%m-%d %H:%M') installed or updated $p"; done;
elif [ -f /var/log/apk.log ]; then tail -n 40 /var/log/apk.log | sed 's/^/  /'; else echo "INFO no package log found"; fi;
echo "== configuration files changed under /etc";
find /etc -xdev -type f -mmin "-$((H * 60))" ! -name mtab ! -name 'ld.so.cache' ! -name 'resolv.conf' -printf '%TY-%Tm-%Td %TH:%TM %u %p\n' 2>/dev/null | sort | tail -n 40 | sed 's/^/  /';
if [ -n "$J" ]; then L=$(journalctl --since "-${H}h" --no-pager -o short-iso 2>/dev/null);
echo "== services started, stopped or failed";
printf '%s\n' "$L" | grep -E 'systemd\[1\]: (Started|Stopped|Reloaded|Failed to start) |Main process exited|Failed with result' | grep -vE 'Session [0-9]+|[Uu]ser (Manager|Runtime|Slice)|user@|\.scope|\.mount|run-' | tail -n 40 | cut -c1-200 | sed 's/^/  /';
echo "== commands run as root with sudo";
printf '%s\n' "$L" | grep -E 'sudo(\[[0-9]+\])?: .*COMMAND=' | grep -vE 'COMMAND=[^ ]*sh -c ' | sed -E 's/^([^ ]+) [^ ]+ sudo[^:]*: +/\1 /' | tail -n 20 | cut -c1-220 | sed 's/^/  /'; fi;
if command -v docker >/dev/null 2>&1; then echo "== containers started or stopped";
timeout 20 docker events --since "${H}h" --until 0s --filter type=container --filter event=start --filter event=die --filter event=oom --format '{{.Time}} {{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}' 2>/dev/null | sed 's/<no value>//' | tail -n 30 |
while read t a n x; do echo "  $(date -d "@$t" '+%Y-%m-%d %H:%M:%S') $a $n${x:+ (exit code $x)}"; done; fi;
echo "== logins"; last -n 15 -F 2>/dev/null | grep -v '^$' | head -n 15 | sed 's/^/  /'; true
''', 'hours')

_IO_PRESSURE = _sh(r'''
psi() { awk -v w="$1" '/^some/ {split($2, a, "="); split($3, b, "="); printf "%s %s pressure: work waited %s%% of the last 10 s, %s%% of the last minute\n", (a[2] > 10 ? "WARN" : "OK"), w, a[2], b[2]}' /proc/pressure/$1; };
if [ -r /proc/pressure/cpu ]; then psi cpu; psi memory; psi io; else echo "INFO the kernel gives no pressure information (older than 4.20, or PSI is off)"; fi;
pio() { for d in /proc/[0-9]*; do awk -v p="${d#/proc/}" '/^read_bytes/ {r = $2} /^write_bytes/ {w = $2} END {if (NR) print p, r + 0, w + 0}' "$d/io" 2>/dev/null; done; };
d1=$(cat /proc/diskstats); c1=$(awk '/^cpu / {print $2 + $3 + $4 + $5 + $6 + $7 + $8, $6}' /proc/stat); p1=$(pio); sleep 5;
d2=$(cat /proc/diskstats); c2=$(awk '/^cpu / {print $2 + $3 + $4 + $5 + $6 + $7 + $8, $6}' /proc/stat); p2=$(pio);
echo "$c1 $c2" | awk '{t = $3 - $1; w = (t > 0) ? ($4 - $2) * 100 / t : 0; printf "%s CPU time waiting for disk over 5 s: %.1f%%\n", (w > 20 ? "WARN" : "OK"), w}';
echo "== disks over 5 seconds (busy: share of time with requests in progress; wait: time per request)";
printf '%s\n===\n%s\n' "$d1" "$d2" | awk '$0 == "===" {x = 1; next} !x {r[$3] = $4; rt[$3] = $7; w[$3] = $8; wt[$3] = $11; io[$3] = $13; next}
$3 !~ /^(loop|ram|sr|fd|zram)/ {n = ($4 - r[$3]) + ($8 - w[$3]); b = ($13 - io[$3]) / 50; if (n == 0 && b < 1) next; l = n ? (($7 - rt[$3]) + ($11 - wt[$3])) / n : 0;
printf "%s %-10s %5.1f%% busy, %6.1f requests/s, %6.1f ms wait\n", ((b > 85 || l > 100) ? "WARN" : "INFO"), $3, b, n / 5, l; s++} END {if (!s) print "OK no disk activity worth showing"}';
echo "== processes reading or writing most over 5 seconds";
printf '%s\n===\n%s\n' "$p1" "$p2" | awk '$0 == "===" {x = 1; next} !x {r[$1] = $2; w[$1] = $3; next} ($1 in r) {a = $2 - r[$1]; b = $3 - w[$1]; if (a + b > 1048576) printf "%d %s %.1f %.1f\n", a + b, $1, a / 5242880, b / 5242880}' | sort -rn | head -n 8 |
while read t p a b; do echo "  pid $p $(cat /proc/$p/comm 2>/dev/null): read $a MB/s, written $b MB/s"; done | grep . || echo "  none above 1 MB";
echo "== memory"; awk '/^(MemAvailable|SwapTotal|SwapFree|Dirty|Writeback):/ {v[$1] = $2} END {printf "INFO %d MB available, swap used %d of %d MB, %d MB waiting to be written to disk\n", v["MemAvailable:"] / 1024, (v["SwapTotal:"] - v["SwapFree:"]) / 1024, v["SwapTotal:"] / 1024, (v["Dirty:"] + v["Writeback:"]) / 1024}' /proc/meminfo
''')

_STORAGE_HEALTH = _sh(r'''
echo "== filesystems mounted read-only (the kernel does this after disk errors)";
o=$(awk '$4 ~ /(^|,)ro(,|$)/ && $3 !~ /^(squashfs|iso9660|tmpfs|proc|sysfs|cgroup2?|overlay|erofs|ramfs|devtmpfs|nsfs|autofs|efivarfs|securityfs)$/ && $2 !~ /^\/(sys|proc|snap|run\/credentials|boot\/efi)/ {print "FAIL " $2 " (" $1 ", " $3 ") is read-only: see kernel_errors"}' /proc/mounts);
echo "${o:-OK none}";
echo "== /etc/fstab against what is mounted";
o=$(awk '$1 !~ /^#/ && NF >= 4 && $2 ~ /^\// && $4 !~ /noauto/ {print $2}' /etc/fstab 2>/dev/null | while read m; do mountpoint -q "$m" 2>/dev/null || echo "FAIL $m is in /etc/fstab but not mounted"; done);
echo "${o:-OK every filesystem of /etc/fstab is mounted}";
echo "== space and inodes over 85%";
o=$( (df -hP -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR > 1 && $5 + 0 >= 85 {print (($5 + 0 >= 95) ? "FAIL" : "WARN") " " $6 ": " $5 " of space used, " $4 " free"}';
df -iP -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR > 1 && $5 + 0 >= 85 {print "WARN " $6 ": " $5 " of inodes used (too many small files)"}') );
echo "${o:-OK none}";
o=$(awk '$3 ~ /^(nfs4?|cifs|smb3|glusterfs|ceph|fuse\.sshfs)$/ {print $2, $3}' /proc/mounts);
if [ -n "$o" ]; then echo "== network filesystems"; echo "$o" | while read m t; do if timeout 5 stat -t "$m" >/dev/null 2>&1; then echo "OK $t $m answers"; else echo "FAIL $t $m does not answer within 5 s: stale, or its server is unreachable"; fi; done; fi;
if grep -q '^md' /proc/mdstat 2>/dev/null; then echo "== software RAID";
awk '/^md/ {d = $1; s = $0} /\[[U_]+\]/ {if ($0 ~ /_/) print "FAIL " d " is degraded: " $NF " (" s ")"; else print "OK " d " " $NF} /recovery|resync/ {print "INFO " d " " $0}' /proc/mdstat; fi;
if command -v lvs >/dev/null 2>&1; then o=$(lvs --noheadings --separator '|' -o vg_name,lv_name,lv_attr,data_percent,metadata_percent 2>/dev/null | tr -d ' ' | awk -F'|' '$3 ~ /^t/ {print (($4 + 0 > 85 || $5 + 0 > 85) ? "WARN" : "OK") " thin pool " $1 "/" $2 ": data " $4 "%, metadata " $5 "%"}');
[ -n "$o" ] && { echo "== LVM thin pools (a full pool stops every volume in it)"; echo "$o"; }; fi;
for f in /sys/fs/ext4/*/errors_count; do [ -r "$f" ] || continue; n=$(cat "$f"); d=${f%/errors_count}; [ "$n" -gt 0 ] && echo "FAIL ext4 on ${d##*/} recorded $n errors: check the disk and run fsck at the next maintenance"; done;
command -v zpool >/dev/null 2>&1 && { echo "== ZFS"; zpool status -x 2>&1 | head -n 15; };
command -v btrfs >/dev/null 2>&1 && awk '$3 == "btrfs" {print $2}' /proc/mounts | sort -u | while read m; do btrfs device stats "$m" 2>/dev/null | awk -v m="$m" '$2 + 0 > 0 {print "FAIL btrfs " m ": " $1 " = " $2}'; done;
echo "== disks (SMART)";
if command -v smartctl >/dev/null 2>&1; then for d in $(lsblk -dn -o NAME,TYPE 2>/dev/null | awk '$2 == "disk" {print $1}'); do r=$(smartctl -H "/dev/$d" 2>/dev/null | grep -iE 'overall-health|SMART Health Status' | sed 's/.*: *//');
case $r in PASSED|OK) echo "OK $d: $r";; '') echo "INFO $d: no SMART answer (virtual disk or RAID controller)";; *) echo "FAIL $d: SMART says $r";; esac; done;
else echo "INFO smartctl is not installed (package smartmontools): disk health not read"; fi; true
''')

_PG_HEALTH = _sh(r'''
command -v psql >/dev/null 2>&1 || { echo "INFO psql is not installed on this server (PostgreSQL in a container is not covered: use docker_logs)"; exit 0; };
id postgres >/dev/null 2>&1 || { echo "FAIL there is no postgres user on this server"; exit 1; };
q() { printf '%s\n' "$1" | (cd /tmp && timeout 20 su -s /bin/sh postgres -c 'psql -XAtq -F " | " -v ON_ERROR_STOP=1' 2>&1); };
v=$(q 'select version()') || { echo "FAIL cannot connect as postgres: $(echo "$v" | head -n 1 | cut -c1-200)"; exit 1; };
echo "OK $(echo "$v" | cut -d' ' -f1-2), up since $(q 'select date_trunc($$second$$, pg_postmaster_start_time())')";
set -- $(q 'select count(*), (select setting from pg_settings where name = $$max_connections$$) from pg_stat_activity' | tr -d '|');
[ "$1" -gt $(( $2 * 8 / 10 )) ] && echo "WARN $1 of $2 connections in use: close to the limit (too many clients, or connections not returned to the pool)" || echo "OK $1 of $2 connections in use";
echo "== connections by state"; q 'select coalesce(state, $$background$$), count(*) from pg_stat_activity group by 1 order by 2 desc' | sed 's/^/  /';
o=$(q 'select pid, usename, datname, date_trunc($$second$$, now() - query_start), state, replace(replace(left(query, 100), chr(10), $$ $$), chr(13), $$ $$) from pg_stat_activity where state <> $$idle$$ and pid <> pg_backend_pid() and now() - query_start > interval $$5 minutes$$ and backend_type = $$client backend$$ order by 4 desc limit 10');
if [ -n "$o" ]; then echo "WARN statements running or open for more than 5 minutes (pid | user | database | time | state | statement):"; echo "$o" | sed 's/^/  /'; else echo "OK nothing has run for more than 5 minutes"; fi;
n=$(q 'select count(*) from pg_locks where not granted'); [ "$n" -gt 0 ] && echo "WARN $n lock requests are waiting: a session holds a lock others need (often idle in transaction above)" || echo "OK no session waits for a lock";
if [ "$(q 'select pg_is_in_recovery()')" = t ]; then l=$(q 'select coalesce(extract(epoch from now() - pg_last_xact_replay_timestamp())::int, -1)');
if [ "$l" -lt 0 ]; then echo "WARN replica: nothing replayed yet"; elif [ "$l" -gt 300 ]; then echo "WARN replica: last change replayed $l s ago (lagging, or the primary is idle)"; else echo "OK replica: last change replayed $l s ago"; fi;
else o=$(q 'select client_addr, state, coalesce(pg_wal_lsn_diff(pg_current_wal_lsn(), replay_lsn), 0)::bigint / 1048576 from pg_stat_replication');
if [ -n "$o" ]; then echo "== replicas (address | state | MB behind)"; echo "$o" | sed 's/^/  /'; else echo "INFO primary without replicas"; fi; fi;
echo "== databases (name | size | deadlocks | transaction age)";
q 'select d.datname, pg_size_pretty(pg_database_size(d.datname)), s.deadlocks, age(d.datfrozenxid) from pg_database d join pg_stat_database s on s.datname = d.datname where not d.datistemplate order by pg_database_size(d.datname) desc limit 8' | sed 's/^/  /';
a=$(q 'select max(age(datfrozenxid)) from pg_database'); [ "$a" -gt 1500000000 ] && echo "FAIL transaction age $a: close to wraparound at 2 billion, run VACUUM (autovacuum is not keeping up)"; true
''')

_MYSQL_HEALTH = _sh(r'''
M=$(command -v mysql || command -v mariadb) || { echo "INFO no mysql or mariadb client on this server (a database in a container is not covered: use docker_logs)"; exit 0; };
q() { timeout 20 "$M" -N -B -e "$1" 2>&1; };
v=$(q 'select version()'); case $v in *ERROR*|'') echo "FAIL cannot connect as root through the local socket: $(echo "$v" | head -n 1 | cut -c1-160). This check needs socket login for root or a client configuration file for root"; exit 1;; esac;
s=$(q 'show global status'); g=$(q 'show global variables'); sv() { printf '%s\n' "$s" | awk -v k="$1" '$1 == k {print $2; exit}'; }; gv() { printf '%s\n' "$g" | awk -v k="$1" '$1 == k {print $2; exit}'; };
echo "OK $v, up $(( $(sv Uptime) / 3600 )) h";
c=$(sv Threads_connected); m=$(gv max_connections);
[ "$c" -gt $(( m * 8 / 10 )) ] && echo "WARN $c of $m connections in use: close to the limit" || echo "OK $c of $m connections in use ($(sv Threads_running) running, most ever $(sv Max_used_connections))";
echo "INFO $(sv Slow_queries) slow queries, $(sv Aborted_connects) failed connection attempts, $(sv Aborted_clients) connections dropped by clients since start";
o=$(q 'select id, user, db, time, state, replace(left(info, 100), char(10), " ") from information_schema.processlist where command not in ("Sleep", "Binlog Dump", "Binlog Dump GTID", "Daemon") and time > 60 order by time desc limit 10');
if [ -n "$o" ]; then echo "WARN statements running for more than 60 s (id, user, database, seconds, state, statement):"; echo "$o" | sed 's/^/  /'; else echo "OK nothing has run for more than 60 s"; fi;
n=$(q 'select count(*) from information_schema.innodb_trx where trx_state = "LOCK WAIT"'); [ "${n:-0}" -gt 0 ] 2>/dev/null && echo "WARN $n transactions wait for a row lock" || echo "OK no transaction waits for a lock";
r=$(q 'show replica status\G'); case $r in *ERROR*|'') r=$(q 'show slave status\G');; esac;
if printf '%s' "$r" | grep -q '_IO_Running'; then rv() { printf '%s\n' "$r" | awk -F': ' -v k="$1" '$1 ~ k "$" {print $2; exit}'; };
io=$(rv '(Slave|Replica)_IO_Running'); sq=$(rv '(Slave|Replica)_SQL_Running'); b=$(rv 'Seconds_Behind_(Master|Source)');
if [ "$io" = Yes ] && [ "$sq" = Yes ]; then [ "${b:-0}" -gt 300 ] 2>/dev/null && echo "WARN replica is $b s behind" || echo "OK replica runs, $b s behind";
else echo "FAIL replication is stopped (IO thread: $io, SQL thread: $sq): $(rv 'Last_(IO_|SQL_)?Error' | cut -c1-200)"; fi; else echo "INFO not a replica"; fi;
echo "== largest databases (MB)"; q 'select table_schema, round(sum(data_length + index_length) / 1048576) from information_schema.tables group by 1 order by 2 desc limit 6' | sed 's/^/  /'; true
''')

_REDIS_HEALTH = _sh(r'''
P=<<port>>; C=$(command -v redis-cli || command -v valkey-cli) || { echo "INFO no redis-cli on this server (Redis in a container is not covered: use docker_logs)"; exit 0; };
# The password, when one is set, is read from the server's own configuration and never printed
a=$(awk '$1 == "requirepass" {gsub(/"/, "", $2); print $2}' /etc/redis/redis.conf /etc/redis.conf /etc/valkey/valkey.conf 2>/dev/null | tail -n 1);
r() { if [ -n "$a" ]; then REDISCLI_AUTH="$a" timeout 10 "$C" --no-auth-warning -p "$P" "$@" 2>&1; else timeout 10 "$C" -p "$P" "$@" 2>&1; fi; };
p=$(r ping);
if [ "$p" != PONG ] && [ -n "$a" ]; then k=$a; a=""; if [ "$(r ping)" = PONG ]; then p=PONG; echo "WARN the configuration sets a password but the running Redis asks for none: it was not restarted after the change";
else a=$k; fi; fi;
[ "$p" = PONG ] || { echo "FAIL Redis on port $P does not answer: $(echo "$p" | head -n 1 | cut -c1-120)"; exit 1; };
i=$(r info | tr -d '\r'); g() { printf '%s\n' "$i" | awk -F: -v k="$1" '$1 == k {print $2; exit}'; };
echo "OK $(g redis_version) answers, up $(( $(g uptime_in_seconds) / 3600 )) h, role $(g role), $(g instantaneous_ops_per_sec) commands/s";
u=$(g used_memory); m=$(g maxmemory); pol=$(g maxmemory_policy);
if [ "${m:-0}" -gt 0 ]; then [ "$u" -gt $(( m / 10 * 9 )) ] && echo "WARN memory $(g used_memory_human) of $(g maxmemory_human): at the limit, policy $pol ($(g evicted_keys) keys evicted so far)" || echo "OK memory $(g used_memory_human) of $(g maxmemory_human), policy $pol";
else echo "INFO memory $(g used_memory_human), no maxmemory set: Redis grows until the server runs out"; fi;
echo "INFO fragmentation ratio $(g mem_fragmentation_ratio), $(g connected_clients) clients ($(g blocked_clients) blocked), $(g rejected_connections) connections refused since start";
[ "$(g rdb_last_bgsave_status)" = ok ] || echo "FAIL the last snapshot to disk failed (disk full, or no memory to fork): data is not being saved";
[ "$(g aof_enabled)" = 1 ] && [ "$(g aof_last_write_status)" != ok ] && echo "FAIL the last write to the append-only file failed";
if [ "$(g role)" = slave ]; then [ "$(g master_link_status)" = up ] && echo "OK replica linked to $(g master_host), last contact $(g master_last_io_seconds_ago) s ago" || echo "FAIL replica has lost its primary $(g master_host)"; else echo "INFO $(g connected_slaves) replicas connected"; fi;
echo "INFO $(r slowlog len) entries in the slow log";
echo "== keys per database"; printf '%s\n' "$i" | grep '^db[0-9]' | sed 's/^/  /'; true
''', 'port')

_PATH_TRACE = _sh(r'''
H=<<target>>;
if command -v mtr >/dev/null 2>&1; then echo "== mtr (10 probes per hop: loss on the last hop is what matters)"; timeout 70 mtr -rwbc 10 -- "$H" 2>&1 | tail -n 32;
elif command -v traceroute >/dev/null 2>&1; then echo "== traceroute"; timeout 70 traceroute -w 2 -q 1 -m 30 -- "$H" 2>&1 | tail -n 32;
elif command -v tracepath >/dev/null 2>&1; then echo "== tracepath"; timeout 70 tracepath -m 30 -- "$H" 2>&1 | tail -n 34;
else echo "INFO none of mtr, traceroute or tracepath is installed; route used:"; ip route get "$(getent ahosts "$H" | awk 'NR == 1 {print $1}')" 2>&1 | head -n 2; fi;
command -v ping >/dev/null 2>&1 || exit 0;
echo "== ping"; o=$(ping -c 5 -i 0.3 -W 2 -- "$H" 2>&1 | tail -n 2); echo "$o" | sed 's/^/  /';
case $o in *' 0% packet loss'*) ;; *'100% packet loss'*) echo "INFO no answer to ping (often filtered): the size test below is skipped"; exit 0;; *) echo "WARN packets are lost on the way";; esac;
echo "== largest packet that passes without being split"; m="";
for s in 1472 1452 1392 1372 1272 1172; do if ping -c 1 -W 2 -M do -s $s -- "$H" >/dev/null 2>&1; then m=$((s + 28)); break; fi; done;
case $m in 1500) echo "OK full-size packets (1500 bytes) pass";; '') echo "WARN not even 1200-byte packets pass unsplit";; *) echo "WARN only packets up to $m bytes pass: a tunnel or VPN on the way lowers the MTU (connections that hang on large transfers)";; esac
''', 'target')

_TIMER_STATUS = _sh(r'''
if [ -d /run/systemd/system ]; then echo "== systemd timers (next and last run)"; systemctl list-timers --all --no-pager 2>/dev/null | head -n 40 | cut -c1-200;
echo "== jobs started by timers that ended with an error";
o=$(for t in $(systemctl list-units --type=timer --all --no-legend --plain 2>/dev/null | awk '{print $1}'); do u=$(systemctl show -p Unit --value "$t" 2>/dev/null); [ -n "$u" ] || continue;
r=$(systemctl show -p Result --value "$u" 2>/dev/null); [ -z "$r" ] || [ "$r" = success ] || echo "FAIL $u (timer $t): last result $r, exit status $(systemctl show -p ExecMainStatus --value "$u" 2>/dev/null): service_diagnose shows its log"; done);
echo "${o:-OK none}"; fi;
echo "== cron";
if pgrep -x cron >/dev/null 2>&1 || pgrep -x crond >/dev/null 2>&1; then echo "OK the cron daemon runs"; else echo "WARN no cron daemon runs: cron jobs are not started (systemd timers are not affected)"; fi;
L=$(journalctl -t CRON -t cron -t crond --since -24h --no-pager -o cat 2>/dev/null); [ -n "$L" ] || L=$(cat /var/log/cron /var/log/syslog 2>/dev/null | grep -E 'CRON|crond' | tail -n 5000);
echo "== cron jobs started in the last 24 hours (runs, user: command)";
o=$(printf '%s\n' "$L" | sed -n 's/.*(\([^)]*\)) CMD (\(.*\))$/\1: \2/p' | cut -c1-140 | sort | uniq -c | sort -rn | head -n 25); echo "${o:-INFO none found in the logs}";
echo "== cron errors"; o=$(printf '%s\n' "$L" | grep -iE 'error|failed|bad (minute|hour|day|command|username)|cannot|permission denied' | tail -n 10 | cut -c1-200); echo "${o:-OK none}"
''')

_DOCKER_INSPECT = _sh(r'''
c=<<container>>; docker inspect -- "$c" >/dev/null 2>&1 || { echo "FAIL no container $c on this server"; exit 1; };
f() { docker inspect --format "$1" -- "$c" 2>/dev/null; };
echo "image: $(f '{{.Config.Image}}') ($(f '{{.Image}}' | cut -c8-19))";
echo "state: $(f '{{.State.Status}}, started {{.State.StartedAt}}, restarted {{.RestartCount}} times, last exit code {{.State.ExitCode}}')";
[ "$(f '{{.State.OOMKilled}}')" = true ] && echo "FAIL it was killed for using more memory than its limit";
e=$(f '{{.State.Error}}'); [ -n "$e" ] && echo "FAIL start error: $e";
echo "health: $(f '{{if .State.Health}}{{.State.Health.Status}}, {{.State.Health.FailingStreak}} failures in a row{{else}}no health check defined{{end}}')";
f '{{if .State.Health}}{{range .State.Health.Log}}{{.ExitCode}} {{.Output}}{{println}}{{end}}{{end}}' | grep . | tail -n 2 | cut -c1-300 | sed 's/^/  last check: exit /';
echo "restart policy: $(f '{{.HostConfig.RestartPolicy.Name}}'), runs as: $(f '{{if .Config.User}}{{.Config.User}}{{else}}root (image default){{end}}'), privileged: $(f '{{.HostConfig.Privileged}}'), network: $(f '{{.HostConfig.NetworkMode}}')";
echo "command: $(f '{{.Path}} {{join .Args " "}}' | cut -c1-300)";
echo "limits: $(f '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}} {{if .HostConfig.PidsLimit}}{{.HostConfig.PidsLimit}}{{else}}0{{end}}' | awk '{printf "memory %s, CPUs %s, processes %s", ($1 > 0 ? int($1 / 1048576) " MB" : "none"), ($2 > 0 ? $2 / 1000000000 : "none"), ($3 > 0 ? $3 : "none")}')";
echo "compose project: $(f '{{index .Config.Labels "com.docker.compose.project"}}') service: $(f '{{index .Config.Labels "com.docker.compose.service"}}')";
echo "== ports"; f '{{range $p, $b := .NetworkSettings.Ports}}{{$p}} -> {{range $b}}{{.HostIp}}:{{.HostPort}} {{end}}{{println}}{{end}}' | grep . | sed 's/^/  /';
echo "== networks"; f '{{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{$v.IPAddress}}{{println}}{{end}}' | grep . | sed 's/^/  /';
echo "== mounts"; f '{{range .Mounts}}{{.Type}} {{.Source}} -> {{.Destination}} ({{if .RW}}read-write{{else}}read-only{{end}}){{println}}{{end}}' | grep . | sed 's/^/  /';
echo "== environment (names only: values can hold secrets)"; f '{{range .Config.Env}}{{println .}}{{end}}' | sed 's/=.*//' | grep . | tr '\n' ' '; echo;
p=$(f '{{.LogPath}}'); [ -f "$p" ] && echo "log file: $(( $(stat -c %s "$p") / 1048576 )) MB (limit: $(f '{{index .HostConfig.LogConfig.Config "max-size"}}' | grep . || echo none))"; true
''', 'container')

_DOCKER_DISK = _sh(r'''
command -v docker >/dev/null 2>&1 || { echo "INFO Docker is not installed on this server"; exit 0; };
d=$(docker info --format '{{.DockerRootDir}}' 2>/dev/null) || { echo "FAIL the Docker daemon does not answer"; exit 1; };
df -hP "$d" | awk -v d="$d" 'NR == 2 {print (($5 + 0 >= 90) ? "FAIL" : (($5 + 0 >= 80) ? "WARN" : "OK")) " filesystem of " d ": " $5 " used, " $4 " free"}';
echo "== what Docker uses"; docker system df 2>&1 | sed 's/^/  /';
echo "INFO $(docker images -f dangling=true -q | wc -l) images without a tag, $(docker volume ls -f dangling=true -q | wc -l) volumes no container uses, $(docker ps -a -f status=exited -q | wc -l) stopped containers (what a clean-up would free; it is not run here)";
echo "== largest images"; docker images --format '{{.Size}} {{.Repository}}:{{.Tag}} ({{.CreatedSince}})' | sort -hr | head -n 10 | sed 's/^/  /';
echo "== containers: data written inside the container (lost when it is removed)"; docker ps -a --size --format '{{.Size}} {{.Names}}' | sort -hr | head -n 10 | sed 's/^/  /';
echo "== container log files over 100 MB"; o=$(for c in $(docker ps -aq); do p=$(docker inspect --format '{{.LogPath}}' "$c" 2>/dev/null); [ -f "$p" ] || continue; s=$(stat -c %s "$p");
[ "$s" -gt 104857600 ] && echo "WARN $(docker inspect --format '{{.Name}}' "$c" | sed 's#^/##'): $((s / 1048576)) MB: set max-size in its logging options"; done);
echo "${o:-OK none}"
''')

_DOCKER_EVENTS = _sh(r'''
H=<<hours>>; command -v docker >/dev/null 2>&1 || { echo "INFO Docker is not installed on this server"; exit 0; };
o=$(timeout 40 docker events --since "${H}h" --until 0s --filter type=container --format '{{.Time}}|{{.Action}}|{{.Actor.Attributes.name}}|{{.Actor.Attributes.exitCode}}' 2>&1 | sed 's/<no value>//' | grep -vE '\|exec_(create|start|die)|\|(attach|resize|top)\|');
[ -n "$o" ] || { echo "OK no container started, stopped or changed health in the last $H hours"; exit 0; };
printf '%s\n' "$o" | awk -F'|' '$2 == "die" && $4 != "0" {d[$3]++; x[$3] = $4} $2 == "oom" {m[$3]++} $2 == "start" {s[$3]++} $2 ~ /unhealthy/ {u[$3]++}
END {for (c in m) print "FAIL " c ": killed " m[c] " times for exceeding its memory limit"; for (c in d) print "FAIL " c ": stopped with an error " d[c] " times (last exit code " x[c] ")";
for (c in s) if (s[c] > 5) print "WARN " c ": started " s[c] " times: a restart loop (docker_logs shows why it stops)"; for (c in u) print "WARN " c ": turned unhealthy " u[c] " times"}';
echo "== events per container"; printf '%s\n' "$o" | awk -F'|' '{sub(/:.*/, "", $2); c[$3 " " $2]++} END {for (k in c) print c[k], k}' | sort -rn | head -n 25 | sed 's/^/  /';
echo "== last 20 events"; printf '%s\n' "$o" | tail -n 20 | while IFS='|' read t a n x; do echo "  $(date -d "@$t" '+%Y-%m-%d %H:%M:%S') $n $a${x:+ (exit code $x)}"; done
''', 'hours')

_SERVICE_RELOAD = _sh(r'''
s=<<service>>; t() { o=$("$@" 2>&1) || { echo "FAIL the configuration test failed, nothing was reloaded:"; echo "$o" | tail -n 5 | sed 's/^/  /'; exit 1; }; echo "OK configuration test passed"; };
case $s in nginx) t nginx -t;; apache2) t apache2ctl -t;; httpd) t httpd -t;; haproxy) t haproxy -c -q -f /etc/haproxy/haproxy.cfg;; ssh|sshd) t sshd -t;; postfix) t postfix check;; rsyslog) t rsyslogd -N1;; esac;
if [ -d /run/systemd/system ]; then systemctl reload -- "$s" || { echo "FAIL reload failed: $(systemctl status --no-pager -n 3 -- "$s" 2>&1 | tail -n 3)"; exit 1; }; sleep 1; echo "OK $s reloaded, now $(systemctl is-active -- "$s")";
else service "$s" reload && echo "OK $s reloaded"; fi
''', 'service')

_JOURNAL_VACUUM = _sh(r'''
S=<<keep>>; command -v journalctl >/dev/null 2>&1 || { echo "FAIL this server has no systemd journal"; exit 1; };
echo "before: $(journalctl --disk-usage 2>&1 | sed 's/.*take up //'), $(df -hP /var/log | awk 'NR == 2 {print $4 " free on " $6}')";
journalctl --rotate >/dev/null 2>&1; journalctl --vacuum-size="$S" 2>&1 | tail -n 1;
echo "after: $(journalctl --disk-usage 2>&1 | sed 's/.*take up //'), $(df -hP /var/log | awk 'NR == 2 {print $4 " free on " $6}')";
echo "INFO to keep it small for good, set SystemMaxUse in /etc/systemd/journald.conf"
''', 'keep')

_T = 'Troubleshooting'

TROUBLE_MORE_ACTIONS = [
    dict(name='log_search', title='Search a log file', category='Logs', use_sudo=True, command_template=_LOG_SEARCH,
         timeout_seconds=60,
         parameters=[{'name': 'file', 'type': 'path', 'allowed_prefixes': ['/var/log/'],
                      'description': 'Log file under /var/log (also rotated .gz files)'},
                     {'name': 'text', 'type': 'pattern', 'regex': _TEXT, 'max_length': 120,
                      'description': 'Text to find, as written (not a pattern), e.g. connection refused'},
                     {'name': 'lines', 'type': 'int', 'min': 1, 'max': 200, 'default': 30,
                      'description': 'How many of the latest matches to show'},
                     {'name': 'context', 'type': 'int', 'min': 0, 'max': 5, 'default': 0,
                      'description': 'Lines to show before and after each match'},
                     {'name': 'match', 'type': 'enum', 'values': ['ignore_case', 'exact'], 'default': 'ignore_case'}],
         description='Find a text in one log file: how many lines match, the first match (when it started) and '
                     'the latest ones, with line numbers. Use it instead of reading a whole log with tail_log. '
                     'Read-only.'),
    dict(name='journal_search', title='Search the systemd journal', category='Logs', use_sudo=True,
         command_template=_JOURNAL_SEARCH, timeout_seconds=90,
         parameters=[{'name': 'unit', 'type': 'pattern', 'regex': _UNIT, 'allow_empty': True, 'default': '',
                      'description': 'Service to look at, e.g. nginx.service (empty: everything)'},
                     {'name': 'text', 'type': 'pattern', 'regex': _TEXT, 'max_length': 120, 'allow_empty': True,
                      'default': '', 'description': 'Text to find, as written (empty: every line)'},
                     _HOURS,
                     {'name': 'priority', 'type': 'enum', 'values': ['all', 'warning', 'err', 'crit'],
                      'default': 'all', 'description': 'Only messages of this priority or worse'},
                     {'name': 'lines', 'type': 'int', 'min': 1, 'max': 300, 'default': 40,
                      'description': 'How many of the latest lines to show'}],
         description='Journal lines of one service or the whole server, filtered by text, time and priority: the '
                     'count, the most frequent messages (numbers replaced, so repeats group together) and the '
                     'latest lines. Read-only.'),
    dict(name='recent_changes', title='What changed on this server recently', category=_T, use_sudo=True,
         command_template=_RECENT_CHANGES, timeout_seconds=90, parameters=[_HOURS],
         description='"It worked yesterday": reboots, packages installed, updated or removed, files changed '
                     'under /etc, services started, stopped or failed, commands run with sudo, containers '
                     'started or stopped and logins, in the last N hours. Read-only.'),
    dict(name='io_pressure', title='Is the server waiting for disk, memory or CPU', category=_T, use_sudo=True,
         command_template=_IO_PRESSURE, timeout_seconds=40,
         description='Measured over 5 seconds: pressure (share of time work waited for CPU, memory or disk), '
                     'CPU time spent waiting for disk, per disk how busy it is and how long a request waits, '
                     'the processes reading or writing most, swap in use. Finds "slow, but CPU is idle". '
                     'Read-only.'),
    dict(name='storage_health', title='Storage health', category=_T, use_sudo=True,
         command_template=_STORAGE_HEALTH, timeout_seconds=90,
         description='Filesystems that turned read-only, /etc/fstab entries not mounted, space and inodes over '
                     '85%, network filesystems that do not answer (stale NFS), degraded software RAID, LVM thin '
                     'pools filling up, ext4 error counters, ZFS and btrfs errors, and SMART health when '
                     'smartctl is installed. Read-only.'),
    dict(name='postgres_health', title='PostgreSQL health', category='Databases', use_sudo=True,
         command_template=_PG_HEALTH, timeout_seconds=90,
         description='A PostgreSQL server installed on the host: connections against the limit and by state, '
                     'statements running or open for more than 5 minutes (first 100 characters), sessions '
                     'waiting for locks, replication state and lag, database sizes, deadlocks and transaction '
                     'age (wraparound). Connects as the postgres user through the local socket. Read-only.'),
    dict(name='mysql_health', title='MySQL / MariaDB health', category='Databases', use_sudo=True,
         command_template=_MYSQL_HEALTH, timeout_seconds=90,
         description='A MySQL or MariaDB server installed on the host: connections against the limit, slow '
                     'queries, failed connections, statements running for more than 60 s (first 100 '
                     'characters), row lock waits, replication threads and lag, largest databases. Connects as '
                     'root through the local socket. Read-only.'),
    dict(name='redis_health', title='Redis / Valkey health', category='Databases', use_sudo=True,
         command_template=_REDIS_HEALTH, timeout_seconds=60,
         parameters=[{'name': 'port', 'type': 'int', 'min': 1, 'max': 65535, 'default': 6379}],
         description='A Redis or Valkey server on the host: answers, memory against maxmemory and the eviction '
                     'policy, fragmentation, clients, refused connections, whether the last save to disk worked, '
                     'replication link, slow log size, keys per database. Uses the password from the server\'s '
                     'own configuration file, which is never printed. Read-only.'),
    dict(name='path_trace', title='Network path to a host', category=_T, use_sudo=True,
         command_template=_PATH_TRACE, timeout_seconds=150,
         parameters=[{'name': 'target', 'type': 'pattern', 'regex': _HOST_OR_IP, 'max_length': 253,
                      'description': 'Host name or IP address'}],
         description='Where packets to a host go and where they are lost or slow (mtr, traceroute or '
                     'tracepath, whichever is installed), packet loss with ping, and the largest packet that '
                     'passes unsplit: a lowered MTU on a tunnel or VPN makes connections hang on large '
                     'transfers. Use net_check first for "can it connect at all". Read-only.'),
    dict(name='timer_status', title='Did scheduled jobs run', category=_T, use_sudo=True,
         command_template=_TIMER_STATUS, timeout_seconds=60,
         description='systemd timers with their last and next run, jobs started by timers that ended with an '
                     'error, whether the cron daemon runs, which cron jobs were started in the last 24 hours '
                     '(and how often) and cron errors. security_cron lists what is scheduled; this shows '
                     'whether it ran. Read-only.'),
    dict(name='docker_inspect', title='One container in detail', category='Docker', use_sudo=True,
         command_template=_DOCKER_INSPECT, timeout_seconds=40,
         parameters=[{'name': 'container', 'type': 'pattern', 'regex': _CONTAINER, 'description': 'Container name or ID'}],
         description='Image, state, restarts, exit code, memory kills, health check with its last output, '
                     'restart policy, user, command, limits, Compose project, ports, networks, mounts, the '
                     'names of its environment variables (never the values) and the size of its log file. '
                     'Read-only.'),
    dict(name='docker_disk_usage', title='What Docker uses on disk', category='Docker', use_sudo=True,
         command_template=_DOCKER_DISK, timeout_seconds=120,
         description='Free space where Docker keeps its data, space used by images, containers, volumes and '
                     'build cache, what a clean-up would free (untagged images, unused volumes, stopped '
                     'containers), the largest images, data written inside containers and container log files '
                     'over 100 MB. Nothing is removed. Read-only.'),
    dict(name='docker_events', title='Container events', category='Docker', use_sudo=True,
         command_template=_DOCKER_EVENTS, timeout_seconds=60,
         parameters=[{'name': 'hours', 'type': 'int', 'min': 1, 'max': 168, 'default': 24, 'description': 'How many hours back'}],
         description='What happened to containers in the last N hours: memory kills, stops with an error, '
                     'restart loops and health changes are flagged, then events per container and the last 20 '
                     'events. Read-only.'),
    dict(name='service_reload', title='Reload a service after testing its configuration', category='Services',
         use_sudo=True, risk='write', command_template=_SERVICE_RELOAD, timeout_seconds=60,
         parameters=[{'name': 'service', 'type': 'enum',
                      'values': ['nginx', 'apache2', 'httpd', 'haproxy', 'postfix', 'ssh', 'sshd', 'rsyslog',
                                 'php-fpm', 'chrony', 'chronyd']}],
         description='Reload one service from a fixed list so it reads its configuration again without '
                     'dropping connections. For nginx, Apache, HAProxy, sshd, Postfix and rsyslog the '
                     'configuration is tested first and nothing is reloaded when the test fails.'),
    dict(name='journal_vacuum', title='Shrink the systemd journal', category='Logs', use_sudo=True, risk='write',
         command_template=_JOURNAL_VACUUM, timeout_seconds=120,
         parameters=[{'name': 'keep', 'type': 'enum', 'values': ['200M', '500M', '1G', '2G'], 'default': '500M',
                      'description': 'Size the journal is cut down to (oldest entries go first)'}],
         description='Free space on a filling disk by cutting the systemd journal down to a size; the oldest '
                     'entries are deleted. Shows the journal size and free space before and after.'),
]

# ---------------------------------------------------------------------------
# Security audit
# ---------------------------------------------------------------------------

_SUDO_ESCAPES = ('vi|vim|view|nano|emacs|less|more|man|find|awk|gawk|sed|tar|zip|unzip|python[0-9.]*|perl|ruby|lua|'
                 'bash|sh|dash|zsh|ksh|env|nmap|ftp|gdb|git|docker|podman|kubectl|tee|cp|mv|chmod|chown|dd|rsync|'
                 'scp|ssh|apt|apt-get|yum|dnf|pip[0-9.]*|mount|su|strace|nice|timeout|xargs|make|openssl|socat|nc|'
                 'curl|wget|crontab|systemctl|journalctl|visudo')

_SECURITY_SUDOERS = _sh(r'''
command -v sudo >/dev/null 2>&1 || { echo "INFO sudo is not installed on this server"; exit 0; };
echo "INFO $(sudo -V 2>/dev/null | head -n 1)";
F=$(ls /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -vE '(~|\.bak|\.orig|\.rpm(new|save)|\.dpkg-[a-z]+)$');
for f in $F; do p=$(stat -c '%a %U' "$f"); case $p in '440 root'|'400 root'|'640 root'|'600 root') ;; *) echo "FAIL $f has permissions $p: it must belong to root and not be writable or readable by others";; esac; done;
A=$(cat $F 2>/dev/null | sed 's/[[:space:]]*#[^0-9i@].*//; s/^#$//' | grep -vE '^[[:space:]]*$');
R=$(printf '%s\n' "$A" | grep -vE '^[[:space:]]*(Defaults|[A-Za-z_]+_Alias|[#@]include)');
echo "== who may run commands as root (rules: $(printf '%s\n' "$R" | grep -c .))";
printf '%s\n' "$R" | while IFS= read -r l; do [ -n "$l" ] || continue; w=${l%%[[:space:]]*}; c=${l#*=}; x=INFO; n="";
case $c in *NOPASSWD*) x=WARN; n=" without a password";; esac;
if printf '%s' "$c" | grep -qE '(^|[ :,)])ALL[[:space:]]*$'; then case $w in root|%sudo|%wheel|%admin) [ -n "$n" ] && { x=FAIL; n="$n: everyone in this group becomes root with no check"; };; *) [ -n "$n" ] && x=FAIL; n="$n: full root for $w";; esac;
elif printf '%s' "$c" | grep -qE "(^|[/ ,:])(SUDO_ESCAPES)( |,|$)"; then x=WARN; n="$n: a program in this rule can start a shell or write any file, which makes it full root";
elif printf '%s' "$c" | grep -q '\*'; then x=WARN; n="$n: wildcard in a command (extra arguments are often a way to root)"; fi;
echo "$x $(printf '%s' "$l" | tr -s '[:space:]' ' ' | cut -c1-200)$n";
printf 'REC\tsudo\twho=%s\trule=%s\n' "$w" "$(printf '%s' "$c" | tr -s '[:space:]' ' ' | cut -c1-150)"; done;
echo "== commands in the rules that someone other than root can change";
o=$(printf '%s\n' "$R" | grep -oE '(^|[ ,:=])/[A-Za-z0-9_./+-]+' | sed 's/^[ ,:=]//' | sort -u | while read b; do [ -e "$b" ] || { echo "WARN $b does not exist: whoever can create it gets root"; continue; };
p=$(stat -L -c '%U %a' "$b"); case $p in (root\ *[0145][0145]) ;; (*) echo "FAIL $b ($p) can be replaced by a user other than root";; esac; done); echo "${o:-OK none}";
echo "== settings";
printf '%s\n' "$A" | grep -E '^[[:space:]]*Defaults' | grep -E '!authenticate' | sed 's/^/FAIL no password asked at all: /';
printf '%s\n' "$A" | grep -E '^[[:space:]]*Defaults' | grep -E '!env_reset|setenv|env_keep.*(LD_|PYTHONPATH|PERL5LIB|BASH_ENV)' | sed 's/^/WARN the environment is passed to root (a way to run code as root): /';
printf '%s\n' "$A" | grep -qE '^[[:space:]]*Defaults.*(logfile|log_output|syslog)' && echo "OK sudo logging is configured" || echo "INFO sudo logs to syslog by default only: consider Defaults logfile or log_output";
printf '%s\n' "$A" | grep -qE '^[[:space:]]*Defaults.*use_pty' && echo "OK use_pty is set" || echo "INFO use_pty is not set (it stops a program started with sudo from keeping the terminal)";
printf '%s\n' "$A" | grep -E '^[#@]include' | sed 's/^/INFO /';
for g in sudo wheel admin; do m=$(getent group $g | cut -d: -f4); [ -n "$m" ] && echo "INFO members of $g: $m"; done; true
'''.replace('SUDO_ESCAPES', _SUDO_ESCAPES))

_SECURITY_PATCH = _sh(r'''
. /etc/os-release 2>/dev/null; r=$(uname -r); nk=""; rb=no; t="";
if command -v dpkg >/dev/null 2>&1; then nk=$(dpkg -l 'linux-image-[0-9]*' 2>/dev/null | awk '/^ii/ {sub(/^linux-image-/, "", $2); print $2}' | sort -V | tail -n 1); t=$(stat -c %Y /var/lib/dpkg/status 2>/dev/null);
elif command -v rpm >/dev/null 2>&1; then nk=$(rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' kernel-core kernel 2>/dev/null | grep -v 'not installed' | sort -V | tail -n 1); t=$(rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -n 1); fi;
echo "== kernel and reboot";
if [ -n "$nk" ] && [ "$nk" != "$r" ]; then echo "WARN running kernel $r, newest installed $nk: a reboot is needed to use it"; rb=yes; else echo "OK running kernel $r${nk:+ is the newest installed}"; fi;
[ -f /var/run/reboot-required ] && { echo "WARN the system asks for a reboot: $(cat /var/run/reboot-required.pkgs 2>/dev/null | sort -u | head -n 8 | tr '\n' ' ')"; rb=yes; };
command -v needs-restarting >/dev/null 2>&1 && { needs-restarting -r >/dev/null 2>&1 || { echo "WARN needs-restarting says a reboot is required"; rb=yes; }; };
echo "INFO up $(awk '{print int($1 / 86400)}' /proc/uptime) days";
echo "== updates"; d="";
if [ -n "$t" ]; then d=$(( ($(date +%s) - t) / 86400 )); [ "$d" -gt 45 ] && echo "WARN no package was installed or updated for $d days" || echo "OK packages were last installed or updated $d days ago"; fi;
a=no;
if command -v apt-get >/dev/null 2>&1; then grep -rqsE 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d && a=yes;
elif command -v dnf >/dev/null 2>&1; then for u in dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer; do systemctl is-enabled "$u" >/dev/null 2>&1 && a=yes; done; fi;
[ "$a" = yes ] && echo "OK automatic updates are configured" || echo "INFO automatic security updates are not configured (unattended-upgrades or dnf-automatic)";
if command -v dnf >/dev/null 2>&1; then c=$(timeout 60 dnf -q -C updateinfo list --security 2>/dev/null | grep -c .);
if [ "$c" -gt 0 ]; then echo "WARN $c pending security updates (from the package lists as last refreshed). CVEs fixed by them:"; timeout 60 dnf -q -C updateinfo list cves 2>/dev/null | awk '{print $1}' | sort -u | head -n 40 | tr '\n' ' '; echo;
else echo "OK no pending security updates in the package lists as last refreshed"; fi;
elif command -v debsecan >/dev/null 2>&1; then echo "-- debsecan (fixes available):"; timeout 60 debsecan --only-fixed 2>/dev/null | head -n 30 | sed 's/^/  /';
else echo "INFO pending security updates: see security_updates (CVE numbers need dnf or debsecan)"; fi;
echo "== programs still running code that was replaced by an update";
o=$(for p in /proc/[0-9]*; do grep -qE '/(usr/)?lib[^ ]*\.so[^ ]* \(deleted\)$' "$p/maps" 2>/dev/null && cat "$p/comm" 2>/dev/null; done | sort | uniq -c | sort -rn);
if [ -n "$o" ]; then echo "WARN $(echo "$o" | grep -c .) programs still use libraries from before the update (the fix is not active in them until they restart):"; echo "$o" | head -n 15 | awk '{print "  " $2 " (" $1 " processes)"}'; else echo "OK no running program uses a replaced library"; fi;
echo "== release"; e="";
case "$ID:$VERSION_ID" in ubuntu:14.04|ubuntu:16.04|ubuntu:18.04|ubuntu:20.04) e="standard support has ended (updates only with Ubuntu Pro)";; ubuntu:*.10|ubuntu:23.04|ubuntu:21.04) e="an interim release, supported for 9 months only";;
debian:[1-9]|debian:10|debian:11) e="no longer gets security updates";; centos:[5-8]) e="end of life";; rhel:[5-7]*|ol:[5-7]*) e="past its maintenance support (updates only with extended support)";; amzn:2018*|amzn:1) e="end of life";; esac;
[ -n "$e" ] && echo "FAIL $PRETTY_NAME: $e" || echo "INFO $PRETTY_NAME${SUPPORT_END:+, supported until $SUPPORT_END}";
printf 'REC\tpatch\tkernel=%s\treboot_needed=%s\tdays_since_update=%s\trelease=%s\n' "$r" "$rb" "$d" "$ID $VERSION_ID"
''')

_SECURITY_SECRETS = _sh(r'''
D="/home /root /opt /srv /var/www /etc";
echo "== private keys every user can read";
o=$(find $D -xdev -type f -size -64k -perm -004 \( -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' -o -name '*.pem' -o -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' -o -name '*.kdbx' \) 2>/dev/null | head -n 300 |
while IFS= read -r f; do case $f in (*.pem|*.key) grep -q 'PRIVATE KEY' "$f" 2>/dev/null || continue;; esac; echo "FAIL $(stat -c '%a %U' "$f") $f"; done); echo "${o:-OK none}";
echo "== files that usually hold passwords or tokens, readable by every user";
o=$(find $D -xdev -type f -perm -004 \( -name '.env' -o -name '.env.*' -o -name '.pgpass' -o -name '.netrc' -o -name '.my.cnf' -o -name '.git-credentials' -o -name '.htpasswd' -o -name 'wp-config.php' -o -name 'kubeconfig' -o -name '*.tfstate' -o -name 'secrets.y*ml' -o -name '.dockercfg' -o -name 'credentials' -path '*/.aws/*' -o -name 'config.json' -path '*/.docker/*' -o -name 'config' -path '*/.kube/*' \) 2>/dev/null | head -n 100 | while IFS= read -r f; do echo "WARN $(stat -c '%a %U' "$f") $f"; done); echo "${o:-OK none}";
echo "== shell history files other users can read";
o=$(find /home /root -xdev -maxdepth 2 -type f -name '.*_history' -perm /044 2>/dev/null | while IFS= read -r f; do echo "WARN $(stat -c '%a %U' "$f") $f"; done); echo "${o:-OK none}";
echo "== SSH private keys without a passphrase";
o=$(for f in /root/.ssh/* /home/*/.ssh/*; do [ -f "$f" ] || continue; head -c 60 "$f" 2>/dev/null | grep -q 'PRIVATE KEY' || continue; ssh-keygen -y -P '' -f "$f" >/dev/null 2>&1 && echo "WARN $f: anyone who can read it can use it"; done); echo "${o:-OK none}";
echo "== passwords and tokens on command lines (every user sees them with ps)";
o=$(for d in /proc/[0-9]*; do [ "${d#/proc/}" = "$$" ] && continue; c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null); if printf '%s' "$c" | grep -qiE '(--?[a-z_-]*(pass(word|wd)?|token|secret|api[_-]?key)[= ]+|(pass(word|wd)?|token|secret|api[_-]?key)=)[^ ]'; then
echo "WARN pid ${d#/proc/} ($(cat "$d/comm" 2>/dev/null)): $(printf '%s' "$c" | sed -E 's/((pass(word|wd)?|token|secret|api[_-]?key)[= ]+)[^ ]+/\1*****/Ig' | cut -c1-160)"; fi; done); echo "${o:-OK none}";
echo "== secrets written in service files every user can read";
o=$(grep -rIlsE '^(Environment|ExecStart)[^#]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)[A-Z_]*=' /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system 2>/dev/null | sort -u | head -n 30 | while IFS= read -r f; do [ "$(( $(stat -L -c '%a' "$f") % 10 ))" -ge 4 ] && echo "WARN $f: use EnvironmentFile with mode 600, or systemd credentials"; done); echo "${o:-OK none}";
echo "INFO only places and permissions are reported, never the content"
''')

_SECURITY_BOOT = _sh(r'''
echo "== Secure Boot"; sb=unknown;
if [ -d /sys/firmware/efi ]; then v=$(od -An -t u1 -j 4 -N 1 /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | tr -d ' ');
if [ "$v" = 1 ]; then echo "OK Secure Boot is on"; sb=on; elif [ "$v" = 0 ]; then echo "WARN Secure Boot is off: a changed boot loader or kernel would start without a check"; sb=off; else echo "INFO EFI system, Secure Boot state could not be read"; fi;
else echo "INFO started without EFI (legacy BIOS or a virtual machine): no Secure Boot"; sb=no-efi; fi;
l=$(sed 's/.*\[\(.*\)\].*/\1/' /sys/kernel/security/lockdown 2>/dev/null); echo "INFO kernel lockdown: ${l:-not available}";
[ "$(cat /sys/module/module/parameters/sig_enforce 2>/dev/null)" = Y ] && echo "OK only signed kernel modules can be loaded" || echo "INFO unsigned kernel modules can be loaded (module.sig_enforce is off)";
[ "$(cat /proc/sys/kernel/modules_disabled 2>/dev/null)" = 1 ] && echo "OK loading kernel modules is switched off";
c=$(cat /proc/cmdline); for o in init= selinux=0 apparmor=0 audit=0 mitigations=off nokaslr module.sig_enforce=0 lockdown=none; do case " $c " in *" $o"*) echo "WARN the kernel was started with $o";; esac; done;
if grep -rqsE 'password_pbkdf2|^[[:space:]]*password ' /boot/grub/grub.cfg /boot/grub2/grub.cfg /boot/grub2/user.cfg /etc/grub.d 2>/dev/null; then echo "OK the boot loader asks for a password to change boot options"; else echo "INFO the boot loader has no password: someone at the console can start a root shell (matters for physical servers)"; fi;
[ -e /sys/class/tpm/tpm0 ] && echo "INFO TPM $(cat /sys/class/tpm/tpm0/tpm_version_major 2>/dev/null) present" || echo "INFO no TPM";
echo "== disk encryption"; re=no;
n=$(lsblk -rno TYPE 2>/dev/null | grep -c '^crypt$'); echo "INFO $n encrypted volumes are open";
s=$(findmnt -no SOURCE / 2>/dev/null); if [ -n "$s" ] && lsblk -sno TYPE "$s" 2>/dev/null | grep -q crypt; then echo "OK the root filesystem is encrypted"; re=yes;
else echo "INFO the root filesystem (${s:-unknown}) is not encrypted inside the server (the cloud or hypervisor may encrypt the disk underneath)"; fi;
for w in $(awk 'NR > 1 && $2 == "partition" {print $1}' /proc/swaps); do lsblk -sno TYPE "$w" 2>/dev/null | grep -q crypt && echo "OK swap $w is encrypted" || echo "WARN swap $w is not encrypted: memory (keys, passwords) is written to disk in clear"; done;
printf 'REC\tboot\tsecure_boot=%s\troot_encrypted=%s\tlockdown=%s\n' "$sb" "$re" "${l:-none}"
''')

_CONFIG_FILES = ('/etc/ssh/sshd_config /etc/ssh/ssh_config /etc/sudoers /etc/pam.d/sshd /etc/pam.d/sudo /etc/pam.d/su '
                 '/etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/system-auth /etc/pam.d/password-auth '
                 '/etc/login.defs /etc/nsswitch.conf /etc/sysctl.conf /etc/security/limits.conf '
                 '/etc/security/access.conf /etc/security/pwquality.conf /etc/security/faillock.conf '
                 '/etc/audit/auditd.conf /etc/rsyslog.conf /etc/systemd/journald.conf /etc/chrony.conf '
                 '/etc/chrony/chrony.conf /etc/crontab /etc/nginx/nginx.conf /etc/apache2/apache2.conf '
                 '/etc/httpd/conf/httpd.conf /etc/docker/daemon.json /etc/selinux/config /etc/default/grub '
                 '/etc/profile /etc/bash.bashrc /etc/bashrc /etc/environment /etc/ld.so.preload /etc/ld.so.conf '
                 '/etc/hosts.allow /etc/hosts.deny /etc/shells /etc/securetty')
_CONFIG_DIRS = ('/etc/sudoers.d /etc/ssh/sshd_config.d /etc/sysctl.d /etc/cron.d /etc/audit/rules.d /etc/pam.d '
                '/etc/security/limits.d /etc/modprobe.d /etc/ld.so.conf.d /etc/profile.d /etc/rsyslog.d')

_CONFIG_FINGERPRINT = _sh(r'''
# Comments and blank lines are left out, so files that differ only in comments count as the same
echo "== files (fingerprint of the settings, last change)";
for f in CONFIG_FILES; do [ -f "$f" ] || continue; h=$(sed 's/[[:space:]]*#.*//; /^[[:space:]]*$/d' "$f" 2>/dev/null | sha256sum | cut -c1-16);
echo "INFO $h $(stat -c %y "$f" | cut -c1-16) $f"; printf 'REC\tconfig\tname=%s\tsha256=%s\n' "$f" "$h"; done;
echo "== folders (fingerprint of all files together, number of files)";
for d in CONFIG_DIRS; do [ -d "$d" ] || continue; l=$(find "$d" -maxdepth 1 -type f ! -name '*.bak' ! -name '*~' ! -name '*.dpkg-*' ! -name '*.rpm*' 2>/dev/null | sort);
if [ -n "$l" ]; then h=$(for x in $l; do echo "== ${x##*/}"; sed 's/[[:space:]]*#.*//; /^[[:space:]]*$/d' "$x" 2>/dev/null; done | sha256sum | cut -c1-16); n=$(echo "$l" | grep -c .); else h=empty; n=0; fi;
echo "INFO $h $n files $d/"; printf 'REC\tconfig\tname=%s/\tsha256=%s\n' "$d" "$h"; done;
echo "INFO run this on a group and pass the batch_id to analyze_batches: its inventory shows, per file, which hosts differ from the others"
'''.replace('CONFIG_FILES', _CONFIG_FILES).replace('CONFIG_DIRS', _CONFIG_DIRS))

_SECM = ' Read-only; runs as root. Output lines start with OK, WARN, FAIL or INFO.'
_KEY_PATHS = ['/root/', '/home/*/.ssh/']

SECURITY_MORE_ACTIONS = [
    dict(name='security_sudoers', title='Security audit: sudo rules', category='Security audit', use_sudo=True,
         command_template=_SECURITY_SUDOERS, timeout_seconds=60,
         policy_exempt_paths=['/etc/sudoers', '/etc/sudoers.d/'],
         description='Who can become root and how: every sudo rule with what makes it dangerous (no password, '
                     'full root for a user, programs that can start a shell or write any file, wildcards), '
                     'commands in rules that a non-root user can replace, permissions of the sudo files, '
                     'settings that skip the password or pass the environment to root, and the members of '
                     'sudo, wheel and admin. Prints REC sudo records: analyze_batches shows rules that exist '
                     'on only a few hosts.' + _SECM),
    dict(name='security_patch_status', title='Security audit: patch status', category='Security audit', use_sudo=True,
         command_template=_SECURITY_PATCH, timeout_seconds=180,
         description='Running kernel against the newest installed one and whether a reboot is needed, days '
                     'since packages were last updated, whether automatic updates are configured, CVE numbers '
                     'of pending security updates (dnf, or debsecan when installed), programs still running '
                     'libraries that an update replaced (the fix is not active until they restart), and '
                     'whether the release still gets updates. Nothing is refreshed or installed. REC patch '
                     'records: analyze_batches shows which hosts run which kernel and need a reboot.' + _SECM),
    dict(name='security_secrets_exposure', title='Security audit: secrets left readable', category='Security audit',
         use_sudo=True, command_template=_SECURITY_SECRETS, timeout_seconds=240, policy_exempt_paths=_KEY_PATHS,
         description='Private keys and files that usually hold passwords or tokens (.env, .pgpass, .netrc, '
                     'cloud and Docker credentials, kubeconfig, Terraform state, wp-config.php) that every user '
                     'can read, under /home, /root, /opt, /srv, /var/www and /etc; shell histories others can '
                     'read; SSH private keys without a passphrase; passwords on command lines; secrets in '
                     'world-readable service files. Reports places and permissions only, never the content.'
                     + _SECM),
    dict(name='security_boot_integrity', title='Security audit: boot integrity and disk encryption',
         category='Security audit', use_sudo=True, command_template=_SECURITY_BOOT, timeout_seconds=60,
         policy_exempt_paths=['/boot/'],
         description='Secure Boot, kernel lockdown, whether unsigned kernel modules can be loaded, kernel start '
                     'options that switch protections off, boot loader password, TPM, and whether the root '
                     'filesystem and swap are encrypted. REC boot records for analyze_batches.' + _SECM),
    dict(name='config_fingerprint', title='Security audit: configuration drift', category='Security audit',
         use_sudo=True, command_template=_CONFIG_FINGERPRINT, timeout_seconds=60,
         policy_exempt_paths=['/etc/sudoers', '/etc/sudoers.d/', '/etc/ssh/'],
         description='A fingerprint (hash of the settings, comments ignored) of the main configuration files '
                     'and folders: SSH, sudo, PAM, login and password rules, sysctl, auditing, logging, time, '
                     'cron, web servers, Docker, SELinux, boot and shell start-up files. No content is printed. '
                     'Run it on a group and pass the batch_id to analyze_batches: for every file its inventory '
                     'lists which hosts have which fingerprint, so the hosts that drifted stand out.' + _SECM),
]

# ---------------------------------------------------------------------------
# Incident investigation
# ---------------------------------------------------------------------------

# Lines of the logs that are this tool's own commands (sudo logs every command line, with the
# value searched for in it): never evidence
_OWN = "grep -vE 'COMMAND=[^ ]*sh -c |[(]command continued[)]'"

_IR_IOC = _sh(r'''
K=<<kind>>; V=<<value>>;
hit() { echo "FAIL $1: $(printf '%s' "$2" | cut -c1-220)"; printf 'REC\tioc\tkind=%s\tvalue=%s\twhere=%s\tflag=ioc_match\n' "$K" "$V" "$1"; };
# text in logs, configuration, scheduled jobs, command lines and shell histories
sweep() { G=$1;
for f in $(grep -rIls $G -- "$V" /var/log 2>/dev/null | head -n 30); do c=$(grep $G -- "$V" "$f" | OWN | grep -c .); [ "$c" -gt 0 ] && hit "log $f" "$c lines, last: $(grep $G -- "$V" "$f" | OWN | tail -n 1)"; done;
for f in /var/log/*.gz /var/log/*/*.gz; do [ -f "$f" ] || continue; c=$(zcat -f -- "$f" 2>/dev/null | grep $G -- "$V" | OWN | grep -c .); [ "$c" -gt 0 ] && hit "log $f" "$c lines"; done;
if command -v journalctl >/dev/null 2>&1; then j=$(timeout 60 journalctl --since -30d --no-pager -o short-iso 2>/dev/null | grep $G -- "$V" | OWN); [ -n "$j" ] && hit "journal (last 30 days)" "$(printf '%s\n' "$j" | grep -c .) lines, first: $(printf '%s\n' "$j" | head -n 1)"; fi;
for f in $(grep -rIls $G -- "$V" /etc /var/spool/cron /usr/lib/systemd/system /usr/local/bin /usr/local/sbin 2>/dev/null | head -n 30); do hit "file $f" "$(grep $G -- "$V" "$f" | head -n 1)"; done;
for f in /root/.*_history /home/*/.*_history; do [ -f "$f" ] || continue; c=$(grep -c $G -- "$V" "$f"); [ "$c" -gt 0 ] && hit "shell history $f" "$c commands, last: $(grep $G -- "$V" "$f" | tail -n 1)"; done;
for d in /proc/[0-9]*; do [ "${d#/proc/}" = "$$" ] && continue; c=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null); case $c in *"sh -c K="*) continue;; esac; printf '%s' "$c" | grep -q $G -- "$V" && hit "process ${d#/proc/} ($(cat "$d/comm" 2>/dev/null))" "$c"; done; };
main() { case $K in
sha256) V=$(printf '%s' "$V" | tr 'A-F' 'a-f'); printf '%s' "$V" | grep -qE '^[0-9a-f]{64}$' || { echo "FAIL a sha256 value has 64 hexadecimal characters"; exit 1; };
# the program file may be deleted ("/path (deleted)"): hash what runs, through /proc
for d in /proc/[0-9]*; do e=$(readlink "$d/exe" 2>/dev/null) || continue; echo "${d#/proc/} $e"; done | sort -u -k2 | while read p e; do [ "$(sha256sum "/proc/$p/exe" 2>/dev/null | cut -d' ' -f1)" = "$V" ] && hit "running program $e" "pid $p (ir_process_detail shows it)"; done;
find /tmp /var/tmp /dev/shm /usr/local /opt /srv /var/www /home /root /etc/cron.d /var/spool/cron -xdev -type f -size -100M 2>/dev/null | head -n 20000 | xargs -r -d '\n' sha256sum 2>/dev/null | awk -v v="$V" '$1 == v {print substr($0, 67)}' | while IFS= read -r f; do hit "file $f" "$(stat -c '%U %a modified %y' "$f" | cut -c1-60)"; done;;
address) ss -Htanup 2>/dev/null | grep -wF -- "$V" | head -n 10 | while IFS= read -r l; do hit "network connection" "$l"; done;
ip neigh 2>/dev/null | grep -wF -- "$V" | while IFS= read -r l; do hit "neighbour table (same network)" "$l"; done; sweep -wF;;
domain) getent hosts "$V" >/dev/null 2>&1 && echo "INFO $V resolves here to $(getent hosts "$V" | awk '{print $1}' | tr '\n' ' ')"; sweep -iF;;
file_name) timeout 150 find / /tmp /var /home /dev/shm /opt /srv -xdev -name "$V" 2>/dev/null | sort -u | head -n 40 | while IFS= read -r f; do hit "file $f" "$(stat -c '%U %a modified %y' "$f" | cut -c1-60), sha256 $(sha256sum "$f" 2>/dev/null | cut -c1-64)"; done;
for d in /proc/[0-9]*; do e=$(readlink "$d/exe" 2>/dev/null); [ "${e##*/}" = "$V" ] || [ "${e##*/}" = "$V (deleted)" ] && hit "running program $e" "pid ${d#/proc/}"; done;;
text) sweep -F;; esac; };
o=$(main); [ -n "$o" ] && echo "$o"; echo "$o" | grep -q '^FAIL' || echo "OK no trace of $K $V on this server (logs, journal of 30 days, configuration, scheduled jobs, histories, processes; for sha256: running programs and files in the usual drop places)"
'''.replace('OWN', _OWN), 'kind', 'value')

_IR_FILE = _sh(r'''
f=<<file>>; [ -e "$f" ] || [ -L "$f" ] || { echo "FAIL no such file $f"; exit 1; };
stat --printf 'type: %F\nsize: %s bytes\nowner: %U:%G (%u:%g), permissions %A (%a)\nmodified: %y\nstatus changed: %z\naccessed: %x\ncreated: %w\nlinks: %h, inode %i on device %D\n' -- "$f";
[ -L "$f" ] && echo "link to: $(readlink -f -- "$f")";
m=$(stat -c %Y -- "$f"); c=$(stat -c %Z -- "$f"); [ $((c - m)) -gt 86400 ] && echo "INFO the content date is more than a day older than the last status change: the file was moved, had its permissions changed, or had its date set back";
case $(stat -c %y -- "$f") in *.000000000*) echo "INFO the modification time has no fraction of a second: set by a tool (unpacked archive, touch), not by an ordinary write";; esac;
a=$(lsattr -d -- "$f" 2>/dev/null | cut -d' ' -f1); [ -n "$a" ] && echo "attributes: $a"; case $a in *i*) echo "WARN the immutable attribute is set: not even root can change or delete it until it is removed (attackers use it to protect their files)";; esac;
p=$(stat -c %a -- "$f"); case $p in [2467]???) echo "WARN SUID or SGID bit set: it runs with the rights of its owner";; esac; case $p in *[2367]) echo "WARN every user can write to it";; esac;
k=$(getcap -- "$f" 2>/dev/null); [ -n "$k" ] && echo "WARN capabilities: $k";
if [ -d "$f" ]; then echo "== newest entries of the folder ($(ls -A -- "$f" | wc -l) in total)"; ls -lAt --time-style=long-iso -- "$f" | sed -n '2,13p'; exit 0; fi;
[ -f "$f" ] || exit 0; h="";
if [ "$(stat -c %s -- "$f")" -le 524288000 ]; then h=$(sha256sum -- "$f" | cut -d' ' -f1); echo "sha256: $h"; echo "md5: $(md5sum -- "$f" | cut -d' ' -f1)"; else echo "INFO larger than 500 MB: not hashed"; fi;
command -v file >/dev/null 2>&1 && echo "content: $(file -b -- "$f" | cut -c1-200)";
case $(head -c 2 -- "$f" 2>/dev/null) in '#!') echo "runs with: $(head -n 1 -- "$f" | cut -c1-100)";; esac;
r=$(readlink -f -- "$f"); o=$(dpkg -S "$r" 2>/dev/null | cut -d: -f1 | head -n 1); [ -z "$o" ] && command -v rpm >/dev/null 2>&1 && o=$(rpm -qf "$r" 2>/dev/null | grep -v 'not owned');
if [ -n "$o" ]; then echo "OK belongs to package $o"; if command -v rpm >/dev/null 2>&1; then v=$(rpm -Vf "$r" 2>/dev/null | grep -F " $r"); else v=$(dpkg --verify "$o" 2>/dev/null | grep -F " $r"); fi;
[ -n "$v" ] && echo "FAIL it differs from the file the package installed: $v" || echo "OK same as the package installed";
else echo "INFO does not belong to any installed package"; fi;
u=$(for d in /proc/[0-9]*; do [ "$(readlink "$d/exe" 2>/dev/null)" = "$r" ] && echo "${d#/proc/}"; done | head -n 10 | tr '\n' ' '); [ -n "$u" ] && echo "WARN running now as pid $u(ir_process_detail shows each)";
l=$(grep -lF -- " $r" /proc/[0-9]*/maps 2>/dev/null | head -n 10 | cut -d/ -f3 | tr '\n' ' '); [ -n "$l" ] && echo "INFO loaded in memory by pid $l";
if [ -x "$f" ] && command -v strings >/dev/null 2>&1; then s=$(strings -n 8 -- "$f" 2>/dev/null | grep -oE '(https?|ftp|tcp|udp)://[A-Za-z0-9./_:%?=&-]+|\b([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{2,5}\b|stratum\+[a-z]+://[^ ]+' | sort -u | head -n 15);
[ -n "$s" ] && { echo "== addresses written in the program"; echo "$s" | sed 's/^/  /'; }; fi;
printf 'REC\tfile\tpath=%s\tsha256=%s\towner=%s\tpackage=%s\n' "$f" "$h" "$(stat -c %U -- "$f")" "${o:-none}"
''', 'file')

_IR_TIMELINE = _sh(r'''
A=<<from_hours_ago>>; B=<<to_hours_ago>>; [ "$A" -gt "$B" ] || { echo "FAIL from_hours_ago must be larger than to_hours_ago (for example 48 and 24: the day before yesterday)"; exit 1; };
now=$(date +%s); S=$(date -d "@$((now - A * 3600))" '+%Y-%m-%d %H:%M:%S'); E=$(date -d "@$((now - B * 3600))" '+%Y-%m-%d %H:%M:%S');
echo "== what happened from $S to $E ($(date +%Z))";
T=$( { find /etc /usr/bin /usr/sbin /usr/lib/systemd /usr/local /opt /srv /var/www /var/spool/cron /tmp /var/tmp /dev/shm /home /root -xdev -type f -newermt "$S" ! -newermt "$E" -printf '%TY-%Tm-%Td %TH:%TM:%.2TS file-written %u %p\n' 2>/dev/null | grep -vE ' /(home/[^/]+|root)/\.(cache|local/share|mozilla|npm|cargo|config/[^ ]*Cache)' | head -n 400;
find /etc /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin /tmp /var/tmp /dev/shm -xdev -type f -newerct "$S" ! -newerct "$E" ! -newermt "$S" -printf '%CY-%Cm-%Cd %CH:%CM:%.2CS file-moved-or-permissions %u %p\n' 2>/dev/null | head -n 200;
if command -v journalctl >/dev/null 2>&1; then journalctl --since "$S" --until "$E" --no-pager -o short-iso 2>/dev/null |
grep -E 'sshd.*(Accepted |Failed password|Invalid user)|sudo.*COMMAND=|su(\[[0-9]+\])?: .*(session opened|FAILED)|(useradd|usermod|userdel|groupadd|chage|passwd)(\[[0-9]+\])?: |systemd\[1\]: (Started|Stopped) |kernel: .*(segfault|Out of memory|Killed process)|session opened for user root' |
OWN | grep -vE 'Session [0-9]+|user@|\.scope|\.mount' | sed -E 's/^([0-9-]+)T([0-9:]+)[^ ]* [^ ]+ /\1 \2 log /' | tail -n 500; fi;
for f in /var/log/dpkg.log.1 /var/log/dpkg.log; do [ -f "$f" ] && awk -v s="$S" -v e="$E" '($1 " " $2) >= s && ($1 " " $2) <= e && $3 ~ /^(install|upgrade|remove|purge)$/ {print $1, $2, "package", $3, $4}' "$f"; done;
command -v rpm >/dev/null 2>&1 && rpm -qa --qf '%{INSTALLTIME} %{NAME}-%{VERSION}-%{RELEASE}\n' 2>/dev/null | awk -v s="$((now - A * 3600))" -v e="$((now - B * 3600))" '$1 >= s && $1 <= e' | while read t p; do echo "$(date -d "@$t" '+%Y-%m-%d %H:%M:%S') package installed-or-updated $p"; done; } | sort);
[ -n "$T" ] || { echo "OK nothing found in that time (files in the watched folders, logins, sudo, accounts, services, packages)"; exit 0; };
printf '%s\n' "$T" | awk '{c[$3]++} END {printf "INFO"; for (k in c) printf " %s %s,", c[k], k; print ""}' | sed 's/,$//';
n=$(printf '%s\n' "$T" | grep -c .); [ "$n" -gt 600 ] && echo "INFO $n entries: the last 600 are shown, narrow the time for the rest";
printf '%s\n' "$T" | tail -n 600 | cut -c1-260;
command -v journalctl >/dev/null 2>&1 || echo "INFO this server has no systemd journal: logins and sudo commands are not on the timeline, see ir_auth_events"
'''.replace('OWN', _OWN), 'from_hours_ago', 'to_hours_ago')

_IR_ROOTKIT = _sh(r'''
fl() { echo "$1 $3"; printf 'REC\trootkit\tcheck=%s\tdetail=%s\tflag=%s\n' "$2" "$(printf '%s' "$3" | cut -c1-200)" "$4"; };
main() {
echo "== processes that exist but are not listed";
top=$(ls /proc | grep -E '^[0-9]+$' | sort -n | tail -n 1);
if [ "$top" -le 300000 ]; then l=" $(ls /proc | grep -E '^[0-9]+$' | tr '\n' ' ')"; i=2; while [ "$i" -le "$top" ]; do if [ -e "/proc/$i/status" ]; then case $l in *" $i "*) ;; *) awk '/^Tgid:/ {t = $2} /^Pid:/ {p = $2} END {exit !(t == p)}' "/proc/$i/status" 2>/dev/null && ! ls /proc | grep -qx "$i" && fl FAIL hidden_process "pid $i ($(cat /proc/$i/comm 2>/dev/null)) answers but is not in the process list" hidden_proc;; esac; fi; i=$((i + 1)); done;
else echo "INFO process numbers go up to $top: the one-by-one check is skipped"; fi;
if [ -e /.dockerenv ] || [ -e /run/.containerenv ] || grep -qa 'container=' /proc/1/environ 2>/dev/null; then echo "INFO inside a container: the task count check is skipped (the kernel counts the whole machine)"; else a=$(awk '{split($4, x, "/"); print x[2]}' /proc/loadavg); b=$(cat /proc/[0-9]*/status 2>/dev/null | awk '/^Threads:/ {s += $2} END {print s + 0}'); d=$((a - b)); [ "$d" -lt 0 ] && d=$((0 - d));
[ "$d" -gt 20 ] && fl WARN thread_count "the kernel counts $a tasks, the process list adds up to $b (a small difference is normal on a busy server)" "" || echo "OK the kernel task count matches the process list ($a against $b)"; fi;
p=$(ps -e --no-headers 2>/dev/null | wc -l); q=$(ls /proc | grep -cE '^[0-9]+$'); [ $((q - p)) -gt 10 ] && fl WARN ps_count "ps lists $p processes, /proc has $q: ps may have been replaced" rootkit_sign;
echo "== listening ports that the socket tools do not show";
s=" $(ss -Hltn 2>/dev/null | awk '{n = split($4, x, ":"); print x[n]}' | sort -u | tr '\n' ' ')";
for h in $(awk 'NR > 1 && $4 == "0A" {n = split($2, x, ":"); print x[n]}' /proc/net/tcp /proc/net/tcp6 2>/dev/null | sort -u); do pt=$(printf '%d' "0x$h"); case $s in *" $pt "*) ;; *) fl FAIL hidden_port "TCP port $pt listens (kernel socket table) but ss does not show it" hidden_port;; esac; done;
echo "== libraries forced into every program";
[ -s /etc/ld.so.preload ] && fl FAIL preload "/etc/ld.so.preload loads $(tr '\n' ' ' < /etc/ld.so.preload | cut -c1-200) into every program" preload;
x=$(ldd /bin/ls 2>/dev/null | awk '$3 ~ /^\// && $3 !~ /^\/(usr\/)?lib(32|64)?\// {print $3}' | tr '\n' ' '); [ -n "$x" ] && fl FAIL odd_library "ls loads a library from an unusual place: $x" preload;
grep -rsE '^[^#]*LD_(PRELOAD|AUDIT)=' /etc/environment /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc 2>/dev/null | head -n 5 | while IFS= read -r x; do fl FAIL preload_env "$x" preload; done;
echo "== known rootkit traces";
for x in /sys/module/diamorphine /sys/module/reptile /reptile /XxJynx /usr/lib/libprocesshider.so /usr/local/lib/libprocesshider.so /lib/libprocesshider.so /dev/shm/.x /usr/bin/.sshd /usr/lib/.x; do [ -e "$x" ] && fl FAIL known_trace "$x exists" rootkit_sign; done;
find /dev -xdev -type f ! -path '/dev/shm/*' ! -path '/dev/mqueue/*' ! -path '/dev/.udev/*' 2>/dev/null | head -n 10 | while IFS= read -r x; do fl WARN file_in_dev "$x is an ordinary file in /dev (a classic hiding place)" rootkit_sign; done;
find / -xdev -maxdepth 4 \( -name '.. *' -o -name '...' -o -name '. ' -o -name '.  ' -o -name ' ' \) 2>/dev/null | head -n 10 | while IFS= read -r x; do fl WARN odd_name "\"$x\" has a name made to be overlooked" rootkit_sign; done;
echo "== entries hidden inside folders";
for x in /etc /usr /usr/bin /usr/lib /var /tmp /dev /home; do [ -d "$x" ] || continue; n=$(stat -c %h "$x"); [ "$n" -gt 1 ] || continue; c=$(find "$x" -xdev -maxdepth 1 -mindepth 1 -type d 2>/dev/null | wc -l); m=$(awk -v d="$x/" 'index($2, d) == 1 {s = substr($2, length(d) + 1); if (s !~ /\//) n++} END {print n + 0}' /proc/mounts);
[ "$n" -ne $((c + 2)) ] && [ "$n" -ne $((c + 2 - m)) ] && fl WARN link_count "$x says it has $((n - 2)) folders, $c can be listed (not meaningful on btrfs and overlay)" rootkit_sign; done;
echo "== system programs protected against change";
lsattr /usr/bin /usr/sbin /bin /sbin /etc 2>/dev/null | awk '$1 ~ /i/ {print $2}' | head -n 10 | while IFS= read -r x; do fl WARN immutable "$x is immutable: an attacker protecting a replaced file, or deliberate hardening" rootkit_sign; done;
echo "== programs inside the kernel (eBPF)";
if command -v bpftool >/dev/null 2>&1; then x=$(bpftool prog list 2>/dev/null | awk '/^[0-9]+:/ {t = $2; n = ""; for (i = 3; i <= NF; i++) if ($i == "name") n = $(i + 1); if (t ~ /kprobe|tracepoint|tracing|lsm|raw_tracepoint/) print t, n}' | sort | uniq -c | sort -rn | head -n 15);
[ -n "$x" ] && { echo "INFO eBPF programs that can watch or change what the kernel reports (security and monitoring agents use them too; an unknown name deserves a look):"; echo "$x" | sed 's/^/  /'; } || echo "OK none of the kinds that can hide activity";
else echo "INFO bpftool is not installed: eBPF programs not listed"; fi;
t=$(cat /proc/sys/kernel/tainted 2>/dev/null); [ "${t:-0}" != 0 ] && echo "INFO kernel taint value $t (ir_kernel_modules explains which modules cause it)"; };
o=$(main); echo "$o"; echo "$o" | grep -qE '^(FAIL|WARN)' || echo "OK no sign of a rootkit in these checks (a rootkit in the kernel can defeat all of them: a clean result is not proof)"
''')

_IR_AUDIT = _sh(r'''
W=<<what>>; S=<<since>>; U=<<user>>;
command -v ausearch >/dev/null 2>&1 || { echo "INFO auditd is not installed on this server (no ausearch): use ir_auth_events and journal_search"; exit 0; };
[ -s /var/log/audit/audit.log ] || { echo "WARN there is no audit log on this server: see security_auditd"; exit 0; };
case $W in logins) set -- -m USER_LOGIN,USER_AUTH,USER_START;; failed_logins) set -- -m USER_LOGIN,USER_AUTH --success no;;
account_changes) set -- -m ADD_USER,DEL_USER,ADD_GROUP,DEL_GROUP,USER_CHAUTHTOK,USER_MGMT,GRP_MGMT,ROLE_ASSIGN;; commands_as_root) set -- -m USER_CMD;;
audit_changes) set -- -m CONFIG_CHANGE,DAEMON_START,DAEMON_END,DAEMON_ABORT;; access_denied) set -- -m AVC,APPARMOR_DENIED,ANOM_ABEND,SECCOMP;; programs_run) set -- -m EXECVE;; esac;
if [ -n "$U" ]; then u=$(id -u -- "$U" 2>/dev/null) || { echo "FAIL no user $U on this server"; exit 1; }; set -- "$@" -ua "$u"; fi;
# --input-logs: without a terminal ausearch would read its standard input and find nothing
# sudo's records hold the commands of this tool too (they start with the timeout wrapper): left out
o=$(LC_ALL=C timeout 100 ausearch --input-logs -i -ts "$S" "$@" 2>/dev/null | grep '^type=' | grep -vF 'cmd=sh -c t=$(command -v timeout)');
n=$(printf '%s\n' "$o" | grep -c '^type=');
[ "$n" -gt 0 ] || { echo "OK no $W events${U:+ of $U} since $S in the audit log"; exit 0; }; echo "INFO $n audit records for $W${U:+ of $U} since $S";
echo "== most frequent (count, type, account, program, address, result)";
printf '%s\n' "$o" | awk '/^type=/ {t = $1; sub(/^type=/, "", t); a = ""; x = ""; h = ""; r = "";
for (i = 2; i <= NF; i++) {if ($i ~ /^acct=/) a = $i; else if ($i ~ /^exe=/) x = $i; else if ($i ~ /^addr=/) h = $i; else if ($i ~ /^res=/) r = $i; else if ($i ~ /^(cmd|comm)=/ && x == "") x = $i} print t, a, x, h, r}' | sort | uniq -c | sort -rn | head -n 20 | cut -c1-220 | sed 's/^/  /';
echo "== last 25 records"; printf '%s\n' "$o" | grep '^type=' | tail -n 25 | cut -c1-420
''', 'what', 'since', 'user')

_IR_LATERAL = _sh(r'''
now=$(date +%s);
echo "== SSH connections from this server to others, now";
o=$(ss -Htnp state established '( dport = :22 )' 2>/dev/null | head -n 30); if [ -n "$o" ]; then printf '%s\n' "$o" | while read a b l r p; do n=$(printf '%s' "$p" | cut -d'"' -f2); echo "WARN to $r from $l $p"; printf 'REC\toutbound\tdst=%s\tproc=%s\tflag=outbound_ssh\n' "${r%:*}" "$n"; done; else echo "OK none"; fi;
echo "== remote access and tunnel programs running";
o=$(ps -eo pid=,user=,etime=,args= 2>/dev/null | awk '{b = $4; sub(/.*\//, "", b)} b ~ /^(ssh|scp|sftp|sshpass|autossh|plink|sshuttle|chisel|socat|ngrok|frpc|proxychains4?)$/' | sed -E 's/(sshpass +-p +)[^ ]+/\1*****/' | cut -c1-200);
if [ -n "$o" ]; then printf '%s\n' "$o" | while IFS= read -r l; do case $l in *' -'[A-Za-z]*[LRDw]' '*|*chisel*|*ngrok*|*frpc*|*sshuttle*) echo "WARN tunnel or port forwarding: $l";; *) echo "INFO $l";; esac; done; else echo "OK none"; fi;
echo "== forwarded SSH agents (root on this server can use them to log in elsewhere as that person)";
o=$(find /tmp /run/user -maxdepth 3 -type s -name 'agent.*' 2>/dev/null | head -n 10); if [ -n "$o" ]; then for s in $o; do echo "WARN $s owner $(stat -c %U "$s")"; printf 'REC\tagentsock\tpath=%s\tuser=%s\tflag=agent_socket\n' "$s" "$(stat -c %U "$s")"; done; else echo "OK none"; fi;
echo "== private keys kept on this server (fingerprints: analyze_batches matches them with authorized keys on other hosts)";
for f in /root/.ssh/* /home/*/.ssh/*; do [ -f "$f" ] || continue; head -c 60 "$f" 2>/dev/null | grep -q 'PRIVATE KEY' || continue; np=no; fp="";
if ssh-keygen -y -P '' -f "$f" >/dev/null 2>&1; then np=yes; fp=$(ssh-keygen -y -P '' -f "$f" 2>/dev/null | ssh-keygen -lf - 2>/dev/null | awk '{print $2}'); elif [ -f "$f.pub" ]; then fp=$(ssh-keygen -lf "$f.pub" 2>/dev/null | awk '{print $2}'); fi;
[ "$np" = yes ] && echo "WARN $f has no passphrase ${fp}: whoever reads it can log in wherever it is accepted" || echo "INFO $f is protected by a passphrase ${fp}";
printf 'REC\tprivkey\tpath=%s\tuser=%s\tfp=%s\tflag=%s\n' "$f" "$(stat -c %U "$f")" "$fp" "$([ "$np" = yes ] && echo key_no_passphrase)"; done;
echo "== servers people connected to from here (known_hosts)";
for f in /root/.ssh/known_hosts /home/*/.ssh/known_hosts; do [ -f "$f" ] || continue; n=$(grep -c . "$f"); m=$(stat -c %Y "$f"); x=INFO; [ $((now - m)) -lt 604800 ] && x=WARN;
echo "$x $f: $n entries, last changed $(date -d "@$m" '+%Y-%m-%d %H:%M')$([ "$x" = WARN ] && echo ' (in the last 7 days)')";
grep -v '^|' "$f" | awk '{print $1}' | tr ',' '\n' | sort -u | head -n 25 | tr '\n' ' ' | sed 's/^/  /'; echo; done;
echo "== SSH client settings that reach further";
grep -HinE '^[[:space:]]*(ForwardAgent[[:space:]]+yes|ProxyJump|ProxyCommand|ControlMaster[[:space:]]+(yes|auto)|DynamicForward|RemoteForward|LocalForward)' /etc/ssh/ssh_config /etc/ssh/ssh_config.d/* /root/.ssh/config /home/*/.ssh/config 2>/dev/null | head -n 20 | cut -c1-200 | sed 's/^/INFO /';
echo "== connections to other servers in shell histories (latest)";
grep -hsE '^(sudo +)?(ssh|scp|sftp|rsync|sshpass|ansible[a-z-]*|nmap|masscan|nc|ncat) ' /root/.*_history /home/*/.*_history 2>/dev/null | sed -E 's/(sshpass +-p +)[^ ]+/\1*****/' | tail -n 25 | cut -c1-180 | sed 's/^/  /';
echo "== scanning and attack tools";
for t in nmap masscan zmap hydra medusa crackmapexec nxc responder proxychains proxychains4 chisel sshuttle; do p=$(command -v $t 2>/dev/null) || continue; if pgrep -x "$t" >/dev/null 2>&1; then echo "FAIL $t is running"; printf 'REC\ttool\tname=%s\tflag=attack_tool\n' "$t"; else echo "WARN $t is installed ($p)"; fi; done; true
''')

_IR_USER = _sh(r'''
u=<<user>>; D=<<days>>; e=$(getent passwd -- "$u") || { echo "FAIL no user $u on this server"; exit 1; };
h=$(echo "$e" | cut -d: -f6); echo "== account"; echo "$e" | awk -F: '{print "INFO uid " $3 ", gid " $4 ", home " $6 ", shell " $7 ($5 != "" ? ", name " $5 : "")}';
echo "INFO groups: $(id -nG -- "$u" 2>/dev/null)";
getent shadow -- "$u" 2>/dev/null | awk -F: '{s = ($2 == "") ? "FAIL EMPTY password" : (($2 ~ /^[!*]/) ? "INFO password locked or not set (login with a key is still possible)" : "INFO password set"); print s ", last changed " ($3 != "" ? $3 : "?")}' | while read a b; do d=${b##* }; case $d in ''|*[!0-9]*) echo "$a $b";; *) echo "$a ${b% *} $(date -d "1970-01-01 +$d days" '+%Y-%m-%d' 2>/dev/null)";; esac; done;
[ "$(echo "$e" | cut -d: -f3)" = 0 ] && [ "$u" != root ] && echo "FAIL uid 0: this account is root under another name";
echo "== what the account may run as root"; (sudo -l -U "$u" 2>/dev/null | sed -n '/may run the following/,$p' | head -n 15 | sed 's/^/  /') | grep . || echo "  nothing through sudo";
echo "== logins"; (last -n 10 -F -- "$u" 2>/dev/null | grep -v '^$' | grep -v 'begins' | sed 's/^/  /') | grep . || echo "  none recorded";
x=$(lastb -n 5 -- "$u" 2>/dev/null | grep -vc -e '^$' -e begins); [ "${x:-0}" -gt 0 ] && echo "INFO failed logins recorded (latest 5 counted): $x";
echo "== running now"; (ps -u "$u" -o pid=,etime=,args= 2>/dev/null | head -n 20 | cut -c1-180 | sed 's/^/  /') | grep . || echo "  no processes";
echo "== keys that can log in as this account (fingerprints)";
for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do [ -f "$f" ] || continue; echo "INFO $f changed $(stat -c %y "$f" | cut -c1-16)"; ssh-keygen -lf "$f" 2>/dev/null | cut -c1-160 | sed 's/^/  /'; done;
echo "== scheduled jobs"; for f in "/var/spool/cron/crontabs/$u" "/var/spool/cron/$u"; do [ -f "$f" ] && grep -vE '^[[:space:]]*(#|$)' "$f" | cut -c1-200 | sed 's/^/  /'; done; grep -rsE "^[^#]*[[:space:]]$u[[:space:]]" /etc/crontab /etc/cron.d 2>/dev/null | cut -c1-200 | sed 's/^/  /';
echo "== files written in the last $D days (home folder, newest 30)";
[ -d "$h" ] && [ "$h" != / ] && find "$h" -xdev -type f -mtime "-$D" ! -path '*/.cache/*' ! -path '*/node_modules/*' -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | sort | tail -n 30 | sed 's/^/  /';
echo "== files of this account outside its home, written in the last $D days";
find /etc /usr/local /usr/bin /usr/sbin /tmp /var/tmp /dev/shm /var/www /opt /srv -xdev -user "$u" -type f -mtime "-$D" -printf '%TY-%Tm-%Td %TH:%TM %p\n' 2>/dev/null | sort | tail -n 30 | sed 's/^/  /';
echo "== shell history";
for f in "$h"/.*_history; do [ -e "$f" ] || [ -L "$f" ] || continue; if [ -L "$f" ]; then echo "FAIL $f is a link to $(readlink "$f"): history is being thrown away"; continue; fi;
echo "INFO $f: $(grep -c . "$f") lines, last written $(stat -c %y "$f" | cut -c1-16)";
grep -nE '(curl|wget)[^|;]*\|[[:space:]]*(ba)?sh|base64 +(-d|--decode)|/dev/tcp/|nc +(-[a-z]+ +)*-e|chmod +[0-7]*[4267][0-7]{3} |chmod +[ug]\+s|history +-c|unset +HISTFILE|authorized_keys|(useradd|usermod|passwd) |/etc/(shadow|sudoers)|nmap |python[0-9.]* +-c .*(socket|pty)|mkfifo|LD_PRELOAD|insmod|xmrig|stratum' "$f" 2>/dev/null | tail -n 15 | cut -c1-200 | sed 's/^/  WARN line /'; done;
if command -v journalctl >/dev/null 2>&1; then echo "== commands run with sudo (latest)"; journalctl --since "-${D}d" --no-pager -o short-iso 2>/dev/null | grep -E "sudo(\[[0-9]+\])?: +$u : " | OWN | sed -E 's/^([^ ]+) [^ ]+ sudo[^:]*: +/\1 /' | tail -n 15 | cut -c1-220 | sed 's/^/  /'; fi; true
'''.replace('OWN', _OWN), 'user', 'days')

# -- containment (risk "critical") ------------------------------------------------------

_SHA = {'name': 'sha256', 'type': 'pattern', 'regex': '[0-9a-f]{64}', 'max_length': 64}
_QUARANTINE = 'Q=/var/lib/subnet-whisperer/quarantine;'

_IR_PROCESS_CONTROL = _sh(r'''
p=<<pid>>; H=<<sha256>>; A=<<do>>; d=/proc/$p; [ -d "$d" ] || { echo "FAIL no process $p"; exit 1; };
[ "$p" -gt 1 ] || { echo "FAIL process 1 is the system itself"; exit 1; };
h=$(sha256sum "$d/exe" 2>/dev/null | cut -d' ' -f1);
[ "$h" = "$H" ] || { echo "FAIL process $p runs a program with sha256 ${h:-(not readable: a kernel thread?)}, not the one given. The process number may belong to another program by now: run ir_process_detail again"; exit 1; };
c=$(cat "$d/comm"); case $c in sshd|systemd|systemd-journal|systemd-logind|dockerd|containerd|sudo|su|auditd|dbus-daemon|dbus-broker|agetty|login) echo "FAIL refusing to $A $c: the server, or this connection to it, depends on it"; exit 1;; esac;
q=$$; while [ "${q:-0}" -gt 1 ]; do [ "$q" = "$p" ] && { echo "FAIL process $p is the one running this action"; exit 1; }; q=$(awk '/^PPid:/ {print $2}' "/proc/$q/status" 2>/dev/null); done;
echo "INFO pid $p ($c), user $(stat -c %U "$d"), running for $(ps -o etime= -p "$p" | tr -d ' '): $(tr '\0' ' ' < "$d/cmdline" | cut -c1-200)";
case $A in
freeze) kill -STOP "$p" || exit 1; echo "OK frozen: it keeps its memory, files and connections for the investigation and does nothing until resumed (ir_process_control with do=resume)";;
resume) kill -CONT "$p" || exit 1; echo "OK resumed";;
kill) ts=$(date -u +%Y%m%dT%H%M%SZ); o=/var/tmp/sw-killed-$p-$ts; umask 077;
{ date -u; echo "pid $p sha256 $h"; echo "exe $(readlink "$d/exe")"; echo "cwd $(readlink "$d/cwd")"; echo "cmdline $(tr '\0' ' ' < "$d/cmdline")"; echo; cat "$d/status"; echo; echo "== open files"; ls -l "$d/fd" 2>/dev/null; echo; echo "== memory map"; cat "$d/maps" 2>/dev/null; echo; echo "== connections"; ss -tanup 2>/dev/null | grep "pid=$p,"; } > "$o.txt" 2>&1;
[ "$(stat -L -c %s "$d/exe" 2>/dev/null || echo 0)" -le 209715200 ] && cp -- "$d/exe" "$o.bin" 2>/dev/null && chmod 000 "$o.bin";
alive() { [ -d "$d" ] && ! grep -q '^State:[[:space:]]*Z' "$d/status" 2>/dev/null; };
kill -TERM "$p"; kill -CONT "$p" 2>/dev/null; i=0; while alive && [ $i -lt 5 ]; do sleep 1; i=$((i + 1)); done; alive && { kill -KILL "$p"; sleep 1; };
alive && { echo "FAIL process $p is still there"; exit 1; }; echo "OK process $p ended. Kept for the investigation (root only): $o.txt$([ -f "$o.bin" ] && echo " and a copy of the program, $o.bin")";
echo "INFO what started it may start it again: check ir_persistence and its parent";; esac;
printf 'REC\tcontainment\taction=%s\tpid=%s\tname=%s\tsha256=%s\n' "$A" "$p" "$c" "$h"
''', 'pid', 'sha256', 'do')

_IR_QUARANTINE = _sh(r'''
f=<<file>>; H=<<sha256>>; QDIR
[ -f "$f" ] && [ ! -L "$f" ] || { echo "FAIL $f is not an ordinary file"; exit 1; };
h=$(sha256sum -- "$f" | cut -d' ' -f1); [ "$h" = "$H" ] || { echo "FAIL $f has sha256 $h, not the one given: it changed since it was examined (run ir_file_detail again)"; exit 1; };
o=$(dpkg -S "$f" 2>/dev/null | cut -d: -f1 | head -n 1); [ -z "$o" ] && command -v rpm >/dev/null 2>&1 && o=$(rpm -qf "$f" 2>/dev/null | grep -v 'not owned');
[ -z "$o" ] || { echo "FAIL $f belongs to package $o: removing it would break the package. If it was replaced, reinstall the package instead"; exit 1; };
mkdir -p "$Q" && chmod 700 /var/lib/subnet-whisperer "$Q" || exit 1; ts=$(date -u +%Y%m%dT%H%M%SZ); t="$Q/$h.$ts";
u=$(for d in /proc/[0-9]*; do [ "$(readlink "$d/exe" 2>/dev/null)" = "$f" ] && echo "${d#/proc/}"; done | tr '\n' ' ');
(umask 077; stat --printf '%n\n%U\n%G\n%a\n%y\n' -- "$f" > "$t.info") || exit 1;
mv -- "$f" "$t" || { rm -f -- "$t.info"; echo "FAIL could not move $f"; exit 1; }; chmod 000 "$t";
echo "OK $f moved to $t (no permissions, root only). Its place, owner and permissions are recorded: ir_restore_file with sha256 $h puts it back";
[ -n "$u" ] && echo "WARN it is still running as pid ${u% }: the file is gone but the program is not (ir_process_control)";
printf 'REC\tcontainment\taction=quarantine\tpath=%s\tsha256=%s\tstored=%s\n' "$f" "$h" "$t"
'''.replace('QDIR', _QUARANTINE), 'file', 'sha256')

_IR_RESTORE = _sh(r'''
H=<<sha256>>; QDIR
i=$(ls -1 "$Q/$H".*.info 2>/dev/null | sort | tail -n 1); [ -n "$i" ] || { echo "FAIL nothing with sha256 $H is in quarantine on this server"; ls -1 "$Q" 2>/dev/null | grep -v '\.info$' | head -n 20 | sed 's/^/  in quarantine: /'; exit 1; };
t=${i%.info}; f=$(sed -n 1p "$i"); o=$(sed -n 2p "$i"); g=$(sed -n 3p "$i"); m=$(sed -n 4p "$i");
case $f in /*) ;; *) echo "FAIL the record $i is damaged"; exit 1;; esac; case $m in ''|*[!0-7]*) echo "FAIL the record $i is damaged"; exit 1;; esac;
[ -e "$f" ] && { echo "FAIL $f exists again: move it away first, nothing is overwritten"; exit 1; };
[ "$(sha256sum -- "$t" | cut -d' ' -f1)" = "$H" ] || { echo "FAIL the file in quarantine no longer has that sha256"; exit 1; };
mv -- "$t" "$f" && chown -- "$o:$g" "$f" && chmod "$m" -- "$f" || { echo "FAIL could not put $f back"; exit 1; }; rm -f -- "$i";
echo "OK $f is back with owner $o:$g and permissions $m";
printf 'REC\tcontainment\taction=restore\tpath=%s\tsha256=%s\n' "$f" "$H"
'''.replace('QDIR', _QUARANTINE), 'sha256')

_IRC = 'Incident investigation'
_IRNOTE = (' Read-only; runs as root; changes nothing. Prints REC records for analyze_batches: run it with '
           'run_action_on_hosts on a group, then pass the batch_id to analyze_batches.')

IR_MORE_ACTIONS = [
    dict(name='ir_ioc_search', title='Search for an indicator of compromise', category=_IRC, use_sudo=True,
         command_template=_IR_IOC, timeout_seconds=300, policy_exempt_paths=['/root/'],
         parameters=[{'name': 'kind', 'type': 'enum', 'values': ['sha256', 'address', 'domain', 'file_name', 'text'],
                      'description': 'What the value is: a file hash, an IP address, a domain or host name, a '
                                     'file name, or any text'},
                     {'name': 'value', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9._:@+-]{2,127}',
                      'max_length': 128, 'description': 'The indicator, exactly as known'}],
         description='Is this indicator anywhere on the server? sha256: running programs and files in the usual '
                     'drop places (/tmp, /dev/shm, /usr/local, /opt, web roots, home folders, cron). address, '
                     'domain or text: connections, logs (also rotated), 30 days of journal, configuration, '
                     'scheduled jobs, shell histories and command lines. file_name: every local filesystem and '
                     'running programs. Run it on the whole fleet when one server gave you a hash, an address '
                     'or a file name: every match is a FAIL line and a record flagged ioc_match.' + _IRNOTE),
    dict(name='ir_file_detail', title='One file in depth', category=_IRC, use_sudo=True,
         command_template=_IR_FILE, timeout_seconds=120,
         parameters=[{'name': 'file', 'type': 'path', 'allowed_prefixes': ['/'], 'description': 'File or folder'}],
         description='Everything about one file: type, size, owner, permissions, the four timestamps (with '
                     'hints of dates set back), attributes (immutable), SUID, capabilities, SHA-256 and MD5, '
                     'what it contains, the package it belongs to and whether it still matches it, whether it '
                     'runs or is loaded now, and for programs the network addresses written in them. For a '
                     'folder: its newest entries. The content itself is never printed. The deny policy applies '
                     'to the path.' + _IRNOTE),
    dict(name='ir_timeline', title='Timeline between two moments', category=_IRC, use_sudo=True,
         command_template=_IR_TIMELINE, timeout_seconds=300, policy_exempt_paths=['/root/'],
         parameters=[{'name': 'from_hours_ago', 'type': 'int', 'min': 1, 'max': 2160, 'default': 24,
                      'description': 'Start of the period, in hours before now'},
                     {'name': 'to_hours_ago', 'type': 'int', 'min': 0, 'max': 2159, 'default': 0,
                      'description': 'End of the period, in hours before now (0: now)'}],
         description='One list in time order of what happened in a period: files written (system, program, '
                     'web, temporary and home folders), files moved or given new permissions, SSH logins and '
                     'failures, sudo commands, account changes, services started and stopped, crashes and '
                     'memory kills, packages installed or removed. Narrow it around the moment of a break-in '
                     'found with ir_auth_events or ir_web_attacks. Read-only; runs as root; changes nothing.'),
    dict(name='ir_rootkit_checks', title='Rootkit cross-checks', category=_IRC, use_sudo=True,
         command_template=_IR_ROOTKIT, timeout_seconds=240,
         description='Asks the same question two ways and reports where the answers differ: processes that '
                     'answer but are not listed, the kernel\'s task count against the process list, listening '
                     'ports the socket tools hide, libraries forced into every program, traces of known '
                     'rootkits, ordinary files in /dev, names made to be overlooked, folders with hidden '
                     'entries, immutable system programs and eBPF programs that can hide activity. A rootkit '
                     'in the kernel can defeat all of it: a clean result is not proof.' + _IRNOTE),
    dict(name='ir_audit_search', title='Search the audit log', category=_IRC, use_sudo=True,
         command_template=_IR_AUDIT, timeout_seconds=120,
         parameters=[{'name': 'what', 'type': 'enum',
                      'values': ['logins', 'failed_logins', 'account_changes', 'commands_as_root', 'audit_changes',
                                 'access_denied', 'programs_run'],
                      'description': 'Kind of event'},
                     {'name': 'since', 'type': 'enum',
                      'values': ['recent', 'today', 'yesterday', 'this-week', 'week-ago', 'this-month'],
                      'default': 'today', 'description': 'From when (recent: the last 10 minutes)'},
                     {'name': 'user', 'type': 'pattern', 'regex': r'[A-Za-z_][A-Za-z0-9_.-]{0,31}',
                      'allow_empty': True, 'default': '', 'description': 'Only events of this account (empty: all)'}],
         description='Events from the auditd log (ausearch), which is harder to forge than text logs: logins, '
                     'failed logins, account and group changes, commands run through sudo, changes to auditing '
                     'itself, access denied by SELinux or AppArmor and crashes, or programs run (when execve '
                     'is audited). Shows the count, the most frequent combinations and the last 25 records. '
                     'Read-only; runs as root; changes nothing.'),
    dict(name='ir_lateral_movement', title='Signs of movement to other servers', category=_IRC, use_sudo=True,
         command_template=_IR_LATERAL, timeout_seconds=120, policy_exempt_paths=['/root/', '/home/*/.ssh/', '/etc/ssh/'],
         description='Where could an intruder go from here, and did they: SSH connections to other servers '
                     'now, remote access and tunnel programs, forwarded SSH agents, private keys kept on the '
                     'server (fingerprint and whether a passphrase protects them; never the key), servers '
                     'people connected to, SSH client settings that reach further, connections in shell '
                     'histories, and scanning or attack tools. Run it together with ir_ssh_keys on a group: '
                     'analyze_batches reports which private key found here is accepted on which other hosts.'
                     + _IRNOTE),
    dict(name='ir_user_activity', title='One account in depth', category=_IRC, use_sudo=True,
         command_template=_IR_USER, timeout_seconds=120, policy_exempt_paths=['/root/', '/home/*/.ssh/'],
         parameters=[{'name': 'user', 'type': 'pattern', 'regex': r'[A-Za-z_][A-Za-z0-9_.-]{0,31}',
                      'description': 'Account name'},
                     {'name': 'days', 'type': 'int', 'min': 1, 'max': 365, 'default': 14,
                      'description': 'How far back to look for files and sudo commands'}],
         description='Everything about one account when a login looks wrong: the account and its groups, '
                     'password state (never the hash), what it may run as root, logins, running processes, '
                     'keys that can log in as it (fingerprints), scheduled jobs, files it wrote in its home '
                     'and outside it, suspicious commands in its shell history and its sudo commands. '
                     'Read-only; runs as root; changes nothing.'),
    dict(name='ir_process_control', title='Freeze, resume or kill one process', category=_IRC, use_sudo=True,
         risk='critical', command_template=_IR_PROCESS_CONTROL, timeout_seconds=60,
         parameters=[{'name': 'pid', 'type': 'int', 'min': 2, 'max': 4194304, 'description': 'Process number'},
                     dict(_SHA, description='SHA-256 of the program, from ir_process_detail: the action refuses '
                                            'when the process number now belongs to another program'),
                     {'name': 'do', 'type': 'enum', 'values': ['freeze', 'resume', 'kill'],
                      'description': 'freeze: stop it but keep its memory and connections for the '
                                     'investigation (prefer this); resume; kill: end it'}],
         description='Contain one malicious process. It must be named by number and by the hash of its '
                     'program. freeze stops it without losing evidence; kill first saves its details and a '
                     'copy of the program under /var/tmp (root only), then ends it. Refuses system processes '
                     'and the ones this connection depends on. Run ir_preserve_evidence before killing.'),
    dict(name='ir_quarantine_file', title='Move one file into quarantine', category=_IRC, use_sudo=True,
         risk='critical', command_template=_IR_QUARANTINE, timeout_seconds=60,
         parameters=[{'name': 'file', 'type': 'path',
                      'allowed_prefixes': ['/tmp/', '/var/tmp/', '/dev/shm/', '/home/', '/var/www/', '/srv/',
                                           '/opt/', '/usr/local/', '/var/spool/cron/', '/etc/cron.d/'],
                      'description': 'The file to take away'},
                     dict(_SHA, description='SHA-256 of the file, from ir_file_detail or ir_ioc_search')],
         description='Take a malicious file out of use without destroying it: it is moved to '
                     '/var/lib/subnet-whisperer/quarantine with no permissions, and its place, owner and '
                     'permissions are recorded so ir_restore_file can put it back. Refuses when the hash does '
                     'not match, for links, and for files that belong to a package.'),
    dict(name='ir_restore_file', title='Put a quarantined file back', category=_IRC, use_sudo=True,
         risk='critical', command_template=_IR_RESTORE, timeout_seconds=60,
         parameters=[dict(_SHA, description='SHA-256 of the quarantined file')],
         description='Undo ir_quarantine_file: the file goes back to its place with its owner and permissions. '
                     'Nothing is overwritten.'),
]

MORE_ACTIONS = TROUBLE_MORE_ACTIONS + SECURITY_MORE_ACTIONS + IR_MORE_ACTIONS
