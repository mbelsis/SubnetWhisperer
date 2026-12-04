"""
Starter actions for troubleshooting applications: Docker Swarm, Java and Python.

All are read-only and report OK/WARN/FAIL/INFO lines with a short hint, so an agent can
explain the problem instead of pasting raw output.

Docker Swarm (run on a manager node): nodes and manager quorum, services and their
replicas, why tasks fail, service logs grouped by error, reserved capacity per node,
overlay networks and the ports nodes use to talk to each other.

Java: every JVM on the server or in its containers (version, heap settings against the
memory limit, crash logs), heap and garbage collection sampled over a few seconds, a
summarised thread dump (deadlocks, lock contention, busiest threads), and a class
histogram (pauses the JVM briefly).

Python: interpreters, app servers and their workers, tracebacks grouped by exception and
line of code, where every thread is now (py-spy), and dependency conflicts in a virtualenv.

Processes are read through /proc, so the scripts run the same on Debian, RHEL and Alpine.
JDK tools (jcmd, jstat) run as the JVM's own user, or with `docker exec` inside its
container. Scripts are written as readable shell and joined by ops_actions._sh().
"""
from ops_actions import _sh

_NOTE = ' Read-only.'

# ---------------------------------------------------------------------------
# Docker Swarm
# ---------------------------------------------------------------------------

# On a manager, with the node list in $N (fails clearly when quorum is lost)
_SWARM_PRE = r'''
command -v docker >/dev/null 2>&1 || { echo "FAIL docker is not installed"; exit 1; };
st=$(docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null);
[ "$st" = active ] || { echo "FAIL this server is not part of a swarm (state: ${st:-Docker does not answer})"; exit 1; };
if [ "$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)" != true ]; then
echo "FAIL this node is a worker: run the Swarm actions on a manager ($(docker info --format '{{range .Swarm.RemoteManagers}}{{.Addr}} {{end}}' 2>/dev/null | sed 's/:2377//g'))"; exit 1; fi;
N=$(timeout 20 docker node ls --format '{{.ID}}|{{.Hostname}}|{{.Status}}|{{.Availability}}|{{.ManagerStatus}}|{{.EngineVersion}}' 2>&1) || {
echo "FAIL the swarm does not answer: $(printf '%s' "$N" | tr '\n' ' ' | cut -c1-300)";
case $N in *leader*|*quorum*) echo "INFO quorum is lost: more than half of the managers are down. Start them again. Only if they are gone for good, an administrator can run 'docker swarm init --force-new-cluster' on a healthy manager.";; esac; exit 1; };
'''

_SWARM_STATUS = _sh(_SWARM_PRE + r'''
t=$(printf '%s\n' "$N" | grep -c .); r=$(printf '%s\n' "$N" | awk -F'|' '$3=="Ready"' | grep -c .);
if [ "$r" -eq "$t" ]; then echo "OK nodes: $r of $t ready"; else echo "FAIL nodes: $r of $t ready"; fi;
printf '%s\n' "$N" | awk -F'|' '{m = ($5 == "") ? "worker" : "manager"}
$3 != "Ready" {print "FAIL node " $2 " (" m ") is " $3 ": its tasks move to other nodes; check the server itself (server_health, service_diagnose docker)"}
$3 == "Ready" && $4 != "Active" {print "WARN node " $2 " (" m ") is " $4 ": it gets no new tasks"}
$5 == "Unreachable" {print "FAIL manager " $2 " is unreachable from the other managers"}';
m=$(printf '%s\n' "$N" | awk -F'|' '$5 != ""' | grep -c .); mr=$(printf '%s\n' "$N" | awk -F'|' '$5 == "Leader" || $5 == "Reachable"' | grep -c .);
q=$((m / 2 + 1)); L=$(printf '%s\n' "$N" | awk -F'|' '$5 == "Leader" {print $2}');
if [ "$mr" -lt "$q" ]; then echo "FAIL quorum lost: $mr of $m managers reachable, $q needed";
elif [ "$mr" -lt "$m" ]; then echo "WARN quorum at risk: $mr of $m managers reachable ($q needed), leader $L";
else echo "OK managers: $m reachable, leader $L"; fi;
[ "$m" -eq 1 ] && echo "WARN only 1 manager: if it fails the swarm cannot be managed (use 3 or 5)";
[ "$m" -gt 1 ] && [ $((m % 2)) -eq 0 ] && echo "WARN $m managers is an even number: it survives no more manager failures than $((m - 1)) would (use 3 or 5)";
[ "$m" -gt 7 ] && echo "WARN $m managers: more than 7 slows every change down";
v=$(printf '%s\n' "$N" | awk -F'|' '{print $6}' | sort -u | tr '\n' ' ');
[ "$(echo $v | wc -w)" -gt 1 ] && echo "WARN nodes run different Docker versions: $v";
printf '%s\n' "$(docker service ls --format '{{.Name}}|{{.Replicas}}' 2>/dev/null)" | awk -F'|' 'NF > 1 {split($2, a, " "); split(a[1], b, "/"); n++;
if (b[1] + 0 >= b[2] + 0) f++; else bad = bad " " $1 "(" a[1] ")"}
END {if (!n) print "INFO no services"; else if (f == n) print "OK services: all " n " fully running"; else print "WARN services: " f " of " n " fully running; not:" bad " (swarm_services)"}';
ids=$(docker service ls -q 2>/dev/null);
if [ -n "$ids" ]; then fl=$(docker service ps $ids --format '{{.CurrentState}}' 2>/dev/null | grep -cE '^(Failed|Rejected)');
if [ "$fl" -gt 0 ]; then echo "WARN $fl failed or rejected tasks in the recent task history (swarm_service_tasks shows why)";
else echo "OK no failed tasks in the recent task history"; fi; fi;
echo "INFO node certificates are renewed every $(docker info --format '{{.Swarm.Cluster.Spec.CAConfig.NodeCertExpiry}}' 2>/dev/null)"
''')

_SWARM_SERVICES = _sh(_SWARM_PRE + r'''
ids=$(docker service ls -q); [ -n "$ids" ] || { echo "INFO no services in this swarm"; exit 0; };
docker service ls --format '{{.ID}}|{{.Name}}|{{.Mode}}|{{.Replicas}}|{{.Image}}' | while IFS='|' read -r id n mo rp im; do
a=${rp%%/*}; b=${rp#*/}; b=${b%% *}; im=${im%%@sha256:*};
if [ "$b" = 0 ]; then echo "INFO $n: scaled to 0 ($mo, $im)";
elif [ "$a" = 0 ]; then echo "FAIL $n: 0 of $b running, the service is down ($mo, $im)";
elif [ "$a" -lt "$b" ]; then echo "WARN $n: $a of $b running ($mo, $im)";
else echo "OK $n: $a/$b running ($mo, $im)"; fi;
u=$(docker service inspect --format '{{if .UpdateStatus}}{{.UpdateStatus.State}}|{{.UpdateStatus.Message}}{{end}}' "$id" 2>/dev/null);
case ${u%%|*} in paused|rollback_paused) echo "  FAIL update ${u%%|*}: ${u#*|}";;
rollback_started|rollback_completed) echo "  WARN the last update was rolled back: ${u#*|}";;
updating) echo "  INFO update in progress: ${u#*|}";; esac;
k=$(docker service ps "$id" --filter desired-state=running --format '{{.Image}}' 2>/dev/null | sort -u | grep -c .);
[ "$k" -gt 1 ] && echo "  WARN its tasks run $k different images: an update did not finish";
if [ "$a" != "$b" ]; then docker service ps --no-trunc "$id" --filter desired-state=running --format '{{.CurrentState}}|{{.Error}}' 2>/dev/null
| awk -F'|' '{split($1, s, " ")} s[1] != "Running" {c[s[1] (($2 != "") ? ": " $2 : "")]++} END {for (k in c) print "  why: " c[k] " task(s) " k}' | head -n 3;
f=$(docker service ps --no-trunc "$id" --filter desired-state=shutdown --format '{{.CurrentState}}|{{.Error}}' 2>/dev/null | awk -F'|' '$2 != "" {print $2; exit}');
[ -n "$f" ] && echo "  why: latest failed task: $f (swarm_service_tasks $n)"; fi;
done
''')

_SWARM_TASKS = _sh(_SWARM_PRE + r'''
S=<<service>>;
docker service inspect "$S" >/dev/null 2>&1 || { echo "FAIL no service $S; services: $(docker service ls --format '{{.Name}}' | tr '\n' ' ')"; exit 1; };
docker service inspect --format '{{if .Spec.Mode.Global}}global{{else}}{{.Spec.Mode.Replicated.Replicas}}{{end}}|{{.Spec.TaskTemplate.ContainerSpec.Image}}|{{json .Spec.TaskTemplate.Placement.Constraints}}|{{json .Spec.TaskTemplate.Resources.Reservations}}|{{json .Spec.TaskTemplate.Resources.Limits}}|{{json .Spec.TaskTemplate.RestartPolicy}}|{{if .Spec.TaskTemplate.ContainerSpec.Healthcheck}}{{json .Spec.TaskTemplate.ContainerSpec.Healthcheck.Test}}{{end}}' "$S"
| awk -F'|' '{sub(/@sha256:.*/, "", $2); print "INFO wanted: " $1 " replica(s), image " $2;
if ($3 != "null" && $3 != "[]") print "INFO placement constraints: " $3;
if ($4 != "null" && $4 != "{}") print "INFO reservations: " $4; if ($5 != "null" && $5 != "{}") print "INFO limits: " $5;
print "INFO restart policy: " $6; if ($7 != "") print "INFO health check: " $7}';
T=$(docker service ps --no-trunc "$S" --format '{{.Name}}|{{.Node}}|{{.DesiredState}}|{{.CurrentState}}|{{.Error}}' 2>&1);
RP=$(docker service inspect --format '{{if .Spec.Mode.Global}}global{{else}}{{.Spec.Mode.Replicated.Replicas}}{{end}}' "$S");
printf '%s\n' "$T" | awk -F'|' -v rp="$RP" '$3 == "Running" {w++; if ($4 ~ /^Running/) r++} END {if (rp != "global") w = rp; print ((r + 0 < w + 0) ? ((r + 0 == 0) ? "FAIL" : "WARN") : "OK") " tasks running: " r + 0 " of " w + 0 " wanted"}';
printf '%s\n' "$T" | awk -F'|' '$3 == "Running" && $4 !~ /^Running/ {split($4, s, " "); print "WARN " $1 " on " (($2 == "") ? "no node" : $2) " is " s[1] (($5 != "") ? ": " $5 : "")}' | head -n 15;
printf '%s\n' "$T" | awk -F'|' '{c[$1]++} END {for (k in c) if (c[k] >= 3) print "WARN " k " has " c[k] " tasks in its history: it keeps restarting"}' | head -n 5;
printf '%s\n' "$T" | awk -F'|' '{split($4, s, " ")} s[1] == "Failed" || s[1] == "Rejected" || ($5 != "" && s[1] != "Running") {k = s[1] ": " (($5 == "") ? "no message" : $5); c[k]++; n[k] = $2} END {for (k in c) print c[k] "|" k "|" n[k]}'
| sort -t'|' -k1,1nr | head -n 8 | while IFS='|' read -r c k nd; do echo "FAIL ${c}x $k (latest on ${nd:-no node})";
case $k in *'no suitable node'*|*'insufficient resources'*) echo "  hint: no node meets the placement constraints or has enough unreserved CPU or memory: see swarm_capacity";;
*'No such image'*|*'manifest unknown'*|*'pull access denied'*|*'repository does not exist'*) echo "  hint: the image cannot be pulled on that node: wrong name or tag, or registry login missing (deploy with --with-registry-auth)";;
*'(137)'*) echo "  hint: exit 137 = killed: over its memory limit (OOM) or stopped by a failing health check; compare the limits above with real use (docker_stats on the node)";;
*'(143)'*) echo "  hint: exit 143 = stopped with SIGTERM (update, scale down or node drain)";;
*'non-zero exit'*) echo "  hint: the program inside exited with an error: see swarm_service_logs";;
*'unhealthy'*) echo "  hint: the health check failed: the app does not answer it in time";;
*'port'*'already'*|*'address already in use'*) echo "  hint: a host-mode port is already used on that node";;
*'mount'*|*'bind source path'*) echo "  hint: a volume or bind-mount path is missing on that node";;
*'network'*) echo "  hint: overlay network problem: see swarm_network";;
*'secret'*|*'config'*) echo "  hint: a secret or config it needs is missing";; esac; done
''', 'service')

_SWARM_LOGS = _sh(_SWARM_PRE + r'''
S=<<service>>; MI=<<minutes>>; LN=<<lines>>;
docker service inspect "$S" >/dev/null 2>&1 || { echo "FAIL no service $S; services: $(docker service ls --format '{{.Name}}' | tr '\n' ' ')"; exit 1; };
L=$(timeout 60 docker service logs --no-task-ids --since "${MI}m" --tail "$LN" "$S" 2>&1);
echo "INFO $(printf '%s\n' "$L" | grep -c .) log lines in the last $MI minutes (at most $LN per task)";
E=$(printf '%s\n' "$L" | awk '{i = index($0, "|"); msg = (i ? substr($0, i + 2) : $0); src = (i ? substr($0, 1, i - 1) : "?"); gsub(/ +$/, "", src);
if (tolower(msg) ~ /error|exception|fatal|panic|traceback|refused|timed? ?out|denied|unavailable|out of memory|killed/) print src "\t" msg}');
if [ -z "$E" ]; then echo "OK no error lines"; else
echo "WARN $(printf '%s\n' "$E" | grep -c .) error lines; by task and node:";
printf '%s\n' "$E" | awk -F'\t' '{c[$1]++} END {for (k in c) print "  " c[k] " from " k}' | sort -k1,1nr | head -n 10;
echo "-- grouped (numbers ignored), most frequent first:";
printf '%s\n' "$E" | awk -F'\t' '{k = $2; gsub(/[0-9]+/, "N", k); k = substr(k, 1, 160); c[k]++; ex[k] = $2; s[k] = $1} END {for (k in c) print c[k] "\t" s[k] "\t" substr(ex[k], 1, 240)}'
| sort -k1,1nr | head -n 15 | awk -F'\t' '{print "FAIL " $1 "x (latest from " $2 "): " $3}'; fi;
echo "-- last 10 lines:"; printf '%s\n' "$L" | tail -n 10 | cut -c1-300
''', 'service', 'minutes', 'lines')

_SWARM_CAPACITY = _sh(_SWARM_PRE + r'''
{ for n in $(docker node ls -q); do docker node inspect --format 'N|{{.Description.Hostname}}|{{.Description.Resources.NanoCPUs}}|{{.Description.Resources.MemoryBytes}}|{{.Status.State}}|{{.Spec.Availability}}|{{range $k, $v := .Spec.Labels}}{{$k}}={{$v}} {{end}}' "$n"; done;
ids=$(docker service ls -q);
for s in $ids; do docker service inspect --format 'S|{{.Spec.Name}}|{{with .Spec.TaskTemplate.Resources}}{{with .Reservations}}{{.NanoCPUs}}|{{.MemoryBytes}}{{end}}{{end}}' "$s"; done;
docker node ps $(docker node ls -q) --filter desired-state=running --format 'T|{{.Node}}|{{.Name}}|{{.CurrentState}}' 2>/dev/null;
[ -n "$ids" ] && docker service ps --no-trunc $ids --filter desired-state=running --format 'P|{{.Name}}|{{.CurrentState}}|{{.Error}}' 2>/dev/null; }
| awk -F'|' 'function h(b) {return (b >= 1073741824) ? sprintf("%.1fG", b / 1073741824) : sprintf("%dM", b / 1048576)}
function pc(a, b) {return (b > 0) ? int(100 * a / b) : 0}
$1 == "N" {nn[$2] = 1; cpu[$2] = $3 / 1e9; mem[$2] = $4; state[$2] = $5; av[$2] = $6; lab[$2] = $7}
$1 == "S" {rc[$2] = $3 / 1e9; rm[$2] = $4 + 0}
$1 == "T" && $4 ~ /^Running/ {s = $3; sub(/\.[^.]*$/, "", s); tasks[$2]++; uc[$2] += rc[s]; um[$2] += rm[s]; if (!rc[s] && !rm[s]) nores++}
$1 == "P" && $3 ~ /^Pending/ {s = $2; sub(/\.[^.]*$/, "", s); pend[s]++; perr[s] = $4}
END {for (n in nn) {if (state[n] != "ready") {print "FAIL " n ": " state[n]; continue}
p = pc(uc[n], cpu[n]); q = pc(um[n], mem[n]); w = (p >= 95 || q >= 95) ? "FAIL" : (p >= 80 || q >= 80) ? "WARN" : "OK";
print w " " n ": " tasks[n] + 0 " tasks, CPU reserved " uc[n] + 0 " of " cpu[n] " (" p "%), memory reserved " h(um[n]) " of " h(mem[n]) " (" q "%)" ((av[n] != "active") ? ", " av[n] : "") ((lab[n] != "") ? ", labels: " lab[n] : "");
if (av[n] == "active" && mem[n] - um[n] > fm) fm = mem[n] - um[n]; if (av[n] == "active" && cpu[n] - uc[n] > fc) fc = cpu[n] - uc[n]}
for (s in pend) print "FAIL " s ": " pend[s] " task(s) cannot be placed: " ((perr[s] != "") ? perr[s] : "pending") " (needs CPU " rc[s] + 0 ", memory " h(rm[s]) "; most free on one node: CPU " fc + 0 ", memory " h(fm) ")";
if (nores) print "WARN " nores " running tasks have no reservations: the scheduler cannot see what they use and can overfill a node (real use: docker_stats on each node)"}' | sort
''')

_SWARM_NETWORK = _sh(_SWARM_PRE + r'''
me=$(docker info --format '{{.Swarm.NodeAddr}}' 2>/dev/null); echo "INFO this manager: $me";
tcp() { if command -v bash >/dev/null 2>&1; then timeout 4 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2" 2>/dev/null;
elif nc -h 2>&1 | grep -q -- ' -z'; then timeout 4 nc -z -w 3 "$1" "$2" 2>/dev/null; else return 2; fi; };
for n in $(docker node ls -q); do docker node inspect --format '{{.Description.Hostname}}|{{.Status.Addr}}|{{if .ManagerStatus}}{{.ManagerStatus.Addr}}{{end}}|{{.Status.State}}' "$n"; done
| while IFS='|' read -r h a ma s; do [ "$a" = "$me" ] && continue; [ "$a" = 0.0.0.0 ] && a=${ma%:*};
ports=7946; [ -n "$ma" ] && ports="2377 7946";
for p in $ports; do tcp "$a" "$p"; rc=$?;
if [ $rc -eq 0 ]; then echo "OK $h ($a, $s): TCP $p reachable"; elif [ $rc -eq 2 ]; then echo "INFO no bash or nc -z here: ports not tested"; break 2;
else echo "FAIL $h ($a, $s): TCP $p not reachable from this manager: a firewall between the nodes, or Docker is down there"; fi; done; done;
echo "INFO UDP 7946 (gossip) and UDP 4789 (overlay traffic) cannot be tested from here: if TCP works but containers on different nodes cannot reach each other, allow UDP 4789 between the nodes";
dev=$(ip addr 2>/dev/null | awk -v a="$me" '/^[0-9]+:/ {d = $2; sub(/:$/, "", d); sub(/@.*/, "", d)} $1 == "inet" && index($2, a "/") == 1 {print d}' | head -n 1);
hm=$(cat /sys/class/net/$dev/mtu 2>/dev/null); [ -n "$hm" ] && echo "INFO host interface $dev MTU $hm";
docker network ls --filter driver=overlay --format '{{.Name}}' | while read -r nw; do
i=$(docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}|{{index .Options "encrypted"}}|{{index .Options "com.docker.network.driver.mtu"}}|{{.Ingress}}' "$nw" 2>/dev/null);
sub=${i%%|*}; r=${i#*|}; enc=${r%%|*}; r=${r#*|}; mtu=${r%%|*};
u=$(docker network inspect --verbose --format '{{range $k, $v := .Services}}{{len $v.Tasks}} {{end}}' "$nw" 2>/dev/null | awk '{for (j = 1; j <= NF; j++) t += $j + 1} END {print t + 0}');
echo "$sub" | awk -v n="$nw" -v u="$u" -v e="${enc:-}" -v m="${mtu:-default}" '{split($1, a, "/"); c = (a[2] ~ /^[0-9]+$/ && a[2] >= 8 && index(a[1], ":") == 0) ? 2 ^ (32 - a[2]) - 3 : 0;
w = (c && u > 0.8 * c) ? "WARN" : "INFO"; printf "%s overlay %s: subnet %s, encrypted %s, MTU %s", w, n, $0, (e == "" ? "no" : "yes"), m;
if (c) printf ", about %d of %d addresses used", u, c; if (w == "WARN") printf ": running out of addresses, new tasks fail with \"could not find an available IP\""; print ""}';
if [ -n "$hm" ] && [ "$hm" -lt 1500 ] && { [ -z "$mtu" ] || [ "$mtu" -gt $((hm - 50)) ]; }; then
echo "WARN overlay $nw: MTU ${mtu:-1500 (default)} is too big for the host MTU $hm (VXLAN adds 50 bytes): large packets are dropped and connections hang; recreate the network with -o com.docker.network.driver.mtu=$((hm - 50))"; fi; done;
docker service ls --format '{{.Name}} {{.Ports}}' | awk 'NF > 1 {print "INFO published: " $0}'
''')

# ---------------------------------------------------------------------------
# Shared: one process, its container, its user, its memory limit (Java and Python)
# ---------------------------------------------------------------------------

# $K: java or python. Sets P (pid on this server), C (container id or empty), CN, NS (pid
# inside the container), U/G (uid/gid), EXE (program path inside its filesystem)
_PROC_FUNCS = r'''
isk() { e=$(readlink /proc/$1/exe 2>/dev/null); e=${e##*/}; case $K in java) [ "$e" = java ];; *) case $e in python|python[0-9]*) true;; *) false;; esac;; esac; };
pl() { for d in /proc/[0-9]*; do isk ${d#/proc/} && echo ${d#/proc/}; done; };
sv() { awk -v k="$2:" '$1 == k {print $2; exit}' /proc/$1/status 2>/dev/null; };
age() { s=$(sed 's/^.*) //' /proc/$1/stat | awk '{print $20}'); hz=$(getconf CLK_TCK 2>/dev/null || echo 100); echo $(( $(awk '{print int($1)}' /proc/uptime) - s / hz )); };
dur() { awk -v s="$1" 'BEGIN {if (s >= 86400) printf "%dd %dh", s / 86400, s % 86400 / 3600; else if (s >= 3600) printf "%dh %dm", s / 3600, s % 3600 / 60; else printf "%dm", s / 60}'; };
hb() { awk -v b="$1" 'BEGIN {if (b >= 1073741824) printf "%.1fG", b / 1073741824; else printf "%dM", b / 1048576}'; };
cid() { sed -n 's/.*docker[-/]\([0-9a-f]\{64\}\).*/\1/p' /proc/$1/cgroup 2>/dev/null | head -n 1; };
cname() { [ -n "$1" ] && command -v docker >/dev/null 2>&1 && docker inspect --format '{{.Name}}' "$1" 2>/dev/null | sed 's#^/##'; };
ml() { c=$(awk -F: '$1 == "0" && $2 == "" {print $3; exit}' /proc/$1/cgroup 2>/dev/null); v="";
if [ -n "$c" ] && [ -r "/sys/fs/cgroup$c/memory.max" ]; then v=$(cat "/sys/fs/cgroup$c/memory.max");
else c=$(awk -F: '$2 ~ /(^|,)memory(,|$)/ {print $3; exit}' /proc/$1/cgroup 2>/dev/null); v=$(cat "/sys/fs/cgroup/memory$c/memory.limit_in_bytes" 2>/dev/null); fi;
case $v in ''|max) ;; *) [ "$v" -lt 1000000000000000 ] 2>/dev/null && echo "$v";; esac; };
fdl() { n=$(ls /proc/$1/fd 2>/dev/null | wc -l); l=$(awk '/^Max open files/ {print $4}' /proc/$1/limits 2>/dev/null);
if [ -n "$l" ] && [ "$l" != unlimited ] && [ "$n" -gt $((l * 8 / 10)) ]; then echo "WARN $n of $l open files: near the limit (Too many open files)"; else echo "INFO $n open files (limit ${l:-?})"; fi; };
msk() { awk '{for (i = 1; i <= NF; i++) {t = tolower($i); if (t ~ /(pass|pwd|secret|token|apikey|api_key|credential)[^=]*=/) sub(/=.*/, "=*****", $i)} print}'; };
ras() { if [ "$(id -u)" = "$U" ]; then timeout 60 "$@"; elif command -v setpriv >/dev/null 2>&1; then timeout 60 setpriv --reuid="$U" --regid="$G" --clear-groups "$@";
elif command -v sudo >/dev/null 2>&1; then timeout 60 sudo -n -u "#$U" "$@"; else su -s /bin/sh "$(awk -F: -v u="$U" '$3 == u {print $1; exit}' /etc/passwd)" -c "timeout 60 $*"; fi; };
'''

# Resolve <<target>> (a pid, a container name, or empty for the biggest such process)
_PICK = r'''
T=<<target>>; C="";
case $T in '') P=$(for p in $(pl); do echo "$(sv $p VmRSS) $p"; done | sort -rn | awk 'NR == 1 {print $2}');
[ -n "$P" ] || { echo "INFO no $K processes are running on this server or in its containers"; exit 0; };;
*[!0-9]*) command -v docker >/dev/null 2>&1 || { echo "FAIL $T is not a process number, and Docker is not installed"; exit 1; };
C=$(docker inspect --format '{{.Id}}' "$T" 2>/dev/null) || { echo "FAIL no container $T"; exit 1; };
P=$(docker top "$T" -eo pid 2>/dev/null | awk 'NR > 1 {print $1}' | while read -r p; do isk $p && echo "$(sv $p VmRSS) $p"; done | sort -rn | awk 'NR == 1 {print $2}');
[ -n "$P" ] || { echo "FAIL no $K process in container $T"; exit 1; };;
*) P=$T; [ -d /proc/$P ] || { echo "FAIL no process $P"; exit 1; }; isk $P || { echo "FAIL process $P is $(cat /proc/$P/comm), not $K"; exit 1; };;
esac;
[ -n "$C" ] || C=$(cid $P); CN=""; [ -n "$C" ] && CN=$(cname $C); [ -n "$CN" ] || C="";
U=$(awk '/^Uid:/ {print $2}' /proc/$P/status); G=$(awk '/^Gid:/ {print $2}' /proc/$P/status);
NS=$(awk '/^NSpid:/ {print $NF}' /proc/$P/status); [ -n "$NS" ] || NS=$P;
EXE=$(readlink /proc/$P/exe); R=/proc/$P/root;
echo "INFO process $P$([ -n "$C" ] && echo " (pid $NS in container $CN)"), user $(awk -F: -v u="$U" '$3 == u {print $1; exit}' /etc/passwd)${U:+ (uid $U)}, running $(dur $(age $P))";
'''

# ---------------------------------------------------------------------------
# Java
# ---------------------------------------------------------------------------

# jcmd / jstat next to the JVM's own java (JDK), inside its container if it has one
_JDK = r'''
JD=${EXE%/*}; JT="";
for d in "$JD" "${JD%/jre/bin}/bin"; do [ -x "$R$d/jcmd" ] && { JT=$d; break; }; done;
jt() { t=$1; o=$2; shift 2; if [ -n "$C" ]; then timeout 60 docker exec -u "$U:$G" "$C" "$JT/$t" $o "$NS" "$@"; else ras "$JT/$t" $o "$P" "$@"; fi; };
nojdk() { echo "INFO jcmd is not available for this JVM (a JRE without the JDK tools): use a JDK image or package to see $1"; };
'''

_JAVA_PROCESSES = _sh(r'''K=java;''' + _PROC_FUNCS + r'''
L=$(pl); [ -n "$L" ] || { echo "INFO no Java processes are running on this server or in its containers"; exit 0; };
echo "INFO $(echo $L | wc -w) JVM(s)";
for P in $L; do
A=$(tr '\0' ' ' < /proc/$P/cmdline | msk); EXE=$(readlink /proc/$P/exe); JD=${EXE%/*}; R=/proc/$P/root;
V=$(sed -n 's/^JAVA_VERSION="\(.*\)"/\1/p' "$R${JD%/bin}/release" "$R${JD%/jre/bin}/release" 2>/dev/null | head -n 1);
C=$(cid $P); CN=$(cname "$C"); RSS=$(( $(sv $P VmRSS) * 1024 )); TH=$(sv $P Threads); LIM=$(ml $P); [ -n "$LIM" ] || LIM=$(( $(awk '/^MemTotal/ {print $2}' /proc/meminfo) * 1024 ));
MAIN=$(echo "$A" | awk '{for (i = 2; i <= NF; i++) {if ($i == "-jar") {print $(i + 1); exit} if ($i == "-cp" || $i == "-classpath" || $i == "--class-path") {i++; continue} if ($i !~ /^-/) {print $i; exit}}}');
echo "== JVM $P: ${MAIN:-?}$([ -n "$CN" ] && echo " in container $CN"), Java ${V:-version unknown}, user $(stat -c %U /proc/$P 2>/dev/null), up $(dur $(age $P)), $TH threads";
X=$(echo "$A" | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^-Xmx/) {v = substr($i, 5); m = 1; u = tolower(substr(v, length(v))); if (u == "k") m = 1024; else if (u == "m") m = 1048576; else if (u == "g") m = 1073741824; print int(v) * m}}' | tail -n 1);
PCT=$(echo "$A" | sed -n 's/.*-XX:MaxRAMPercentage=\([0-9.]*\).*/\1/p');
GC=$(echo "$A" | grep -oE -- '-XX:\+Use[A-Za-z]+GC' | sed 's/-XX:+Use//' | tail -n 1);
echo "INFO heap: ${X:+max $(hb $X) (-Xmx)}${PCT:+max $PCT% of memory}$([ -z "$X$PCT" ] && echo "default (25% of the memory limit)"), GC ${GC:-default}; memory limit $(hb $LIM), resident $(hb $RSS)";
if [ -n "$X" ] && [ "$X" -ge "$LIM" ]; then echo "FAIL -Xmx $(hb $X) is not below the memory limit $(hb $LIM): the kernel kills the JVM (OOM) before Java can report OutOfMemoryError";
elif [ -n "$X" ] && [ "$X" -gt $((LIM / 100 * 85)) ]; then echo "WARN -Xmx $(hb $X) leaves less than 15% of the limit $(hb $LIM) for metaspace, threads and buffers: risk of OOM kills; use about 75% (-XX:MaxRAMPercentage=75)"; fi;
[ "$RSS" -gt $((LIM / 100 * 90)) ] && echo "WARN resident memory $(hb $RSS) is over 90% of the limit $(hb $LIM)";
case $V in 1.[0-7]*|1.8.0_[0-9]|1.8.0_[0-9][0-9]|1.8.0_1[0-8][0-9]|1.8.0_190) echo "WARN Java $V does not see container memory limits (fixed in 8u191): its default heap is sized from the whole server";; esac;
case $V in 1.*|9*|10*|12*|13*|14*|15*|16*|18*|19*|20*) echo "WARN Java $V no longer gets public updates: move to 17, 21 or 25";; esac;
[ "$TH" -gt 2000 ] && echo "WARN $TH threads: a thread leak or an oversized pool (java_threads)";
fdl $P;
H=$(ls -t /proc/$P/cwd/hs_err_pid*.log $R/tmp/hs_err_pid*.log 2>/dev/null | head -n 3);
[ -n "$H" ] && echo "WARN JVM crash logs found: $(for f in $H; do echo "${f#$R} ($(date -r "$f" '+%Y-%m-%d %H:%M' 2>/dev/null))"; done | tr '\n' ' ')";
[ "$(age $P)" -lt 900 ] && echo "INFO started $(dur $(age $P)) ago: was it restarted? (java_health shows OutOfMemoryError in its log)";
echo "INFO command: $(echo "$A" | cut -c1-400)";
done
''')

_JAVA_HEALTH = _sh(r'''K=java;''' + _PROC_FUNCS + _PICK + _JDK + r'''
LIM=$(ml $P); [ -n "$LIM" ] || LIM=$(( $(awk '/^MemTotal/ {print $2}' /proc/meminfo) * 1024 ));
ct() { sed 's/^.*) //' /proc/$P/stat | awk '{print $12 + $13}'; };
c0=$(ct); s=<<seconds>>;
if [ -n "$JT" ] && [ -x "$R$JT/jstat" ]; then GS=$(jt jstat -gcutil 1000 $((s + 1)) 2>&1); else sleep $s; GS=""; fi;
c1=$(ct); hz=$(getconf CLK_TCK 2>/dev/null || echo 100);
echo "INFO CPU: $(( (c1 - c0) * 100 / hz / s ))% of one core over $s s; resident $(hb $(( $(sv $P VmRSS) * 1024 ))) of limit $(hb $LIM); $(sv $P Threads) threads";
if [ -n "$GS" ]; then printf '%s\n' "$GS" | awk -v s="$s" 'NR == 1 {for (i = 1; i <= NF; i++) h[$i] = i; next}
$1 ~ /^[0-9.-]+$/ {n++; if (n == 1) {g0 = $h["GCT"]; f0 = $h["FGC"]; y0 = $h["YGC"]} o = $h["O"]; e = $h["E"]; mm = $h["M"]; g1 = $h["GCT"]; f1 = $h["FGC"]; y1 = $h["YGC"]}
END {if (!n) {print "INFO jstat gave no numbers"; exit} t = 100 * (g1 - g0) / s;
printf "INFO heap now: old generation %s%% full, eden %s%%, metaspace %s%%; in %d s: %d young and %d full GCs, %.1f%% of the time in GC\n", o, e, mm, s, y1 - y0, f1 - f0, t;
if (t >= 20) print "FAIL the JVM spends " int(t) "% of its time collecting garbage: the heap is too small or memory leaks (java_heap_histogram)";
else if (t >= 5) print "WARN " int(t) "% of the time in GC";
if (o + 0 >= 95 && f1 > f0) print "FAIL the old generation stays " o "% full after full GCs: about to run out of heap (OutOfMemoryError)";
else if (o + 0 >= 85) print "WARN old generation " o "% full"}';
else [ -n "$JT" ] || nojdk "heap and garbage collection"; fi;
[ -n "$JT" ] && jt jcmd "" GC.heap_info 2>&1 | grep -vE '^[0-9]+:$' | head -n 12 | sed 's/^/  /';
LOG=$(readlink /proc/$P/fd/1 2>/dev/null);
if [ -n "$C" ]; then O=$(docker logs --since 24h "$C" 2>&1 | tail -n 50000); W="container log, last 24 h";
elif [ -f "$LOG" ]; then O=$(tail -n 50000 "$LOG"); W="$LOG";
else u=$(sed -n 's#^0::/.*/\([^/]*\.service\)$#\1#p' /proc/$P/cgroup | head -n 1); [ -n "$u" ] && O=$(journalctl -u "$u" --since -24h -o cat --no-pager 2>/dev/null | tail -n 50000); W="journal of ${u:-?}, last 24 h"; fi;
if [ -n "$O" ]; then printf '%s\n' "$O" | awk -v w="$W" '/OutOfMemoryError/ {m = $0; sub(/.*OutOfMemoryError:? ?/, "", m); o[m]++; n++}
/GC overhead limit exceeded/ {g++} /StackOverflowError/ {so++} /[Tt]oo many open files/ {fd++} /unable to create (new )?native thread/ {nt++}
END {if (n) for (k in o) print "FAIL " o[k] "x OutOfMemoryError: " ((k == "") ? "(no detail)" : k) " in " w;
if (so) print "WARN " so "x StackOverflowError in " w; if (fd) print "FAIL " fd "x Too many open files in " w; if (nt) print "FAIL " nt "x unable to create native thread in " w " (thread or process limit)";
if (!n && !so && !fd && !nt) print "OK no OutOfMemoryError, StackOverflowError or resource errors in " w}';
else echo "INFO the JVM log was not found (stdout is $([ -n "$LOG" ] && echo "$LOG" || echo unknown)): search its log file with tail_log"; fi;
H=$(ls -t /proc/$P/cwd/hs_err_pid*.log $R/tmp/hs_err_pid*.log 2>/dev/null | head -n 1);
[ -n "$H" ] && echo "WARN latest JVM crash log ${H#$R}: $(grep -m 1 -E '^# (Problematic frame|[A-Z].*(SIGSEGV|SIGBUS|Out of Memory|EXCEPTION))' "$H" | cut -c1-200)"
''', 'target', 'seconds')

_JAVA_THREADS = _sh(r'''K=java;''' + _PROC_FUNCS + _PICK + _JDK + r'''
echo "INFO $(sv $P Threads) threads";
TOP=$(for t in /proc/$P/task/[0-9]*; do echo "$(sed 's/^.*) //' $t/stat | awk '{print $12 + $13}') ${t##*/} $(awk '/^NSpid:/ {print $NF}' $t/status)"; done | sort -rn | head -n 5);
if [ -z "$JT" ]; then nojdk "the thread dump (deadlocks, locks, stacks)";
printf '%s\n' "$TOP" | while read -r c t n; do echo "  thread $t: $(cat /proc/$P/task/$t/comm 2>/dev/null), $c CPU ticks"; done; exit 0; fi;
D=$(jt jcmd "" Thread.print 2>&1);
case $D in *'java.lang.Thread.State'*) ;; *) echo "FAIL the thread dump failed: $(printf '%s' "$D" | head -n 3 | tr '\n' ' ' | cut -c1-300)"; exit 1;; esac;
echo "-- the 5 threads that used the most CPU since start:";
printf '%s\n' "$TOP" | while read -r c t n; do x=$(printf 'nid=0x%x ' "$n"); y="nid=$n ";
printf '%s\n' "$D" | awk -v x="$x" -v y="$y" -v c="$c" '/^"/ {if (on) exit; if (index($0, x) || index($0, y)) {on = 1; k = 0; match($0, /^"[^"]*"/); print "  " substr($0, RSTART, RLENGTH) " (" c " CPU ticks):"; next}} on && /^[^ \t]/ {exit} on && /^[ \t]/ && k < 8 {k++; print "    " $0}'; done;
tn=$(cat /proc/$P/task/$(printf '%s\n' "$TOP" | awk 'NR == 1 {print $2}')/comm 2>/dev/null);
case $tn in 'VM Thread'|GC*|G1*|*' GC'*|'Gang worker'*|ZDriver*|ZWorker*|'Shenandoah'*) echo "WARN the busiest thread is the garbage collector ($tn): the heap is under pressure, see java_health";; esac;
printf '%s\n' "$D" | grep -o 'java.lang.Thread.State: [A-Z_]*' | sort | uniq -c | awk '{printf "%s%s %s", (NR > 1 ? ", " : "INFO thread states: "), $1, $3} END {print ""}';
if printf '%s\n' "$D" | grep -q 'Found one Java-level deadlock'; then echo "FAIL deadlock: these threads wait for each other forever (only a restart frees them; the code must take the locks in one order)";
printf '%s\n' "$D" | sed -n '/Found one Java-level deadlock/,/^Found [0-9]* deadlock/p' | grep -vE '^\s*$' | head -n 40 | sed 's/^/  /';
else echo "OK no deadlock"; fi;
printf '%s\n' "$D" | awk '/^Found one Java-level deadlock/ {skip = 1} /^"/ && / tid=/ {skip = 0; h = $0; sub(/^"/, "", h); sub(/".*/, "", h)}
!skip && /- waiting to lock </ {k = $0; sub(/.*waiting to lock /, "", k); w[k]++}
!skip && /- locked </ {k = $0; sub(/.*- locked /, "", k); o[k] = h}
END {for (k in w) if (w[k] >= 2) print "WARN " w[k] " threads wait for lock " k ((k in o) ? " held by \"" o[k] "\"" : "") ": lock contention slows the app"}' | head -n 5;
printf '%s\n' "$D" | awk '/^"/ {h = $0; sub(/^"/, "", h); sub(/".*/, "", h); gsub(/[0-9]+/, "N", h); c[h]++} END {for (k in c) if (c[k] >= 5) print c[k] "\t" k}' | sort -rn | head -n 8
| awk -F'\t' '{printf "%s%s x %s", (NR > 1 ? ", " : "INFO thread groups: "), $1, $2} END {if (NR) print ""}'
''', 'target')

_JAVA_HISTOGRAM = _sh(r'''K=java;''' + _PROC_FUNCS + _PICK + _JDK + r'''
[ -n "$JT" ] || { nojdk "the class histogram"; exit 0; };
echo "INFO counting objects (the JVM pauses for a full garbage collection, usually under a second)";
jt jcmd "" GC.class_histogram 2>&1 | awk -v n=<<top>> '/^ *num/ {h = 1; print; next} h && /^ *[0-9]+:/ {c++; if (c <= n) print; next} /^Total/ {print}'
| awk '/^Total/ {printf "INFO total: %d objects, %.1f MB\n", $2, $3 / 1048576; next} {print}'
''', 'target', 'top')

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_PY_VER = r'''
pyv() { b=${1##*/}; v=$(echo "$b" | sed -n 's/^python\([0-9][0-9.]*\)$/\1/p');
[ -n "$v" ] || v=$(sed -n 's/^version = //p; s/^version_info = //p' "$2/pyvenv.cfg" 2>/dev/null | head -n 1 | cut -d. -f1,2);
[ -n "$v" ] || v=$(grep -oE 'libpython[0-9]+\.[0-9]+' /proc/$3/maps 2>/dev/null | head -n 1 | sed 's/libpython//'); echo "$v"; };
eol() { case $1 in 2.*|3.[0-8]|3.[0-8].*) echo "WARN Python $1 is end of life: no security fixes";;
3.9|3.9.*) [ "$(date +%Y%m)" -ge 202510 ] && echo "WARN Python $1 is end of life since October 2025";;
3.10|3.10.*) [ "$(date +%Y%m)" -ge 202610 ] && echo "WARN Python $1 is end of life since October 2026";; esac; };
'''

_PY_PROCESSES = _sh(r'''K=python;''' + _PROC_FUNCS + _PY_VER + r'''
L=$(pl); [ -n "$L" ] || { echo "INFO no Python processes are running on this server or in its containers"; exit 0; };
for P in $L; do pp=$(awk '/^PPid:/ {print $2}' /proc/$P/status); isk "$pp" && continue;
A=$(tr '\0' ' ' < /proc/$P/cmdline | msk); EXE=$(readlink /proc/$P/exe); R=/proc/$P/root; C=$(cid $P); CN=$(cname "$C");
V=$(pyv "$EXE" "$R${EXE%/bin/*}" $P);
W=$(for d in $L; do [ "$(awk '/^PPid:/ {print $2}' /proc/$d/status)" = "$P" ] && echo $d; done);
case "$A" in *gunicorn*) S=gunicorn;; *uwsgi*) S=uwsgi;; *celery*) S=celery;; *uvicorn*) S=uvicorn;; *hypercorn*) S=hypercorn;; *daphne*) S=daphne;;
*'manage.py runserver'*) S=django-dev;; *'flask run'*|*'-m flask'*) S=flask-dev;; *) S="";; esac;
VE=""; F=${A%% *}; for v in "${F%/bin/*}" "${EXE%/bin/*}"; do [ -f "$R$v/pyvenv.cfg" ] && { VE=$v; break; }; done;
echo "== Python $P: $(echo "$A" | cut -c1-160)$([ -n "$CN" ] && echo " (container $CN)")";
echo "INFO Python ${V:-?} ($EXE)${VE:+, virtualenv $VE}, user $(stat -c %U /proc/$P 2>/dev/null), up $(dur $(age $P))${S:+, $S}";
eol "$V";
case $S in django-dev|flask-dev) echo "WARN $S is a development server: single-threaded, not secure; use gunicorn or uwsgi";; esac;
LIM=$(ml $P); RS=$(sv $P VmRSS); tot=$RS; n=0; young=0; pa=$(age $P);
for w in $W; do r=$(sv $w VmRSS); tot=$((tot + r)); n=$((n + 1)); a=$(age $w); [ "$a" -lt 600 ] && [ "$pa" -gt 900 ] && young=$((young + 1)); done;
[ $n -gt 0 ] && echo "INFO $n worker(s), memory of master and workers $(hb $((tot * 1024)))$([ -n "$LIM" ] && echo " of limit $(hb $LIM)")";
[ $n -eq 0 ] && echo "INFO memory $(hb $((RS * 1024)))$([ -n "$LIM" ] && echo " of limit $(hb $LIM)"), $(sv $P Threads) threads";
[ -n "$LIM" ] && [ $((tot * 1024)) -gt $((LIM / 100 * 90)) ] && echo "WARN memory is over 90% of the limit: workers will be killed (OOM)";
[ $young -gt 0 ] && echo "WARN $young of $n workers started in the last 10 minutes while the master runs for $(dur $pa): workers are being replaced (timeouts, crashes, memory kills or max_requests); see python_errors";
for w in $W; do [ "$(sv $w VmRSS)" -gt $((RS * 4)) ] && [ "$(sv $w VmRSS)" -gt 524288 ] && echo "WARN worker $w uses $(hb $(( $(sv $w VmRSS) * 1024 ))): much more than the others' start size (memory growth or leak)"; done;
fdl $P; done
''')

_PY_ERRORS = _sh(r'''
S=<<source>>; H=<<hours>>; N=<<lines>>;
case $S in container:*) c=${S#container:}; O=$(docker logs --since ${H}h "$c" 2>&1 | tail -n "$N"); W="container $c";;
unit:*) u=${S#unit:}; O=$(journalctl -u "$u" --since "-${H}h" -o cat --no-pager 2>/dev/null | tail -n "$N"); W="journal of $u";;
pid:*) p=${S#pid:}; [ -d /proc/$p ] || { echo "FAIL no process $p"; exit 1; }; f=$(readlink /proc/$p/fd/2 2>/dev/null);
c=$(sed -n 's/.*docker[-/]\([0-9a-f]\{64\}\).*/\1/p' /proc/$p/cgroup | head -n 1);
if [ -n "$c" ] && command -v docker >/dev/null 2>&1 && docker inspect "$c" >/dev/null 2>&1; then O=$(docker logs --since ${H}h "$c" 2>&1 | tail -n "$N"); W="container of process $p";
elif [ -f "$f" ]; then O=$(tail -n "$N" "$f"); W="$f (stderr of $p)";
else u=$(sed -n 's#^0::/.*/\([^/]*\.service\)$#\1#p' /proc/$p/cgroup | head -n 1); [ -n "$u" ] || { echo "FAIL cannot find where process $p logs: give the log file instead"; exit 1; };
O=$(journalctl -u "$u" --since "-${H}h" -o cat --no-pager 2>/dev/null | tail -n "$N"); W="journal of $u"; fi;;
*) [ -f "$S" ] || { echo "FAIL no file $S"; exit 1; };
[ "$(readlink -f -- "$S")" = "$S" ] || { echo "FAIL $S is a link to $(readlink -f -- "$S"): give the real file"; exit 1; }; O=$(tail -n "$N" "$S"); W="$S";; esac;
[ -n "$O" ] || { echo "INFO no log lines in $W"; exit 0; };
echo "INFO $(printf '%s\n' "$O" | grep -c .) lines read from $W";
R=$(printf '%s\n' "$O" | awk 'function flush() {if (tb && ex != "" && typ !~ /SystemExit$/) {k = typ " at " ((af != "") ? af : fr); c[k]++; e[k] = ex ((af != "" && af != fr) ? " (raised in " fr ")" : "")} tb = 0; ex = ""}
/Traceback \(most recent call last\):/ {flush(); tb = 1; p = index($0, "Traceback") - 1; fr = "?"; af = ""; typ = "?"; next}
tb {l = substr($0, p + 1);
if (l ~ /^ *File "/) {f = l; sub(/^ *File "/, "", f); ln = f; sub(/".*/, "", f); sub(/.*line /, "", ln); fn = ln; sub(/,.*/, "", ln); sub(/.* in /, "", fn); n = split(f, q, "/"); fr = q[n - 1] "/" q[n] ":" ln " in " fn; if (f !~ /(site|dist)-packages|\/lib\/python[0-9.]*\/|^</) af = fr; next}
if (l ~ /^ / || l == "" || l ~ /^(During handling|The above exception)/) next;
ex = substr(l, 1, 220); typ = l; sub(/:.*/, "", typ); flush(); next}
/WORKER TIMEOUT/ {wt++} /was sent SIGKILL! Perhaps out of memory/ {om++} /Worker exiting|Booting worker/ {bw++} /WorkerLostError/ {wl++} /MemoryError/ && !tb {me++}
END {flush(); for (k in c) print "T\t" c[k] "\t" k "\t" e[k];
if (wt) print "X\tFAIL " wt "x gunicorn WORKER TIMEOUT: requests took longer than --timeout, or a worker hung (python_stack shows where)";
if (om) print "X\tFAIL " om "x worker killed with SIGKILL, likely out of memory";
if (wl) print "X\tFAIL " wl "x Celery WorkerLostError: a worker process died during a task";
if (bw > 10) print "X\tWARN " bw " worker restarts logged";
if (me) print "X\tFAIL " me "x MemoryError"}');
printf '%s\n' "$R" | awk -F'\t' '$1 == "X" {print $2}';
if ! printf '%s\n' "$R" | grep -q '^T'; then echo "OK no Python tracebacks in $W"; exit 0; fi;
echo "-- tracebacks grouped by exception and the line that raised it, most frequent first:";
printf '%s\n' "$R" | awk -F'\t' '$1 == "T" {print $2 "\t" $3 "\t" $4}' | sort -t"$(printf '\t')" -k1,1nr | head -n 15 | while IFS="$(printf '\t')" read -r c k e; do
echo "FAIL ${c}x $k"; echo "  latest: $e";
case ${k%% at *} in *ConnectionRefusedError|*ConnectionError|*OperationalError|*Timeout*|*MaxRetryError|*gaierror)
echo "  hint: a service it depends on (database, cache, API) is down or slow: test it with net_check from this server";;
*ModuleNotFoundError|*ImportError) echo "  hint: a package is missing or the wrong virtualenv runs: python_env_check";;
*PermissionError) echo "  hint: the app's user cannot read or write a file or folder";;
*MemoryError) echo "  hint: out of memory: python_processes shows memory against the limit";;
*RecursionError) echo "  hint: endless recursion in the code";;
*FileNotFoundError) echo "  hint: a file or folder it expects is missing (deployment or configuration)";; esac; done
''', 'source', 'hours', 'lines')

_PY_STACK = _sh(r'''K=python;''' + _PROC_FUNCS + _PICK + r'''
W=$(for d in $(pl); do [ "$(awk '/^PPid:/ {print $2}' /proc/$d/status)" = "$P" ] && echo $d; done | head -n 4 | tr '\n' ' ');
PS=$(command -v py-spy 2>/dev/null);
for q in $P $W; do echo "== process $q$([ "$q" != "$P" ] && echo " (worker)"): $(tr '\0' ' ' < /proc/$q/cmdline | msk | cut -c1-120)";
for t in /proc/$q/task/[0-9]*; do awk '/^State:/ {print $2}' $t/status; done | sort | uniq -c | awk '{printf "%s%s %s", (NR > 1 ? ", " : "INFO threads by state: "), $1, $2} END {print " (S sleeping, R running, D waiting for disk or NFS)"}';
for t in /proc/$q/task/[0-9]*; do [ "$(awk '/^State:/ {print $2}' $t/status)" = D ] && echo "WARN thread ${t##*/} is stuck in the kernel: $(cat $t/wchan 2>/dev/null)"; done | head -n 5;
if [ -n "$PS" ]; then timeout 30 "$PS" dump --pid $q 2>&1 | grep -vE '^ *$|^Process [0-9]+: |^Python v[0-9]' | head -n 80 | cut -c1-220;
else echo "INFO py-spy is not installed (pip install py-spy): showing only thread states and connections, not Python stacks"; fi;
ss -tnp 2>/dev/null | awk -v p="pid=$q," 'index($0, p) && $1 != "LISTEN" {print $5}' | sort | uniq -c | sort -rn | head -n 5 | awk '{printf "%s%s to %s", (NR > 1 ? ", " : "INFO open connections: "), $1, $2} END {if (NR) print ""}';
done
''', 'target')

_PY_ENV = _sh(r'''K=python;''' + _PROC_FUNCS + _PY_VER + r'''
T=<<target>>;
case $T in /*) VE=$T; [ "$(readlink -f -- "$T")" = "$T" ] || { echo "FAIL $T is a link to $(readlink -f -- "$T"): give the real folder"; exit 1; }; [ -x "$T/bin/python" ] || { echo "FAIL $T has no bin/python: not a virtualenv"; exit 1; }; PY=$T/bin/python; U=$(stat -c %u "$T"); G=$(stat -c %g "$T"); C="";
run() { ras env PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "$PY" "$@"; }; echo "INFO virtualenv $T";;
*) ''' + _PICK.replace('T=<<target>>; C="";', 'C="";') + r'''
F=$(tr '\0' '\n' < /proc/$P/cmdline | head -n 1); VE=""; for v in "${F%/bin/*}" "${EXE%/bin/*}"; do [ -f "$R$v/pyvenv.cfg" ] && { VE=$v; break; }; done;
PY=$EXE; [ -n "$VE" ] && PY=$VE/bin/python;
run() { if [ -n "$C" ]; then timeout 60 docker exec -u "$U:$G" -e PIP_NO_CACHE_DIR=1 -e PIP_DISABLE_PIP_VERSION_CHECK=1 "$C" "$PY" "$@"; else ras env PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 "$PY" "$@"; fi; };
echo "INFO interpreter $PY${VE:+, virtualenv $VE}";; esac;
V=$(run -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null); echo "INFO Python ${V:-?}"; eol "$V";
run -m pip --version >/dev/null 2>&1 || { echo "INFO pip is not available in this environment: dependencies not checked"; exit 0; };
K2=$(run -m pip check 2>&1);
case $K2 in *'No broken requirements'*) echo "OK pip check: no broken requirements";;
*) echo "FAIL pip check found broken or conflicting requirements (installed packages that do not fit together):"; printf '%s\n' "$K2" | head -n 20 | sed 's/^/  /';; esac;
run -m pip list --format=freeze 2>/dev/null | awk -F'==' '{n++; l = tolower($1)} l ~ /^(django|flask|fastapi|starlette|gunicorn|uwsgi|uvicorn|celery|sqlalchemy|psycopg2|psycopg2-binary|psycopg|requests|urllib3|pydantic|numpy|pandas|redis|pymysql|cryptography|jinja2|werkzeug)$/ {k = k " " $1 " " $2 ","}
END {print "INFO " n + 0 " packages installed; main ones:" k}' | sed 's/,$//';
if run -m pip_audit --version >/dev/null 2>&1; then echo "-- pip-audit (known vulnerabilities; needs internet access):"; run -m pip_audit --progress-spinner off 2>&1 | tail -n 25 | sed 's/^/  /';
else echo "INFO pip-audit is not installed in this environment: known vulnerabilities not checked (pip install pip-audit)"; fi
''', 'target')

_TARGET = {'name': 'target', 'type': 'pattern', 'regex': r'[0-9]{1,9}|[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',
           'max_length': 128, 'allow_empty': True, 'default': '',
           'description': 'Process number or container name (empty: the biggest such process)'}
_SERVICE = {'name': 'service', 'type': 'pattern', 'regex': r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', 'max_length': 128,
            'description': 'Swarm service name or ID (from swarm_services)'}

SWARM_ACTIONS = [
    dict(name='swarm_status', title='Swarm health and KPIs', category='Docker Swarm', use_sudo=True,
         command_template=_SWARM_STATUS, timeout_seconds=90,
         description='Run on a manager. Nodes ready, down or drained; manager quorum (reachable managers against '
                     'the number needed, leader, even or single-manager setups); Docker versions; how many '
                     'services are fully running; failed tasks in the recent history. Reports clearly when quorum '
                     'is lost.' + _NOTE),
    dict(name='swarm_services', title='Swarm services and replicas', category='Docker Swarm', use_sudo=True,
         command_template=_SWARM_SERVICES, timeout_seconds=120,
         description='Every service: running against wanted replicas (down, under-replicated), image, an update '
                     'paused or rolled back, tasks running different images, and why tasks do not run.' + _NOTE),
    dict(name='swarm_service_tasks', title='Why does a Swarm service fail?', category='Docker Swarm',
         use_sudo=True, command_template=_SWARM_TASKS, timeout_seconds=90, parameters=[_SERVICE],
         description="One service: wanted replicas, placement constraints, reservations and limits, restart "
                     "policy, health check; tasks not running and where; replicas that keep restarting; failures "
                     "grouped by cause (no suitable node, image pull, exit codes such as 137 out of memory, health "
                     "check, port in use, missing mounts, secrets) with a hint for each." + _NOTE),
    dict(name='swarm_service_logs', title='Errors in Swarm service logs', category='Docker Swarm', use_sudo=True,
         command_template=_SWARM_LOGS, timeout_seconds=120,
         parameters=[_SERVICE,
                     {'name': 'minutes', 'type': 'int', 'min': 1, 'max': 10080, 'default': 60,
                      'description': 'How far back'},
                     {'name': 'lines', 'type': 'int', 'min': 10, 'max': 20000, 'default': 2000,
                      'description': 'At most this many lines per task'}],
         description='Logs of all replicas of a service: error lines counted per task and node, grouped by '
                     'message (numbers ignored) with the latest example, and the last 10 lines.' + _NOTE),
    dict(name='swarm_capacity', title='Swarm capacity per node', category='Docker Swarm', use_sudo=True,
         command_template=_SWARM_CAPACITY, timeout_seconds=120,
         description='Per node: running tasks, CPU and memory reserved against what the node has, availability '
                     'and labels; tasks that cannot be placed and what they need against the most free on one '
                     'node; running tasks without reservations.' + _NOTE),
    dict(name='swarm_network', title='Swarm networking', category='Docker Swarm', use_sudo=True,
         command_template=_SWARM_NETWORK, timeout_seconds=120,
         description='From this manager: TCP 2377 (managers) and 7946 to every other node; overlay networks '
                     '(subnet, encryption, MTU against the host MTU, addresses used of those available); published '
                     'ports.' + _NOTE),
]

JAVA_ACTIONS = [
    dict(name='java_processes', title='Java applications on this server', category='Java', use_sudo=True,
         command_template=_JAVA_PROCESSES, timeout_seconds=60,
         description='Every JVM, also in containers: main class or jar, Java version (no longer updated, or too '
                     'old to see container limits), heap setting against the memory limit (risk of being killed '
                     'for memory), resident memory, threads, open files against the limit, crash logs '
                     '(hs_err_pid), recent restarts. Passwords in the command line are masked.' + _NOTE),
    dict(name='java_health', title='Java heap and garbage collection', category='Java', use_sudo=True,
         command_template=_JAVA_HEALTH, timeout_seconds=150,
         parameters=[_TARGET, {'name': 'seconds', 'type': 'int', 'min': 3, 'max': 60, 'default': 10,
                               'description': 'How long to watch'}],
         description='One JVM watched for some seconds: CPU, heap use per generation, young and full garbage '
                     'collections and the share of time spent in them (FAIL from 20%), old generation full after '
                     'full GCs (about to run out of memory), heap summary; OutOfMemoryError (by kind), '
                     'StackOverflowError, too many open files and thread-creation errors in its log; the latest '
                     'crash log. Uses jstat and jcmd when the JDK is there.' + _NOTE),
    dict(name='java_threads', title='Java threads: deadlocks and hot spots', category='Java', use_sudo=True,
         command_template=_JAVA_THREADS, timeout_seconds=90, parameters=[_TARGET],
         description='A thread dump of one JVM, summarised: deadlocks (with the threads and locks involved), '
                     'locks many threads wait for and who holds them, thread states, thread groups (pool sizes), '
                     'and the stack of the 5 threads that used the most CPU. Without the JDK: the busiest '
                     'threads by name.' + _NOTE),
    dict(name='java_heap_histogram', title='Java memory by class (pauses the app)', category='Java',
         use_sudo=True, command_template=_JAVA_HISTOGRAM, timeout_seconds=120,
         parameters=[_TARGET, {'name': 'top', 'type': 'int', 'min': 5, 'max': 100, 'default': 30,
                               'description': 'Number of classes'}],
         description='The classes using the most heap (instances and bytes), to find what leaks. Read-only, but '
                     'the JVM PAUSES for a full garbage collection while it counts (usually under a second, '
                     'longer for big heaps): grant it with care on busy production systems.'),
]

PYTHON_ACTIONS = [
    dict(name='python_processes', title='Python applications on this server', category='Python', use_sudo=True,
         command_template=_PY_PROCESSES, timeout_seconds=60,
         description='Every Python application, also in containers: interpreter version (end of life), '
                     'virtualenv, app server (gunicorn, uwsgi, celery, uvicorn; development servers flagged), '
                     'workers, memory against the limit, workers being replaced, a worker growing much bigger than '
                     'the others, open files. Passwords in the command line are masked.' + _NOTE),
    dict(name='python_errors', title='Python errors and tracebacks', category='Python', use_sudo=True,
         command_template=_PY_ERRORS, timeout_seconds=90,
         parameters=[{'name': 'source', 'type': 'pattern', 'max_length': 200,
                      'regex': r'(?:container|unit):[A-Za-z0-9][A-Za-z0-9@_.-]{0,127}|pid:[0-9]{1,9}'
                               r'|/(?:var/log|opt|srv|var/www|home)/(?!.*\.\.)(?!.*//)[A-Za-z0-9_.-][A-Za-z0-9_./-]*',
                      'description': 'Where the app logs: container:NAME, unit:NAME.service, pid:PID, or a log '
                                     'file under /var/log, /opt, /srv, /var/www or /home'},
                     {'name': 'hours', 'type': 'int', 'min': 1, 'max': 720, 'default': 24,
                      'description': 'How far back (containers and journal)'},
                     {'name': 'lines', 'type': 'int', 'min': 100, 'max': 200000, 'default': 20000,
                      'description': 'At most this many last lines'}],
         description='Tracebacks grouped by exception and the line of code that raised it, most frequent first, '
                     'with the latest message and a hint (dependency down, missing package, permissions, memory); '
                     'gunicorn worker timeouts and memory kills, Celery lost workers.' + _NOTE),
    dict(name='python_stack', title='Where is a Python app stuck?', category='Python', use_sudo=True,
         command_template=_PY_STACK, timeout_seconds=120, parameters=[_TARGET],
         description='For one app and up to 4 of its workers: thread states, threads stuck in the kernel, open '
                     'connections, and with py-spy (if installed) the Python stack of every thread right now '
                     '(never local variables). Finds hung requests, slow calls and lock waits.' + _NOTE),
    dict(name='python_env_check', title='Python dependencies check', category='Python', use_sudo=True,
         command_template=_PY_ENV, timeout_seconds=120,
         parameters=[dict(_TARGET, regex=r'[0-9]{1,9}|[A-Za-z0-9][A-Za-z0-9_.-]{0,127}'
                                         r'|/(?:opt|srv|var/www|home|usr/local)/(?!.*\.\.)(?!.*//)[A-Za-z0-9_./-]+',
                          max_length=200,
                          description='Process number, container name, or a virtualenv folder (empty: the '
                                      'biggest Python process)')],
         description='The environment an app runs in: Python version (end of life), pip check (installed '
                     'packages that conflict or miss requirements), the main frameworks and their versions, and '
                     'known vulnerabilities with pip-audit if it is installed. Runs pip as the app user.' + _NOTE),
]

APP_ACTIONS = SWARM_ACTIONS + JAVA_ACTIONS + PYTHON_ACTIONS

# Reports: the verdict is in the OK/WARN/FAIL lines; the run itself succeeds unless a script
# stopped early with an explicit "exit 1" (nothing to check, or the check itself failed)
for _spec in APP_ACTIONS:
    _spec['command_template'] = _spec['command_template'].rstrip().rstrip(';') + '; exit 0'

