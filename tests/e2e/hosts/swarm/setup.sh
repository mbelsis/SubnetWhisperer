#!/bin/sh
# Run on the host that runs the lab (docker compose): builds a 3-node swarm with problem services.
#   swarm1, swarm2: managers (an even number: the checks warn); swarm3: worker
#   web: healthy; api: cannot be placed (constraint no node has); crashy: exits with an error and
#   keeps restarting; hog: reserves more memory than any node has; chatty: logs errors
set -e
C="docker compose -f $1 ${2:+-p $2} exec -T"
for n in swarm1 swarm2 swarm3; do
  i=0; until $C $n docker info >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 90 ] && { echo "dockerd on $n did not start"; exit 1; }; sleep 2; done
done
$C swarm1 docker swarm init --advertise-addr 172.30.98.21 >/dev/null 2>&1 || true
M=$($C swarm1 docker swarm join-token -q manager); W=$($C swarm1 docker swarm join-token -q worker)
$C swarm2 docker swarm join --token "$M" 172.30.98.21:2377 >/dev/null 2>&1 || true
$C swarm3 docker swarm join --token "$W" 172.30.98.21:2377 >/dev/null 2>&1 || true
S="$C swarm1 docker service create --detach --quiet"
$S --name web --replicas 3 alpine:3.20 sh -c 'while true; do sleep 5; done' >/dev/null
$S --name api --replicas 2 --constraint node.labels.zone==eu-west alpine:3.20 sleep 100000 >/dev/null
$S --name crashy --replicas 2 --restart-delay 2s alpine:3.20 sh -c 'echo "FATAL cannot read /etc/app/config.yml"; exit 3' >/dev/null
$S --name hog --replicas 1 --reserve-memory 900g alpine:3.20 sleep 100000 >/dev/null
$S --name chatty --replicas 2 alpine:3.20 sh -c 'i=0; while true; do echo "ERROR payment gateway timed out after $i ms"; echo "request ok"; i=$((i+1)); sleep 2; done' >/dev/null
i=0; until [ "$($C swarm1 docker service ls --filter name=web --format '{{.Replicas}}')" = "3/3" ]; do i=$((i+1)); [ $i -gt 90 ] && { echo "web did not start"; exit 1; }; sleep 2; done
# A JVM in a container on swarm1, with -Xmx equal to its memory limit (java_* through docker exec)
docker compose -f "$1" ${2:+-p $2} cp "$(dirname "$0")/../apps/Lab.java" swarm1:/opt/Lab.java >/dev/null
$C swarm1 docker run -d --name orders --memory 160m -v /opt/Lab.java:/src/Lab.java:ro \
  eclipse-temurin:21-jdk java -Xmx160m /src/Lab.java >/dev/null
echo "swarm ready"
