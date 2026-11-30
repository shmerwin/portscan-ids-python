#!/usr/bin/env bash
# End-to-end check of the Docker image: start the IDS in a container without any
# network except loopback, scan that loopback from inside the same container and
# expect an alert in the IDS log. No traffic leaves the container.
#
# Usage: scripts/docker-smoke-test.sh [image]   (default image: portscan-ids:latest)
set -euo pipefail

IMAGE="${1:-portscan-ids:latest}"

container=$(docker run --detach --network none \
    --user 0 --cap-drop ALL --cap-add NET_RAW \
    "$IMAGE" monitor --iface lo --threshold 10 --window 10)
trap 'docker rm --force "$container" >/dev/null' EXIT

# wait until the sniffer is running
for _ in $(seq 1 20); do
    docker logs "$container" 2>&1 | grep -q "Monitoring lo" && break
    sleep 0.5
done
sleep 1

docker exec "$container" portscan-ids --quiet scan 127.0.0.1 --ports 1-100 --no-banner --timeout 0.3

for _ in $(seq 1 20); do
    if docker logs "$container" 2>&1 | grep -q "ALERT Possible port scan from 127.0.0.1"; then
        echo "OK: IDS detected the scan"
        docker logs "$container" 2>&1 | grep "ALERT"
        exit 0
    fi
    sleep 0.5
done

echo "FAIL: no alert in IDS log" >&2
docker logs "$container" >&2
exit 1
