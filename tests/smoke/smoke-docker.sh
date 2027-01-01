#!/usr/bin/env bash
set -euo pipefail

image=${1:?Pass the image tag to test}
docker run --rm --network none --read-only "$image" --version
docker run --rm -i --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  --tmpfs /var/lib/waymesh:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700 \
  --entrypoint /bin/bash "$image" -seuo pipefail <<'TEST'
[[ $EUID -eq 10001 ]]
vpn init --stdin < /proc/sys/kernel/random/uuid
vpn serve &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT

for attempt in {1..100}; do
  kill -0 "$server"
  if { exec 3<>/dev/tcp/127.0.0.1/8787; } 2>/dev/null; then
    printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nConnection: close\r\n\r\n' >&3
    IFS= read -r -t 5 status <&3
    [[ $status == "HTTP/1.1 200 "* ]]
    echo "Console returned HTTP 200 on loopback."
    exit 0
  fi
  sleep 0.1
done
echo "Console did not accept a connection within 10 seconds." >&2
exit 1
TEST
