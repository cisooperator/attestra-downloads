#!/bin/sh

# Runs a disposable TLS endpoint using the verified Attestra v0.3.3 images.
set -eu
collector='ghcr.io/cisooperator/attestra-cbom-collector@sha256:49d803034feb77d58cfebb1171499056c344312ece2f19bd410a9e36082ad231'
probe='ghcr.io/cisooperator/attestra-net-probe@sha256:82e1aabd5172134b05416b26a069783a87cca6e80c6927c6de6d1753bd618f0e'
docker image inspect "$collector" "$probe" >/dev/null
work=$(mktemp -d "${TMPDIR:-/tmp}/attestra-tls.XXXXXX")
network="lab-$(basename "$work")"
server="$network-server"
subnet=10.231.53.0/28
endpoint=10.231.53.4
hostname=demo.test
port=8443
runner_user="$(id -u):$(id -g)"
created_network=
created_server=
cleanup() {
  if [ "$created_server" ]; then docker rm -f "$server" >/dev/null 2>&1 || true; fi
  if [ "$created_network" ]; then docker network rm "$network" >/dev/null 2>&1 || true; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
out=$(mktemp -d "$PWD/attestra-tls-output.XXXXXX")
mkdir "$work/cert" "$work/input" "$work/staged"

docker run --rm --pull never --network none --read-only \
  --user "$runner_user" --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,source=$work/cert,target=/cert" \
  --entrypoint /usr/bin/openssl "$collector" \
  req -new -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=$hostname" -addext "subjectAltName=DNS:$hostname" \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -keyout /cert/demo.key -out /cert/demo.pem 2>"$work/cert-generation.log" || {
    cat "$work/cert-generation.log" >&2
    exit 1
  }
cp "$work/cert/demo.pem" "$work/input/ca.pem"

docker network create --internal --subnet "$subnet" "$network" >/dev/null
created_network=yes
test "$(docker network inspect "$network" --format '{{.Internal}}')" = true
docker run -d --rm --pull never --name "$server" --network "$network" \
  --ip "$endpoint" --read-only --user "$runner_user" --cap-drop ALL \
  --security-opt no-new-privileges \
  --mount "type=bind,source=$work/cert,target=/cert,readonly" \
  --entrypoint /usr/bin/openssl "$collector" \
  s_server -4 -accept "$port" -tls1_3 -groups X25519 \
  -ciphersuites TLS_AES_256_GCM_SHA384 \
  -cert /cert/demo.pem -key /cert/demo.key -quiet -ign_eof >/dev/null
created_server=yes

# Wait for LISTEN without making a connection or using the listener's stdin.
port_hex=$(printf '%04X' "$port")
attempts=0
until docker exec "$server" awk -v suffix=":$port_hex" \
  '$4 == "0A" && substr($2, length($2) - 4) == suffix { found = 1 } END { exit !found }' /proc/net/tcp; do
  attempts=$((attempts + 1))
  if [ "$attempts" -ge 20 ]; then
    printf 'Disposable TLS listener did not start on port %s.\n' "$port" >&2
    docker logs "$server" >&2 || true
    exit 1
  fi
  sleep 1
done
printf 'Disposable TLS listener is ready on port %s.\n' "$port"

python3 - "$work/input/approval.json" "$endpoint" "$hostname" "$port" <<'PY'
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json, sys, uuid
path, endpoint, hostname, port = sys.argv[1:]
expiry = datetime.now(timezone.utc) + timedelta(minutes=5)
Path(path).write_text(json.dumps({
  "ipv4": endpoint,
  "hostname": hostname,
  "endpointId": str(uuid.uuid4()),
  "expiresAt": expiry.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
  "port": int(port),
}), encoding="utf-8")
PY

for trust in without-ca with-ca; do
  set --
  if [ "$trust" = with-ca ]; then set -- --ca /input/ca.pem; fi
  docker run --rm --pull never --network "$network" --read-only \
    --user "$runner_user" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$work/input,target=/input,readonly" \
    --mount "type=bind,source=$work/staged,target=/staged" \
    "$probe" --approval /input/approval.json "$@" \
    --output "/staged/$trust.json"

  docker run --rm --pull never --network none --read-only \
    --user "$runner_user" --cap-drop ALL --security-opt no-new-privileges \
    --mount "type=bind,source=$work/staged,target=/staged,readonly" \
    --mount "type=bind,source=$out,target=/out" \
    "$collector" --observations "/staged/$trust.json" --output "/out/tls-review-$trust.json"
done

python3 - "$out" "$work/input/approval.json" <<'PYTEST'
import json
from pathlib import Path
import sys

output_dir, approval_path = map(Path, sys.argv[1:])
approval = json.loads(approval_path.read_text(encoding="utf-8"))

for suffix, expected_trust in (("without-ca", False), ("with-ca", True)):
    path = output_dir / f"tls-review-{suffix}.json"
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if data.get("format") != "attestra-tls-observations" or data.get("version") != 1:
        sys.exit(f"Unexpected output format in {path}")
    rows = data.get("observations") or []
    if len(rows) != 1 or rows[0].get("status") != "observed":
        sys.exit(f"TLS observation did not succeed. Review status and reason in {path}")
    row = rows[0]
    if (row.get("endpointId") != approval["endpointId"]
            or row.get("tls", {}).get("version") != "TLSv1.3"
            or row["tls"].get("keyExchangeGroup", "").upper() != "X25519"
            or row.get("certificate", {}).get("nameMatches") is not True
            or row["certificate"].get("chainTrusted") is not expected_trust):
        sys.exit(f"Unexpected TLS or trust fields in {path}")
    if approval["hostname"] in raw or approval["ipv4"] in raw or "BEGIN CERTIFICATE" in raw:
        sys.exit(f"Local endpoint metadata was present in {path}")
    print(f"{path}: observed TLSv1.3 / X25519, nameMatches=true, chainTrusted={str(expected_trust).lower()}")
PYTEST
